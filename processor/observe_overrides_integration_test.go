//go:build integration

package processor

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

func TestIntegrationObserveOverridesReachEveryReplica(t *testing.T) {
	must := require.New(t)
	ctx := t.Context()
	valkeyC, err := testcontainers.Run(
		ctx,
		"valkey/valkey:8.1-alpine",
		testcontainers.WithExposedPorts("6379/tcp"),
		testcontainers.WithWaitStrategy(wait.ForLog("Ready to accept connections").WithStartupTimeout(60*time.Second)),
	)
	testcontainers.CleanupContainer(t, valkeyC)
	must.NoError(err)
	endpoint, err := valkeyC.Endpoint(ctx, "")
	must.NoError(err)

	_, srvA := startReplicaWithValkey(t, endpoint)
	_, srvB := startReplicaWithValkey(t, endpoint)
	waitForValkeyReady(t, srvA.redis, 10*time.Second)
	waitForValkeyReady(t, srvB.redis, 10*time.Second)

	// A replica follows even when nobody sends it a request.
	_, err = srvA.overrides.set(watchOnlyField, neverExpires, time.Now())
	must.NoError(err)
	must.Eventually(func() bool { return srvB.overrides.active(watchOnlyField, time.Now()) }, 3*overrideSyncWindow, 50*time.Millisecond)

	// It also retries "turn protection on" by itself once Valkey is back.
	srvA.redis.setOpTimeout(time.Nanosecond)
	_, err = srvA.overrides.set(watchOnlyField, notSet, time.Now())
	must.NoError(err)
	srvA.redis.setOpTimeout(integrationRedisOpTimeout)
	must.Eventually(func() bool { return !srvB.overrides.active(watchOnlyField, time.Now()) }, 3*overrideSyncWindow, 50*time.Millisecond)

	// From here on, two lists without the background sync, so that every step is explicit.
	a, b := newObserveOverrides(srvA.redis, "steps:"), newObserveOverrides(srvB.redis, "steps:")
	const visitor = "1443a96af52d"
	now := time.Now()
	later := func(n int) time.Time { return now.Add(time.Duration(n) * overrideSyncWindow) }

	// Set on A, seen on B.
	shared, err := a.set(watchOnlyField, neverExpires, now)
	must.NoError(err)
	must.True(shared)
	_, err = a.set(visitor, now.Add(time.Hour).Unix(), now)
	must.NoError(err)
	b.sync(later(1))
	must.True(b.active(watchOnlyField, now))
	must.True(b.active(visitor, now))
	must.Equal(time.Duration(-1), srvA.redis.client.TTL(ctx, a.key).Val(), "watch only must not expire with the key")

	// Removed on B, gone on A, and nothing else is lost.
	_, err = b.set(watchOnlyField, notSet, later(1))
	must.NoError(err)
	a.sync(later(2))
	must.False(a.active(watchOnlyField, now))
	must.True(a.active(visitor, now))

	// A missed "watch only" is not replayed: someone may have turned protection back on since.
	failOnce := func(change func()) {
		srvA.redis.setOpTimeout(time.Nanosecond)
		change()
		srvA.redis.setOpTimeout(integrationRedisOpTimeout)
	}
	failOnce(func() {
		shared, err = a.set(watchOnlyField, neverExpires, later(2))
	})
	must.NoError(err)
	must.False(shared)
	must.True(a.active(watchOnlyField, now), "it still works on this replica during the outage")
	a.sync(later(4))
	b.sync(later(4))
	must.False(a.active(watchOnlyField, now))
	must.False(b.active(watchOnlyField, now))

	// A missed "turn protection on" is replayed.
	_, err = b.set(watchOnlyField, neverExpires, later(4))
	must.NoError(err)
	a.sync(later(6))
	must.True(a.active(watchOnlyField, now))
	failOnce(func() {
		shared, err = a.set(watchOnlyField, notSet, later(6))
	})
	must.NoError(err)
	must.False(shared)
	a.sync(later(8))
	b.sync(later(8))
	must.False(a.active(watchOnlyField, now))
	must.False(b.active(watchOnlyField, now))

	// The next change cleans expired visitors out of Valkey.
	_, err = a.set(watchOnlyField, notSet, now.Add(2*time.Hour))
	must.NoError(err)
	must.Empty(srvA.redis.client.HKeys(ctx, a.key).Val())
}
