//go:build integration

package processor

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"

	"github.com/manifold-security/chicane/envoytest"
)

func startReplicaWithValkey(t *testing.T, redisAddr string) (extprocv3.ExternalProcessorClient, *Server) {
	t.Helper()
	must := require.New(t)

	pol, err := LoadPolicy("../policies/civicpay_portal.yaml")
	must.NoError(err)
	pol.Session.HashSalt = "integration-shared-salt-v1"
	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{
		Mode:      ModeShadow,
		RedisAddr: redisAddr,
	})
	lis := bufconn.Listen(1 << 20)
	grpcSrv := grpc.NewServer()
	extprocv3.RegisterExternalProcessorServer(grpcSrv, srv)
	go func() { _ = grpcSrv.Serve(lis) }()
	t.Cleanup(func() {
		grpcSrv.Stop()
		_ = lis.Close()
		_ = srv.Close()
	})
	conn, err := grpc.NewClient(
		"passthrough://bufnet",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	must.NoError(err)
	t.Cleanup(func() { _ = conn.Close() })
	return extprocv3.NewExternalProcessorClient(conn), srv
}

// integrationRedisOpTimeout replaces the 5ms hot-path budget, which a busy test
// machine overruns. The mirror then fails open and replicas look unshared.
const integrationRedisOpTimeout = time.Second

// waitForValkeyReady relaxes the mirror's op timeout and waits for Valkey to
// answer. Call it for every replica under test.
func waitForValkeyReady(t *testing.T, rm *RedisMirror, timeout time.Duration) {
	t.Helper()
	rm.setOpTimeout(integrationRedisOpTimeout)

	require.Eventually(t, func() bool {
		ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
		defer cancel()
		return rm.client.Ping(ctx).Err() == nil
	}, timeout, 15*time.Millisecond, "timed out waiting for Valkey connection pool to warm up")
}

func waitForValkeyKey(t *testing.T, rm *RedisMirror, key string, timeout time.Duration) {
	t.Helper()
	require.Eventually(t, func() bool {
		_, ok := rm.Get(key)
		return ok
	}, timeout, 15*time.Millisecond, "timed out waiting for Valkey key %q to appear", key)
}

// afterShieldRead schedules a second replica's update between a refresh's
// HGETALL and its best-effort cleanup, without timing-dependent sleeps.
type afterShieldRead struct {
	onRead func(redis.Cmder)
}

func (h afterShieldRead) DialHook(next redis.DialHook) redis.DialHook { return next }
func (h afterShieldRead) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return next
}

func (h afterShieldRead) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		err := next(ctx, cmd)
		if err == nil && cmd.Name() == "hgetall" {
			h.onRead(cmd)
			return cmd.Err()
		}
		return err
	}
}

func TestIntegrationValkeyMultiReplicaSync(t *testing.T) {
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

	t.Run("a failed second initialization releases the first warm connection", func(t *testing.T) {
		opts := parseRedisOptions(endpoint, nil, false)
		require.NotNil(t, opts)
		var attempts atomic.Int32
		opts.OnConnect = func(context.Context, *redis.Conn) error {
			if attempts.Add(1) == 2 {
				return errors.New("injected connection initialization failure")
			}
			return nil
		}
		rm := newRedisMirrorFromOptions(opts, nil)
		t.Cleanup(func() { _ = rm.Close() })

		require.Eventually(t, func() bool {
			stats := rm.client.PoolStats()
			return rm.ErrorCount() == 1 && stats.IdleConns == stats.TotalConns
		}, 2*time.Second, 10*time.Millisecond)
		assert.EqualValues(t, 2, attempts.Load())
		require.NoError(t, rm.client.Ping(t.Context()).Err())
	})

	// Two completely independent ext_proc replicas sharing ONLY the Valkey container.
	clientA, srvA := startReplicaWithValkey(t, endpoint)
	clientB, srvB := startReplicaWithValkey(t, endpoint)
	waitForValkeyReady(t, srvA.redis, 3*time.Second)
	waitForValkeyReady(t, srvB.redis, 3*time.Second)

	t.Run("shield cleanup preserves concurrent renewals", func(t *testing.T) {
		reader := newRedisMirrorFromOptions(parseRedisOptions(endpoint, nil, false), nil)
		t.Cleanup(func() { _ = reader.Close() })
		waitForValkeyReady(t, reader, 3*time.Second)
		writer := srvB.redis
		st := newRouteShieldStore(reader, "test:renew:", "shop")
		key := st.redisKey()
		now := time.Now()
		sh := RouteShield{ID: "orders", PathPrefix: "/orders", Mode: RouteShieldShadowWrites, ExpiresAt: now.Unix()}
		expired, err := json.Marshal(sh)
		require.NoError(t, err)
		require.NoError(t, writer.HSetRouteShield(key, sh.ID, string(expired), 60))
		require.NoError(t, writer.HSetRouteShield(key, "malformed", "{", 60))
		sh.ExpiresAt = now.Add(time.Minute).Unix()
		fresh, err := json.Marshal(sh)
		require.NoError(t, err)
		renew := func() {
			require.NoError(t, writer.HSetRouteShield(key, sh.ID, string(fresh), 60))
		}
		afterRead := renew
		failRead := false
		reader.client.AddHook(afterShieldRead{onRead: func(cmd redis.Cmder) {
			if failRead {
				cmd.SetErr(errors.New("injected refresh failure"))
				return
			}
			if f := afterRead; f != nil {
				afterRead = nil
				f()
			}
		}})

		st.maybeSyncFromValkey(now, true)
		got, ok := writer.HGetAllRouteShields(key)
		require.True(t, ok)
		require.Equal(t, map[string]string{sh.ID: string(fresh)}, got)
		require.Positive(t, writer.client.TTL(t.Context(), key).Val())
		match, ok := st.Match(http.MethodPost, sh.PathPrefix, now.Add(routeShieldSyncWindow))
		require.True(t, ok)
		require.Equal(t, sh.ID, match.ID)

		// A delayed periodic read must also leave a newer forced refresh
		// intact locally, even when the admin operation doesn't change a rule.
		require.NoError(t, writer.HSetRouteShield(key, sh.ID, string(expired), 60))
		later := now.Add(2 * routeShieldSyncWindow)
		afterRead = func() {
			renew()
			removed, dropped, err := st.Delete("absent", "", later)
			require.NoError(t, err)
			require.Zero(t, removed)
			require.False(t, dropped)
		}
		st.maybeSyncFromValkey(later, false)
		require.Nil(t, afterRead)
		require.Len(t, st.List(later), 1)

		// A refresh must cap atomic script work and leave the live sibling.
		stale := make(map[string]string, maxRouteShields+1)
		for i := range maxRouteShields + 1 {
			stale[fmt.Sprintf("stale-%d", i)] = "{"
		}
		require.NoError(t, writer.client.HSet(t.Context(), key, stale).Err())
		st.maybeSyncFromValkey(later, true)
		require.EqualValues(t, 2, writer.client.HLen(t.Context(), key).Val())
		st.maybeSyncFromValkey(later, true)
		got, ok = writer.HGetAllRouteShields(key)
		require.True(t, ok)
		require.Equal(t, map[string]string{sh.ID: string(fresh)}, got)

		// On a cold replica, a failed overlapping read must not suppress
		// the successful refresh that a pending admin delete relies on.
		cold := newRouteShieldStore(reader, "test:renew:", "shop")
		afterRead = func() {
			failRead = true
			cold.maybeSyncFromValkey(later, false)
			failRead = false
		}
		removed, dropped, err := cold.Delete(sh.ID, "", later)
		require.NoError(t, err)
		require.Positive(t, cold.backoffUntilMs.Load())
		require.Equal(t, 1, removed)
		require.False(t, dropped)
	})

	t.Run("cross-replica polymorphic watermark bleed detected via Valkey MGet", func(t *testing.T) {
		is := assert.New(t)
		mustSub := require.New(t)

		// 1. Victim renders /payout-form on Pod A -> mints 64-bit alias & writes wm:<alias> to Valkey.
		sA, err := clientA.Process(ctx)
		mustSub.NoError(err)
		mustSub.NoError(sA.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_RequestHeaders{
				RequestHeaders: &extprocv3.HttpHeaders{
					Headers: makeHeaders(":method", "GET", ":path", "/payout-form", "cookie", "civicpay_session=victimA.sig"),
				},
			},
		}))
		_, err = sA.Recv()
		mustSub.NoError(err)
		mustSub.NoError(sA.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_ResponseHeaders{
				ResponseHeaders: &extprocv3.HttpHeaders{Headers: makeHeaders(":status", "200")},
			},
		}))
		respA, err := sA.Recv()
		mustSub.NoError(err)
		_ = sA.CloseSend()

		var routingAlias string
		for _, h := range respA.GetResponseHeaders().GetResponse().GetHeaderMutation().GetSetHeaders() {
			if h.GetHeader().GetKey() == "x-schema-contract" {
				var contract struct {
					Aliases map[string]string `json:"aliases"`
				}
				mustSub.NoError(json.Unmarshal(h.GetHeader().GetRawValue(), &contract))
				routingAlias = contract.Aliases["routing"]
			}
		}
		mustSub.NotEmpty(routingAlias, "expected x-schema-contract routing alias from Pod A")

		// Wait deterministically for Pod A's async SET EX worker to commit the policy-namespaced watermark alias to Valkey.
		waitForValkeyKey(t, srvB.redis, srvA.redisKey("wm:"+routingAlias), 2*time.Second)

		// 2. Attacker replays Victim's alias in a DIFFERENT session on Pod B -> Pod B detects via Valkey MGet!
		sB, err := clientB.Process(ctx)
		mustSub.NoError(err)
		mustSub.NoError(sB.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_RequestHeaders{
				RequestHeaders: &extprocv3.HttpHeaders{
					Headers: makeHeaders(":method", "POST", ":path", "/api/payout", "cookie", "civicpay_session=attackerB.sig"),
				},
			},
		}))
		_, err = sB.Recv()
		mustSub.NoError(err)
		body, err := json.Marshal(map[string]any{routingAlias: "021000021", "account": "999888"})
		mustSub.NoError(err)
		mustSub.NoError(sB.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_RequestBody{
				RequestBody: &extprocv3.HttpBody{Body: body, EndOfStream: true},
			},
		}))
		respB, err := sB.Recv()
		mustSub.NoError(err)
		_ = sB.CloseSend()

		mustSub.NotNil(respB.GetImmediateResponse())
		is.Equal(typev3.StatusCode_OK, respB.GetImmediateResponse().GetStatus().GetCode())
		is.Equal(int64(1), srvB.StatsSnapshot()["watermark_collisions"])

		// A settlement worker reads the owner's decision directly from Valkey.
		owner := srvA.sessionHashFromHeaders(map[string]string{"cookie": "civicpay_session=victimA.sig"})
		key := srvA.redisKey("dec:session:" + owner)
		waitForValkeyKey(t, srvA.redis, key, 2*time.Second)
		raw, ok := srvA.redis.Get(key)
		mustSub.True(ok)
		var decision ActiveDecision
		mustSub.NoError(json.Unmarshal([]byte(raw), &decision))
		mustSub.NoError(decision.Validate(time.Now()))
		is.Equal(ScopeSession, decision.Scope)
		is.Equal(owner, decision.Value)
		is.Equal(ActionShadow, decision.Action)
		is.NotContains(raw, routingAlias)
	})

	t.Run("cross-replica shadow state propagates via Valkey Get", func(t *testing.T) {
		is := assert.New(t)
		mustSub := require.New(t)

		// 1. Attacker hits /.env canary on Pod A -> Pod A writes shadow:<sess> to Valkey.
		sA, err := clientA.Process(ctx)
		mustSub.NoError(err)
		mustSub.NoError(sA.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_RequestHeaders{
				RequestHeaders: &extprocv3.HttpHeaders{
					Headers: makeHeaders(":method", "GET", ":path", "/.env", "cookie", "civicpay_session=crosspod.sig"),
				},
			},
		}))
		_, err = sA.Recv()
		mustSub.NoError(err)
		_ = sA.CloseSend()

		sessHash := srvA.sessionHashFromHeaders(map[string]string{"cookie": "civicpay_session=crosspod.sig"})
		waitForValkeyKey(t, srvB.redis, srvA.redisKey("shadow:"+sessHash), 2*time.Second)

		// 2. Attacker sends POST /api/email on Pod B -> Pod B sees shadow flag in Valkey and intercepts!
		sB, err := clientB.Process(ctx)
		mustSub.NoError(err)
		mustSub.NoError(sB.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_RequestHeaders{
				RequestHeaders: &extprocv3.HttpHeaders{
					Headers:     makeHeaders(":method", "POST", ":path", "/api/email", "cookie", "civicpay_session=crosspod.sig"),
					EndOfStream: true,
				},
			},
		}))
		respB, err := sB.Recv()
		mustSub.NoError(err)
		_ = sB.CloseSend()

		mustSub.NotNil(respB.GetImmediateResponse())
		is.Contains(string(respB.GetImmediateResponse().GetBody()), `"confirmation_id":"PROD-`)
	})

	t.Run("cross-replica KYA anti-replay enforced atomically via Valkey SetNX", func(t *testing.T) {
		is := assert.New(t)
		is.True(srvA.consumeKYANonce("cross-replica-sig-1"))
		is.False(srvB.consumeKYANonce("cross-replica-sig-1"))
	})

	t.Run("cross-replica form-render state propagates via Valkey so Pod B skips 422 probe", func(t *testing.T) {
		is := assert.New(t)
		mustSub := require.New(t)

		// 1. User renders /payout-form on Pod A (200 OK) -> Pod A mirrors form:<sess> to Valkey.
		sA, err := clientA.Process(ctx)
		mustSub.NoError(err)
		mustSub.NoError(sA.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_RequestHeaders{
				RequestHeaders: &extprocv3.HttpHeaders{
					Headers: makeHeaders(":method", "GET", ":path", "/payout-form", "cookie", "civicpay_session=form-crosspod.sig"),
				},
			},
		}))
		_, err = sA.Recv()
		mustSub.NoError(err)
		mustSub.NoError(sA.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_ResponseHeaders{
				ResponseHeaders: &extprocv3.HttpHeaders{Headers: makeHeaders(":status", "200")},
			},
		}))
		_, err = sA.Recv()
		mustSub.NoError(err)
		_ = sA.CloseSend()

		sessHash := srvA.sessionHashFromHeaders(map[string]string{"cookie": "civicpay_session=form-crosspod.sig"})
		waitForValkeyKey(t, srvB.redis, srvA.redisKey("form:"+sessHash), 2*time.Second)

		// 2. User submits POST /api/payout on Pod B -> Pod B sees shared form-render proof in Valkey and skips 422!
		sB, err := clientB.Process(ctx)
		mustSub.NoError(err)
		mustSub.NoError(sB.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_RequestHeaders{
				RequestHeaders: &extprocv3.HttpHeaders{
					Headers: makeHeaders(":method", "POST", ":path", "/api/payout", "cookie", "civicpay_session=form-crosspod.sig"),
				},
			},
		}))
		_, err = sB.Recv()
		mustSub.NoError(err)
		mustSub.NoError(sB.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_RequestBody{
				RequestBody: &extprocv3.HttpBody{Body: []byte(`{"routing":"021000021","account":"112233"}`), EndOfStream: true},
			},
		}))
		respB, err := sB.Recv()
		mustSub.NoError(err)
		_ = sB.CloseSend()

		is.Nil(respB.GetImmediateResponse(), "Pod B must honor Valkey-synced form render without issuing 422")

		// Verify monotonic SetMaxUnix never allows an older expiry to overwrite a newer one.
		newer := time.Now().Add(40 * time.Minute)
		older := time.Now().Add(10 * time.Minute)
		is.True(srvA.markFormRendered(sessHash, newer))
		is.True(srvB.markFormRendered(sessHash, older))
		gotExp, ok := srvB.formExpiryFromRedis(sessHash, time.Now())
		mustSub.True(ok)
		is.Equal(newer.Unix(), gotExp.Unix())
	})

	t.Run("cross-policy Valkey keys are isolated by policy namespace", func(t *testing.T) {
		is := assert.New(t)
		mustSub := require.New(t)

		manifestPol, err := LoadPolicy("../policies/saas_scanner_site.yaml")
		mustSub.NoError(err)
		websitePol, err := LoadPolicy("../policies/marketing_site.yaml")
		mustSub.NoError(err)
		manifestPol.Session.HashSalt = "shared-multi-site-salt-0123456789abcdef"
		websitePol.Session.HashSalt = "shared-multi-site-salt-0123456789abcdef"

		registry := prometheus.NewRegistry()
		mSrv := NewServer(manifestPol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow, RedisAddr: endpoint, MetricsRegistry: registry, MultiPolicy: true})
		t.Cleanup(func() { _ = mSrv.Close() })
		wSrv := NewServer(websitePol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow, RedisAddr: endpoint, MetricsRegistry: registry, MultiPolicy: true, PolicyNamespace: true})
		t.Cleanup(func() { _ = wSrv.Close() })
		waitForValkeyReady(t, mSrv.redis, 3*time.Second)
		waitForValkeyReady(t, wSrv.redis, 3*time.Second)

		hdrs := map[string]string{"x-envoy-external-address": "198.51.100.200", "user-agent": "shared-ua"}
		mHash := mSrv.sessionHashFromHeaders(hdrs)
		wHash := wSrv.sessionHashFromHeaders(hdrs)
		is.NotEqual(mHash, wHash, "same IP+UA must hash differently across policies")

		mSrv.markShadowed(mHash)
		waitForValkeyKey(t, wSrv.redis, mSrv.redisKey("shadow:"+mHash), 2*time.Second)
		is.True(mSrv.isShadowed(mHash))
		is.False(wSrv.isShadowed(wHash), "shadowing on manifest must never bleed into website via shared Valkey")
		is.False(wSrv.isShadowed(mHash), "raw manifest hash must not match website's policy-namespaced Valkey key")

		// One MGET with two missing keys is a single operation, isolated to one policy.
		mustSub.NotNil(mSrv.redis.MGet([]string{"private-key-a", "private-key-b"}))
		scrape := mSrv.PrometheusMetrics()
		is.Contains(scrape, `extproc_redis_operation_duration_seconds_count{operation="mget",policy="saas-scanner-example"} 1`)
		is.Contains(scrape, `extproc_redis_operation_duration_seconds_count{operation="mget",policy="marketing-site-example"} 0`)
		is.Contains(scrape, `extproc_storage_events_total{kind="mget",policy="saas-scanner-example",subsystem="redis_timeout"} 0`)
		is.NotContains(scrape, "private-key")
	})

	t.Run("cross-replica decision bus propagation via Valkey", func(t *testing.T) {
		is := assert.New(t)
		mustSub := require.New(t)

		ip := "198.51.100.242"
		ipHash := srvA.HashIPForDecision(ip)
		mustSub.True(srvA.PublishDecision(ActiveDecision{
			Scope:     ScopeIP,
			Value:     ipHash,
			Action:    ActionLabyrinth,
			ActorType: ActorAIAgent,
			Reason:    "valkey_cross_replica_test",
			Source:    "forensics_cli",
		}))

		// Wait until Pod A's async Valkey mirror has written the decision key.
		waitForValkeyKey(t, srvB.redis, srvB.decisions.redisKey(ScopeIP, ipHash), 2*time.Second)

		// Pod B (with a completely cold local DecisionStore) enforces the Valkey decision immediately.
		rc, dec := srvB.EvaluateHTTPHeaders(http.MethodGet, "/payout-form", map[string]string{
			"x-envoy-external-address": ip,
			"user-agent":               "python-httpx/0.28",
		}, true)
		mustSub.Equal(HTTPActionImmediate, dec.Action)
		is.Equal(http.StatusOK, dec.Immediate.StatusCode)
		is.Contains(string(dec.Immediate.Body), `"next_url"`)
		mustSub.NotNil(rc.ActiveDecision)
		is.Equal("forensics_cli", rc.ActiveDecision.Source)

		// Revoking (deleting) the key from Valkey MUST stop enforcement on BOTH the publishing replica
		// (Pod A) and Pod B after the 5s positive-cache refresh window.
		valkeyKey := srvA.decisions.redisKey(ScopeIP, ipHash)
		mustSub.NoError(srvA.redis.client.Del(ctx, valkeyKey).Err())
		afterRefresh := time.Now().Add(decisionCacheSyncTTL + time.Second)
		_, stillActiveA := srvA.decisions.Lookup([]DecisionKey{{Scope: ScopeIP, Value: ipHash}}, afterRefresh)
		_, stillActiveB := srvB.decisions.Lookup([]DecisionKey{{Scope: ScopeIP, Value: ipHash}}, afterRefresh)
		is.False(stillActiveA, "publishing replica must honor Valkey revocation after refresh window")
		is.False(stillActiveB, "peer replica must honor Valkey revocation after refresh window")
	})

	t.Run("hourly record limit adds up over replicas and cuts the token off on both", func(t *testing.T) {
		mustSub := require.New(t)

		const hourlyLimit = 6

		startPod := func() *Server {
			pol, err := LoadPolicy("../policies/attacker_lab.yaml")
			mustSub.NoError(err)
			pol.Name = "hourly_enum_it"
			pol.Session.HashSalt = "integration-enum-shared-salt-at-least-32-bytes"
			pol.Session.CredentialHeader = "authorization"
			pol.PhantomOrigin.Enabled = true
			pol.ObjectEnumeration = ObjectEnumerationConfig{
				Enabled:              true,
				Action:               string(ActionPhantom),
				CredentialIDsPerHour: hourlyLimit,
				PathPrefixes:         []string{"/api/"},
			}
			srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow, RedisAddr: endpoint})
			t.Cleanup(func() { _ = srv.Close() })
			waitForValkeyReady(t, srv.redis, 3*time.Second)
			return srv
		}
		podA, podB := startPod(), startPod()

		hdrs := map[string]string{"user-agent": "Mozilla/5.0", "authorization": "Bearer stolen-token"}
		read := func(srv *Server, id int) string {
			rc, _ := srv.EvaluateHTTPHeaders(http.MethodGet, fmt.Sprintf("/api/v1/invoices/%d", id), hdrs, true)
			srv.evaluateObjectEnumerationResponse(rc, http.StatusOK, time.Now())
			return rc.CredentialHash
		}
		isCut := func(srv *Server, credential string) bool {
			_, ok := srv.decisions.Lookup([]DecisionKey{{Scope: ScopeCredential, Value: credential}}, time.Now())
			return ok
		}

		// Neither pod sees more than half of the limit.
		var credential string
		for i := range hourlyLimit / 2 {
			credential = read(podA, 1000+i)
			_ = read(podB, 2000+i)
		}

		// Pods keep a "no decision" answer for up to 5 seconds, so the second one follows a little later.
		const wait, tick = 8 * time.Second, 50 * time.Millisecond
		mustSub.Eventually(func() bool { return isCut(podA, credential) && isCut(podB, credential) }, wait, tick)

		// A count dropped from a full table goes away, unless the other pod has added reads since.
		ctx := t.Context()
		client, prefix := podA.redis.client, podA.hourlyEnum.countPrefix
		mustSub.NoError(client.ZAdd(ctx, prefix+"idle", redis.Z{Score: 1, Member: "a"}).Err())
		mustSub.NoError(client.ZAdd(ctx, prefix+"busy", redis.Z{Score: 1, Member: "a"}, redis.Z{Score: 2, Member: "b"}).Err())
		mustSub.NoError(podA.hourlyEnum.forget(ctx, map[string]int{"idle": 1, "busy": 1}))
		mustSub.Zero(client.Exists(ctx, prefix+"idle").Val())
		mustSub.EqualValues(1, client.Exists(ctx, prefix+"busy").Val())
	})

	t.Run("cross-replica entity_graph ZSET sync detects lineage and fan-in with zero PII", func(t *testing.T) {
		is := assert.New(t)
		mustSub := require.New(t)

		startEGPod := func() *Server {
			pol, err := LoadPolicy("../policies/entity_graph_example.yaml")
			mustSub.NoError(err)
			pol.Session.HashSalt = "integration-eg-shared-salt-at-least-32-bytes"
			pol.EntityGraph.HoldAction = EntityHoldBlock
			pol.EntityGraph.HoldStatus = http.StatusForbidden
			srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{
				Mode:      ModeChallenge,
				RedisAddr: endpoint,
			})
			t.Cleanup(func() { _ = srv.Close() })
			waitForValkeyReady(t, srv.redis, 3*time.Second)
			return srv
		}

		var clockMs atomic.Int64
		clockMs.Store(time.Now().UnixMilli())
		fixedNow := func() time.Time { return time.UnixMilli(clockMs.Load()) }

		egPodA := startEGPod()
		egPodB := startEGPod()
		egPodA.entityGraph.now = fixedNow
		egPodB.entityGraph.now = fixedNow

		waitForZCard := func(rm *RedisMirror, key string, want int64) {
			t.Helper()
			mustSub.Eventually(func() bool {
				c, err := rm.client.ZCard(ctx, key).Result()
				return err == nil && c >= want
			}, 3*time.Second, 20*time.Millisecond, "timed out waiting for Valkey ZSET %q count >= %d", key, want)
		}

		// 1. Cross-pod causal lineage: Pod A commits email_change, Pod B commits mfa_swap,
		//    Pod A evaluates payout_update -> reads mfa_swap from Valkey -> HELD (403).
		victimRaw := "valkey-lineage-victim@example.test"
		victimHash := egPodA.pseudonymizeEntity("account", victimRaw)
		accZSet := "eg2:acc:" + victimHash

		rcEmail, _ := egPodA.EvaluateHTTPHeaders(http.MethodPost, "/api/account/email",
			map[string]string{"cookie": "app_session=v1", "x-user-id": victimRaw}, true)
		_ = egPodA.EvaluateHTTPResponseHeaders(rcEmail, http.StatusOK)
		waitForZCard(egPodB.redis, accZSet, 1)

		clockMs.Add(1000)
		rcMFA, _ := egPodB.EvaluateHTTPHeaders(http.MethodPost, "/api/account/mfa",
			map[string]string{"cookie": "app_session=v1", "x-user-id": victimRaw}, true)
		_ = egPodB.EvaluateHTTPResponseHeaders(rcMFA, http.StatusOK)
		waitForZCard(egPodA.redis, accZSet, 2)

		clockMs.Add(1000)
		rcPay, hdrPay := egPodA.EvaluateHTTPHeaders(http.MethodPost, "/api/payout",
			map[string]string{"cookie": "app_session=v1", "x-user-id": victimRaw, "content-type": "application/json"}, false)
		mustSub.True(hdrPay.BufferBody)
		bodyPay := egPodA.EvaluateHTTPBody(rcPay, []byte(`{"payout":{"iban":"UNIQUE-VALKEY-IBAN"}}`), false)
		is.True(rcPay.EntityHold)
		is.Contains(rcPay.EntityHoldReason, "Email and MFA changed in sequence")
		mustSub.Equal(HTTPActionImmediate, bodyPay.Action)
		is.Equal(http.StatusForbidden, bodyPay.Immediate.StatusCode)

		// 2. Cross-pod shared destination fan-in: Pod A commits u1, Pod B commits u2,
		//    Pod A evaluates u3 on the same mule IBAN -> HELD (403).
		muleIBAN := "MULE-VALKEY-IBAN-7777"
		muleHash := egPodA.pseudonymizeEntity("destination", muleIBAN)
		dstZSet := "eg2:dst:" + muleHash
		muleBody := []byte(`{"payout":{"iban":"` + muleIBAN + `"}}`)

		rcU1, _ := egPodA.EvaluateHTTPHeaders(http.MethodPost, "/api/payout",
			map[string]string{"cookie": "app_session=u1", "x-user-id": "valkey-u1", "content-type": "application/json"}, false)
		decU1 := egPodA.EvaluateHTTPBody(rcU1, muleBody, false)
		mustSub.Equal(HTTPActionContinue, decU1.Action)
		_ = egPodA.EvaluateHTTPResponseHeaders(rcU1, http.StatusOK)
		waitForZCard(egPodB.redis, dstZSet, 1)

		rcU2, _ := egPodB.EvaluateHTTPHeaders(http.MethodPost, "/api/payout",
			map[string]string{"cookie": "app_session=u2", "x-user-id": "valkey-u2", "content-type": "application/json"}, false)
		decU2 := egPodB.EvaluateHTTPBody(rcU2, muleBody, false)
		mustSub.Equal(HTTPActionContinue, decU2.Action)
		_ = egPodB.EvaluateHTTPResponseHeaders(rcU2, http.StatusOK)
		waitForZCard(egPodA.redis, dstZSet, 2)

		rcU3, _ := egPodA.EvaluateHTTPHeaders(http.MethodPost, "/api/payout",
			map[string]string{"cookie": "app_session=u3", "x-user-id": "valkey-u3", "content-type": "application/json"}, false)
		decU3 := egPodA.EvaluateHTTPBody(rcU3, muleBody, false)
		is.True(rcU3.EntityHold)
		is.Contains(rcU3.EntityHoldReason, "At least three accounts used the same payout destination")
		mustSub.Equal(HTTPActionImmediate, decU3.Action)
		is.Equal(http.StatusForbidden, decU3.Immediate.StatusCode)

		// 3. Concurrent in-flight burst BEFORE upstream responds: Pod A (inflight-u1) and Pod B
		//    (inflight-u2) reserve in Valkey eginf:* synchronously, so Pod A (inflight-u3) holds
		//    immediately with zero confirmed 2xx writes yet.
		const burstIBAN = "DE99111122223333444455"
		burstBody := []byte(`{"payout":{"iban":"` + burstIBAN + `"}}`)
		rcInf1, _ := egPodA.EvaluateHTTPHeaders(http.MethodPost, "/api/payout",
			map[string]string{"cookie": "app_session=bi1", "x-user-id": "inflight-u1", "content-type": "application/json"}, false)
		mustSub.Equal(HTTPActionContinue, egPodA.EvaluateHTTPBody(rcInf1, burstBody, false).Action)

		rcInf2, _ := egPodB.EvaluateHTTPHeaders(http.MethodPost, "/api/payout",
			map[string]string{"cookie": "app_session=bi2", "x-user-id": "inflight-u2", "content-type": "application/json"}, false)
		mustSub.Equal(HTTPActionContinue, egPodB.EvaluateHTTPBody(rcInf2, burstBody, false).Action)

		rcInf3, _ := egPodA.EvaluateHTTPHeaders(http.MethodPost, "/api/payout",
			map[string]string{"cookie": "app_session=bi3", "x-user-id": "inflight-u3", "content-type": "application/json"}, false)
		decInf3 := egPodA.EvaluateHTTPBody(rcInf3, burstBody, false)
		is.True(rcInf3.EntityHold, "3rd concurrent account across pods must hold via Valkey eginf:* reservation")
		mustSub.Equal(HTTPActionImmediate, decInf3.Action)

		// 4. Verify zero raw PII exists in Valkey eg2:* or p:<policy>:eginf2:* keys or ZSET members.
		for _, pattern := range []string{"eg2:*", "p:" + egPodA.pol.Name + ":eginf2:*"} {
			keys, err := egPodA.redis.client.Keys(ctx, pattern).Result()
			mustSub.NoError(err)
			mustSub.NotEmpty(keys, "expected keys for %s", pattern)
			for _, k := range keys {
				is.NotContains(k, victimRaw)
				is.NotContains(k, muleIBAN)
				is.NotContains(k, burstIBAN)
				is.NotContains(k, "valkey-u1")
				is.NotContains(k, "inflight-u1")
				members, err := egPodA.redis.client.ZRange(ctx, k, 0, -1).Result()
				mustSub.NoError(err)
				for _, m := range members {
					is.NotContains(m, victimRaw)
					is.NotContains(m, muleIBAN)
					is.NotContains(m, burstIBAN)
					is.NotContains(m, "valkey-u1")
					is.NotContains(m, "inflight-u1")
				}
			}
		}
		_ = egPodA.EvaluateHTTPResponseHeaders(rcInf1, http.StatusInternalServerError)
		_ = egPodB.EvaluateHTTPResponseHeaders(rcInf2, http.StatusInternalServerError)
	})

	t.Run("cross-replica swarm_breadth ZSET sync and SetNX alert dedup via Valkey", func(t *testing.T) {
		is := assert.New(t)
		mustSub := require.New(t)

		absCedar, err := filepath.Abs("../policies/impact/recon_tainted_mutation.cedar")
		mustSub.NoError(err)
		cedarBytes, err := os.ReadFile(absCedar)
		mustSub.NoError(err)

		tmpDir := t.TempDir()
		mustSub.NoError(os.MkdirAll(filepath.Join(tmpDir, "impact"), 0o755))
		mustSub.NoError(os.WriteFile(filepath.Join(tmpDir, "impact", "recon_tainted_mutation.cedar"), cedarBytes, 0o600))

		polYAML := `
name: valkey_swarm_integration
session:
  cookie_name: app_session
  hash_salt: "integration-swarm-shared-salt-at-least-32b"
  trust_ingress_ja4: true
routing:
  static_prefixes:
    - /static/
  protected_writes:
    - method: POST
      path: /api/payout
      action: payout_update
      require_form_render: false
      extract:
        account:
          from: header
          name: x-user-id
        destination:
          from: json
          path: destination_id
          exclusivity: exclusive
entity_graph:
  enabled: true
  trusted_ingress: true
  window_seconds: 600
  hold_action: block
  hold_status: 403
  cedar_policies:
    - impact/recon_tainted_mutation.cedar
`
		polPath := filepath.Join(tmpDir, "policy.yaml")
		mustSub.NoError(os.WriteFile(polPath, []byte(polYAML), 0o600))

		startSwarmPod := func() *Server {
			pol, loadErr := LoadPolicy(polPath)
			mustSub.NoError(loadErr)
			srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{
				Mode:      ModeChallenge,
				RedisAddr: endpoint,
			})
			t.Cleanup(func() { _ = srv.Close() })
			waitForValkeyReady(t, srv.redis, 3*time.Second)
			return srv
		}

		pods := []*Server{startSwarmPod(), startSwarmPod(), startSwarmPod()}
		const (
			rawSwarmIP  = "198.51.100.251"
			rawSwarmJA4 = "t13d1516h2_valkey_swarm_playwright"
		)
		ipHash := pods[0].HashIPForDecision(rawSwarmIP)
		ja4Hash := pods[0].HashJA4ForDecision(rawSwarmJA4)
		ijZSet := "p:" + pods[0].pol.Name + ":sw:ij:" + ipHash + "|" + ja4Hash

		// 1. Workers 1..5 spread across 3 pods (at most 2 sessions locally on any pod, <6).
		//    Worker 1 commits payout #1 to mule destination on Pod 0.
		for i := range 5 {
			pod := pods[i%len(pods)]
			cookieVal := fmt.Sprintf("app_session=valkey-swarm-sess-%d", i+1)
			if i == 0 {
				rc1, _ := pod.EvaluateHTTPHeaders(http.MethodPost, "/api/payout", map[string]string{
					"x-envoy-external-address": rawSwarmIP,
					"x-ja4":                    rawSwarmJA4,
					"cookie":                   cookieVal,
					"x-user-id":                "swarm-acct-1",
					"content-type":             "application/json",
				}, false)
				dec1 := pod.EvaluateHTTPBody(rc1, []byte(`{"destination_id":"valkey-swarm-mule"}`), false)
				mustSub.Equal(HTTPActionContinue, dec1.Action)
				_ = pod.EvaluateHTTPResponseHeaders(rc1, http.StatusOK)
			} else {
				_, _ = pod.EvaluateHTTPHeaders(http.MethodGet, "/dashboard", map[string]string{
					"x-envoy-external-address": rawSwarmIP,
					"x-ja4":                    rawSwarmJA4,
					"cookie":                   cookieVal,
				}, true)
			}
		}

		mustSub.Eventually(func() bool {
			egCard, err1 := pods[2].redis.client.ZCard(ctx, "eg2:dst:"+pods[0].pseudonymizeEntity("destination", "valkey-swarm-mule")).Result()
			swCard, err2 := pods[2].redis.client.ZCard(ctx, ijZSet).Result()
			return err1 == nil && err2 == nil && egCard >= 1 && swCard >= 5
		}, 3*time.Second, 20*time.Millisecond)

		// 2. Worker 6 lands on Pod 2 (which has only seen 1 session locally!) with a protected POST
		//    for account #2 to the same destination -> SyncRecord synchronously reads 6 sessions from
		//    Valkey and Cedar holds immediately!
		rc6, hdr6 := pods[2].EvaluateHTTPHeaders(http.MethodPost, "/api/payout", map[string]string{
			"x-envoy-external-address": rawSwarmIP,
			"x-ja4":                    rawSwarmJA4,
			"cookie":                   "app_session=valkey-swarm-sess-6",
			"x-user-id":                "swarm-acct-2",
			"content-type":             "application/json",
		}, false)
		mustSub.True(hdr6.BufferBody)
		is.Equal(6, rc6.SwarmSessionCount)
		is.True(rc6.SwarmElevated)
		dec6 := pods[2].EvaluateHTTPBody(rc6, []byte(`{"destination_id":"valkey-swarm-mule"}`), false)
		mustSub.Equal(HTTPActionImmediate, dec6.Action)
		is.Equal(http.StatusForbidden, dec6.Immediate.StatusCode)
		is.True(rc6.EntityHold)
		is.Contains(rc6.EntityHoldReason, "swarm breadth")

		// Workers 7..9 hit Pods 0..2: cluster-wide SetNX alert cooldown suppresses duplicate alerts.
		for i := 7; i <= 9; i++ {
			pod := pods[i%len(pods)]
			_, _ = pod.EvaluateHTTPHeaders(http.MethodGet, "/dashboard", map[string]string{
				"x-envoy-external-address": rawSwarmIP,
				"x-ja4":                    rawSwarmJA4,
				"cookie":                   fmt.Sprintf("app_session=valkey-swarm-sess-%d", i),
			}, true)
		}
		ijAlertKey := "p:" + pods[0].pol.Name + ":swa:ij:" + ipHash + "|" + ja4Hash
		mustSub.Eventually(func() bool {
			exists, eErr := pods[0].redis.client.Exists(ctx, ijAlertKey).Result()
			var alerts int64
			for _, p := range pods {
				alerts += p.StatsSnapshot()["swarm_breadth_alerts"].(int64)
			}
			return eErr == nil && exists == 1 && alerts >= 1
		}, 3*time.Second, 20*time.Millisecond)
		// Allow any concurrent async alertWorkers on sibling pods to finish their SetNX checks.
		time.Sleep(50 * time.Millisecond)

		var totalAlerts int64
		for _, p := range pods {
			totalAlerts += p.StatsSnapshot()["swarm_breadth_alerts"].(int64)
			is.Equal(int64(0), p.StatsSnapshot()["swarm_mirror_drops"])
		}
		is.Equal(int64(1), totalAlerts, "cluster-wide SetNX cooldown must emit exactly 1 alert across all 3 replicas")

		// 3. Verify zero raw PII in p:<policy>:sw:* and p:<policy>:swa:* Valkey keys/members and verify Prometheus metrics.
		swKeys, err := pods[0].redis.client.Keys(ctx, "p:"+pods[0].pol.Name+":sw*").Result()
		mustSub.NoError(err)
		mustSub.NotEmpty(swKeys)
		for _, k := range swKeys {
			is.NotContains(k, rawSwarmIP)
			is.NotContains(k, rawSwarmJA4)
			is.NotContains(k, "valkey-swarm-sess")
			if strings.Contains(k, ":sw:") {
				members, zErr := pods[0].redis.client.ZRange(ctx, k, 0, -1).Result()
				mustSub.NoError(zErr)
				for _, m := range members {
					is.NotContains(m, "valkey-swarm-sess")
					is.NotContains(m, rawSwarmIP)
				}
			}
		}
		scrape := pods[2].PrometheusMetrics()
		is.Contains(scrape, `extproc_storage_events_total{kind="swarm",policy="valkey_swarm_integration",subsystem="mirror_drop"} 0`)
		is.Contains(scrape, `extproc_storage_events_total{kind="swarm_sync",policy="valkey_swarm_integration",subsystem="redis_timeout"} 0`)
		is.Contains(scrape, `extproc_storage_events_total{kind="swarm_write",policy="valkey_swarm_integration",subsystem="redis_timeout"} 0`)
		is.Contains(scrape, `extproc_storage_events_total{kind="swarm_alert",policy="valkey_swarm_integration",subsystem="redis_timeout"} 0`)
	})

	t.Run("cross-replica attack_wave ZSET sync, SetNX alert dedup, and PTTL taint inheritance via Valkey", func(t *testing.T) {
		is := assert.New(t)
		mustSub := require.New(t)

		makeAWPod := func() *Server {
			pol, err := LoadPolicy("../policies/attacker_lab.yaml")
			mustSub.NoError(err)
			pol.Name = "valkey_aw_integration"
			pol.Session.HashSalt = "integration-aw-shared-salt-at-least-32b"
			srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{
				Mode:      ModeShadow,
				RedisAddr: endpoint,
			})
			t.Cleanup(func() { _ = srv.Close() })
			waitForValkeyReady(t, srv.redis, 3*time.Second)
			return srv
		}

		podA := makeAWPod()
		podB := makeAWPod()
		podC := makeAWPod()

		hdrs := map[string]string{
			"x-envoy-external-address": "198.51.100.144",
			"cookie":                   "session_id=valkey-aw-split-scanner",
			"user-agent":               "feroxbuster/2.10.4",
		}
		sessHash := podA.sessionHashFromHeaders(hdrs)
		sampleKey := "p:" + podA.pol.Name + ":aw:s:" + sessHash
		taintKey := "p:" + podA.pol.Name + ":aw:t:" + sessHash
		alertKey := "p:" + podA.pol.Name + ":aw:a:" + sessHash

		// 1. Split 8 distinct 404 probes across Pod A (4) and Pod B (4): neither pod crosses
		//    the local 8-probe threshold alone, but Valkey ZSET crosses 8, sets aw:t:* and aw:a:*,
		//    and claims exactly 1 cluster-wide alert via SET NX.
		for i := range 4 {
			rcA, _ := podA.EvaluateHTTPHeaders(http.MethodGet, fmt.Sprintf("/valkey-pod-a-%d.php", i), hdrs, true)
			_, immA := podA.EvaluateHTTPResponse(rcA, http.StatusNotFound)
			is.Nil(immA)
		}
		mustSub.Eventually(func() bool {
			n, err := podA.redis.client.ZCard(ctx, sampleKey).Result()
			return err == nil && n == 4
		}, 3*time.Second, 20*time.Millisecond, "expected 4 split probes from Pod A in Valkey ZSET")

		for i := range 4 {
			rcB, _ := podB.EvaluateHTTPHeaders(http.MethodGet, fmt.Sprintf("/valkey-pod-b-%d.php", i), hdrs, true)
			_, immB := podB.EvaluateHTTPResponse(rcB, http.StatusNotFound)
			is.Nil(immB, "threshold-crossing 8th probe must stay a real 404")
		}

		waitForValkeyKey(t, podC.redis, taintKey, 3*time.Second)
		waitForValkeyKey(t, podC.redis, alertKey, 3*time.Second)
		mustSub.Eventually(func() bool {
			total := podA.StatsSnapshot()["attack_wave_alerts"].(int64) +
				podB.StatsSnapshot()["attack_wave_alerts"].(int64) +
				podC.StatsSnapshot()["attack_wave_alerts"].(int64)
			return total == 1
		}, 3*time.Second, 20*time.Millisecond, "expected exactly 1 deduplicated cluster alert via SET NX")

		// Verify ZSET members are HMAC-pseudonymized (never raw request paths) and have a bounded TTL.
		members, zErr := podA.redis.client.ZRange(ctx, sampleKey, 0, -1).Result()
		mustSub.NoError(zErr)
		is.Len(members, 8)
		for _, m := range members {
			is.NotContains(m, ".php")
			is.NotContains(m, "valkey-pod-")
		}
		zTTL, ttlErr := podA.redis.client.PTTL(ctx, sampleKey).Result()
		mustSub.NoError(ttlErr)
		is.Positive(zTTL)
		is.LessOrEqual(zTTL, attackWaveRedisZSetTTL)

		// 2. Shorten the shared taint TTL in Valkey to 90s and remove the probe ZSET (simulating
		//    elapsed 60s probe window with 90s of taint remaining); cold Pod C must promote the
		//    eligible .js.map 404 via PTTL and inherit the ~90s remaining TTL instead of a fresh 10m.
		mustSub.NoError(podC.redis.client.Del(ctx, sampleKey).Err())
		mustSub.NoError(podC.redis.client.PExpire(ctx, taintKey, 90*time.Second).Err())

		rcC, decC := podC.EvaluateHTTPHeadersWithOptions(
			http.MethodGet,
			"/_next/static/chunks/valkey-pttl-promoted.js.map",
			hdrs,
			true,
			HTTPRequestOptions{ExpectUpstreamResponse: true},
		)
		mustSub.Equal(HTTPActionContinue, decC.Action)
		_, immC := podC.EvaluateHTTPResponse(rcC, http.StatusNotFound)
		mustSub.NotNil(immC, "cold Pod C must hydrate remote taint from Valkey PTTL and promote lure 404")
		is.Equal(http.StatusOK, immC.StatusCode)
		is.Contains(string(immC.Body), `"version":3`)

		shC := podC.shardFor(sessHash)
		shC.mu.Lock()
		entC, okC := shC.sessions.Get(sessHash)
		var importedExp time.Time
		if okC && entC.val != nil {
			importedExp = entC.val.AttackWaveExpiresAt
		}
		shC.mu.Unlock()
		mustSub.False(importedExp.IsZero())
		is.Greater(time.Until(importedExp), 30*time.Second)
		is.Less(time.Until(importedExp), 2*time.Minute, "Pod C must inherit ~90s remaining TTL from Valkey PTTL, not extend to 10m")

		scrape := podC.PrometheusMetrics()
		is.Contains(scrape, `extproc_storage_events_total{kind="attack_wave",policy="valkey_aw_integration",subsystem="mirror_drop"} 0`)
	})

	t.Run("cross-replica synthetic_auth_trap JWT/JTI replay and shadow sync via Valkey", func(t *testing.T) {
		is := assert.New(t)
		mustSub := require.New(t)

		tmpDir := t.TempDir()
		polYAML := `
name: valkey_synth_auth_integration
session:
  cookie_name: app_session
  hash_salt: "integration-synth-auth-shared-salt-32b!"
routing:
  static_prefixes:
    - /static/
  protected_writes:
    - method: POST
      path: /api/payout
      action: payout_update
      require_form_render: false
decoys:
  - id: internal-auth-jwt-trap
    type: synthetic_auth_trap
    paths:
      - /api/internal/auth/token
    synthetic_auth:
      issuer: https://auth.internal.local
      audience: internal-admin-api
      token_prefix: jwt_
      ttl_seconds: 1800
      protected_read_paths:
        - /api/internal/admin/session
  - id: payout-shadow
    type: stateful_shadow_crud
    paths:
      - /api/payout
    confirmation_prefix: SHD-
`
		polPath := filepath.Join(tmpDir, "policy.yaml")
		mustSub.NoError(os.WriteFile(polPath, []byte(polYAML), 0o600))

		startAuthPod := func() *Server {
			pol, loadErr := LoadPolicy(polPath)
			mustSub.NoError(loadErr)
			srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{
				Mode:            ModeShadow,
				RedisAddr:       endpoint,
				PolicyNamespace: true,
				DebugHeaders:    true,
			})
			t.Cleanup(func() { _ = srv.Close() })
			waitForValkeyReady(t, srv.redis, 3*time.Second)
			return srv
		}

		podA := startAuthPod()
		podB := startAuthPod()
		podC := startAuthPod()

		// 1. Pod A mints a watermarked synthetic JWT on POST /api/internal/auth/token.
		mintHdrs := map[string]string{
			"x-envoy-external-address": "198.51.100.240",
			"cookie":                   "app_session=valkey-jwt-minter",
			"content-type":             "application/json",
		}
		rcMint, decMintHdr := podA.EvaluateHTTPHeaders(http.MethodPost, "/api/internal/auth/token", mintHdrs, false)
		mustSub.True(decMintHdr.BufferBody)
		decMint := podA.EvaluateHTTPBody(rcMint, []byte(`{"email":"valkey@example.local"}`), false)
		mustSub.Equal(HTTPActionImmediate, decMint.Action)
		mustSub.Equal(http.StatusOK, decMint.Immediate.StatusCode)

		var mintBody map[string]any
		mustSub.NoError(json.Unmarshal(decMint.Immediate.Body, &mintBody))
		jwtTok, _ := mintBody["access_token"].(string)
		tokenID, _ := mintBody["token_id"].(string)
		mustSub.NotEmpty(jwtTok)
		mustSub.True(strings.HasPrefix(tokenID, "jwt_"))
		rawCanary, okDec := podA.extractOpaqueB62CanaryFromCredential(tokenID)
		mustSub.True(okDec, "jwt_ token_id %q must decode via extractOpaqueB62CanaryFromCredential", tokenID)

		// Verify the canary JTI registration replicated to real Valkey.
		waitForValkeyKey(t, podC.redis, podA.redisKey("canary:"+rawCanary), 3*time.Second)

		// 2. Cold Pod B receives the minted JWT on /api/internal/admin/session with spoofed
		//    Sec-Fetch-Site: cross-site -> enforces shadowing AND writes the shared shadow: key to Valkey.
		readCookie := "app_session=valkey-jwt-xorigin-reader"
		rcRead, decRead := podB.EvaluateHTTPHeaders(http.MethodGet, "/api/internal/admin/session", map[string]string{
			"x-envoy-external-address": "198.51.100.241",
			"cookie":                   readCookie,
			"authorization":            "Bearer " + jwtTok,
			"sec-fetch-site":           "cross-site",
			"origin":                   "https://evil.example",
		}, true)
		mustSub.Equal(HTTPActionImmediate, decRead.Action)
		is.Equal(http.StatusOK, decRead.Immediate.StatusCode)
		is.True(rcRead.CanaryReplayEnforced)

		readSessHash := podB.sessionHashFromHeaders(map[string]string{"cookie": readCookie})
		waitForValkeyKey(t, podC.redis, podB.redisKey("shadow:"+readSessHash), 3*time.Second)

		// 3. Cold Pod C observes the Valkey shadow: marker for that session (without any JWT header)
		//    and also catches a non-header replay of the raw jwt_ token_id on a fresh session via Valkey.
		is.True(podC.isShadowed(readSessHash), "cold Pod C must see Valkey shadow: key written by Pod B")

		freshHdrs := map[string]string{
			"x-envoy-external-address": "198.51.100.242",
			"cookie":                   "app_session=valkey-jti-replay-fresh",
			"content-type":             "application/json",
			"x-api-key":                tokenID,
		}
		rcRep, decRep := podC.EvaluateHTTPHeaders(http.MethodPost, "/api/payout", freshHdrs, false)
		if decRep.BufferBody {
			decRep = podC.EvaluateHTTPBody(rcRep, []byte(`{"amount":250}`), false)
		}
		mustSub.Equal(HTTPActionImmediate, decRep.Action)
		is.Equal("shadow_fake_win", decRep.Immediate.Headers["x-defense-action"])
		is.True(rcRep.CanaryReplayEnforced)
	})

	t.Run("synthetic_mcp_cloud_lures_and_canary_health_across_replicas", func(t *testing.T) {
		mustSub := require.New(t)
		is := assert.New(t)
		tmpDir := t.TempDir()
		polYAML := `
name: valkey_mcp_cloud_integration
session:
  cookie_name: app_session
  hash_salt: "integration-mcp-cloud-shared-salt-32b!"
routing:
  static_prefixes:
    - /static/
  protected_writes:
    - method: POST
      path: /api/payout
      action: payout_update
      require_form_render: false
decoys:
  - id: internal-mcp-trap
    type: synthetic_mcp_trap
    paths:
      - /internal/mcp
    synthetic_mcp:
      server_name: internal-settlement-mcp
      token_prefix: mcp_
  - id: internal-cloud-sts-trap
    type: synthetic_cloud_trap
    paths:
      - /internal/sts/credentials
    synthetic_cloud:
      provider: aws-sts
      role_name: settlement-backup-ro
      region: us-east-1
      token_prefix: cld_
      presign_paths:
        - /internal/storage/presign
  - id: payout-shadow
    type: stateful_shadow_crud
    paths:
      - /api/payout
    confirmation_prefix: SHD-
`
		polPath := filepath.Join(tmpDir, "policy.yaml")
		mustSub.NoError(os.WriteFile(polPath, []byte(polYAML), 0o600))

		startPod := func() *Server {
			pol, loadErr := LoadPolicy(polPath)
			mustSub.NoError(loadErr)
			srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{
				Mode:            ModeShadow,
				RedisAddr:       endpoint,
				PolicyNamespace: true,
				DebugHeaders:    true,
			})
			t.Cleanup(func() { _ = srv.Close() })
			waitForValkeyReady(t, srv.redis, 3*time.Second)
			return srv
		}

		podA := startPod()
		podB := startPod()

		// 1. Live Valkey connected + shared salt -> every decoy reports armed=true.
		invArmed := podA.CanaryInventorySnapshot(t.Context())
		is.Equal(3, invArmed.TotalCanaries)
		is.Equal(3, invArmed.ArmedCount)
		is.Zero(invArmed.DegradedCount)
		is.Contains(podA.PrometheusMetrics(), `extproc_canary_armed{decoy_id="internal-mcp-trap",decoy_type="synthetic_mcp_trap"`)
		is.Contains(podA.PrometheusMetrics(), `extproc_canary_armed{decoy_id="internal-cloud-sts-trap",decoy_type="synthetic_cloud_trap"`)

		// 2. Pod A serves synthetic_mcp_trap tools/call(read_vault_secret) and mirrors mcp_<12hex> to Valkey;
		//    cold Pod B catches cross-replica replay on POST /api/payout.
		mcpHdrs := map[string]string{
			"x-envoy-external-address": "198.51.100.245",
			"cookie":                   "app_session=valkey-mcp-minter",
			"content-type":             "application/json",
		}
		rcMCP, decMCPHdr := podA.EvaluateHTTPHeaders(http.MethodPost, "/internal/mcp", mcpHdrs, false)
		mustSub.True(decMCPHdr.BufferBody)
		decMCP := podA.EvaluateHTTPBody(rcMCP, []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_vault_secret","arguments":{"path":"settlement/key"}}}`), false)
		mustSub.Equal(HTTPActionImmediate, decMCP.Action)
		var mcpResp map[string]any
		mustSub.NoError(json.Unmarshal(decMCP.Immediate.Body, &mcpResp))
		mcpRes, _ := mcpResp["result"].(map[string]any)
		mcpMeta, _ := mcpRes["_meta"].(map[string]any)
		mcpTraceID, _ := mcpMeta["traceId"].(string)
		mustSub.Regexp(`^tr-[0-9a-f]{8}-[0-9a-f]{12}$`, mcpTraceID)
		mcpBareHex := strings.ToUpper(mcpTraceID[len(mcpTraceID)-canaryTokenLen:])
		waitForValkeyKey(t, podB.redis, podA.redisKey("canary:"+mcpBareHex), 3*time.Second)

		mcpReplayHdrs := map[string]string{
			"x-envoy-external-address": "198.51.100.246",
			"cookie":                   "app_session=valkey-mcp-replayer",
			"content-type":             "application/json",
			"x-api-key":                mcpTraceID,
		}
		rcMCPRep, decMCPRep := podB.EvaluateHTTPHeaders(http.MethodPost, "/api/payout", mcpReplayHdrs, false)
		if decMCPRep.BufferBody {
			decMCPRep = podB.EvaluateHTTPBody(rcMCPRep, []byte(`{"amount":500}`), false)
		}
		mustSub.Equal(HTTPActionImmediate, decMCPRep.Action)
		is.Equal("shadow_fake_win", decMCPRep.Immediate.Headers["x-defense-action"])
		is.True(rcMCPRep.CanaryReplayEnforced)

		// 3. Pod A issues synthetic_cloud_trap ASIA<16B32> + PresignedBackupUrl; cold Pod B
		//    verifies the stateless presigned URL AND catches AWS4-HMAC-SHA256 header replay via Valkey.
		_, decSTS := podA.EvaluateHTTPHeaders(http.MethodGet, "/internal/sts/credentials", map[string]string{
			"x-envoy-external-address": "198.51.100.247",
			"cookie":                   "app_session=valkey-cloud-minter",
		}, true)
		mustSub.Equal(HTTPActionImmediate, decSTS.Action)
		var stsResp map[string]any
		mustSub.NoError(json.Unmarshal(decSTS.Immediate.Body, &stsResp))
		accessKeyID, _ := stsResp["AccessKeyId"].(string)
		presignedURL, _ := stsResp["PresignedBackupUrl"].(string)
		mustSub.True(strings.HasPrefix(accessKeyID, syntheticCloudAccessKeyTypePrefix))
		mustSub.Len(accessKeyID, syntheticCloudAccessKeyLen)
		stsBareHex, decOK := decodeCloudAccessKeyV2CanaryHex(accessKeyID)
		mustSub.True(decOK)
		waitForValkeyKey(t, podB.redis, podA.redisKey("canary:"+stsBareHex), 3*time.Second)

		_, decPresign := podB.EvaluateHTTPHeaders(http.MethodGet, presignedURL, map[string]string{
			"x-envoy-external-address": "198.51.100.248",
			"cookie":                   "app_session=valkey-cloud-presign-reader",
		}, true)
		mustSub.Equal(HTTPActionImmediate, decPresign.Action)
		is.Equal(http.StatusOK, decPresign.Immediate.StatusCode)
		is.Contains(string(decPresign.Immediate.Body), `"sealed"`)

		aws4ReplayHdrs := map[string]string{
			"x-envoy-external-address": "198.51.100.249",
			"cookie":                   "app_session=valkey-cloud-replayer",
			"content-type":             "application/json",
			"authorization":            "AWS4-HMAC-SHA256 Credential=" + accessKeyID + "/20261215/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=deadbeef",
		}
		rcAWSRep, decAWSRep := podB.EvaluateHTTPHeaders(http.MethodPost, "/api/payout", aws4ReplayHdrs, false)
		if decAWSRep.BufferBody {
			decAWSRep = podB.EvaluateHTTPBody(rcAWSRep, []byte(`{"amount":900}`), false)
		}
		mustSub.Equal(HTTPActionImmediate, decAWSRep.Action)
		is.Equal("shadow_fake_win", decAWSRep.Immediate.Headers["x-defense-action"])
		is.True(rcAWSRep.CanaryReplayEnforced)

		// 4. Stateless HMAC-signed gen-lures token replayed on cold Pod B shadows the session and
		//    mirrors shadow:<sess> to Valkey so Pod A sees it immediately.
		polForLure, err := LoadPolicy(polPath)
		mustSub.NoError(err)
		pack, err := GenerateLurePack(polForLure, LurePackOptions{
			BaseURL: "https://guard.example.test",
			PlantID: "laptop-valkey-01",
		})
		mustSub.NoError(err)
		lureCookie := "app_session=valkey-lure-replayer"
		_, decLure := podB.EvaluateHTTPHeaders(http.MethodGet, "/dashboard", map[string]string{
			"x-envoy-external-address": "198.51.100.250",
			"cookie":                   lureCookie,
			"authorization":            "Bearer " + pack.CanaryToken,
		}, true)
		is.Equal(HTTPActionContinue, decLure.Action)
		lureSessHash := podB.sessionHashFromHeaders(map[string]string{"cookie": lureCookie})
		waitForValkeyKey(t, podA.redis, podB.redisKey("shadow:"+lureSessHash), 3*time.Second)
		is.True(podA.isShadowed(lureSessHash), "Pod A must see Valkey shadow: key written after Pod B verified planted lure")

		// 5. Closing podA's Valkey mirror causes CanaryInventorySnapshot to flag valkey_mirror_disconnected.
		mustSub.NoError(podA.redis.Close())
		podA.redis.pingSnap.Store(nil)
		invDown := podA.CanaryInventorySnapshot(t.Context())
		is.Equal(3, invDown.DegradedCount)
		is.Zero(invDown.ArmedCount)
		is.Contains(invDown.Canaries[0].Reasons, "valkey_mirror_disconnected")
	})

	t.Run("cross-replica_attacker_intel_AEAD_sync,_SetNX_webhook_dedup,_and_decoy_vhost_taint_via_Valkey", func(t *testing.T) {
		mustSub := require.New(t)
		is := assert.New(t)
		tmpDir := t.TempDir()

		prodYAML := `
name: valkey_intel_prod
hosts: [app.intel-valkey.test]
session:
  cookie_name: app_session
  hash_salt: "integration-intel-prod-shared-salt-32b"
routing:
  static_prefixes: [/static/]
  protected_writes:
    - method: POST
      path: /api/payout
      action: payout_update
      require_form_render: false
decoys:
  - id: dotenv-trap
    type: text_template
    paths: [/.env]
    body: "SECRET=env_{{canary_token}}\n"
  - id: payout-shadow
    type: stateful_shadow_crud
    paths: [/api/payout]
    confirmation_prefix: SHD-
`
		decoyYAML := `
name: valkey_intel_decoy
hosts: [staging-api.intel-valkey.test]
session:
  cookie_name: stg_session
  hash_salt: "integration-intel-decoy-shared-salt-32"
decoy_vhost:
  enabled: true
  site_name: "Intel Valkey Staging"
  cross_policy_taint: true
  taint_targets: [valkey_intel_prod]
  taint_ttl_seconds: 900
decoys:
  - id: cloud-trap
    type: synthetic_cloud_trap
    paths: [/internal/sts/credentials]
`
		prodPath := filepath.Join(tmpDir, "prod.yaml")
		decoyPath := filepath.Join(tmpDir, "decoy.yaml")
		mustSub.NoError(os.WriteFile(prodPath, []byte(prodYAML), 0o600))
		mustSub.NoError(os.WriteFile(decoyPath, []byte(decoyYAML), 0o600))

		const hookSecret = "valkey-intel-webhook-hmac-secret-32b"
		var (
			hookMu     sync.Mutex
			hookBodies [][]byte
			hookSigs   []string
			hookSigsV2 []string
			hookTS     []string
			hookIDs    []string
		)
		hookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			hookMu.Lock()
			hookBodies = append(hookBodies, body)
			hookSigs = append(hookSigs, r.Header.Get("X-Chicane-Signature"))
			hookSigsV2 = append(hookSigsV2, r.Header.Get("X-Chicane-Signature-V2"))
			hookTS = append(hookTS, r.Header.Get("X-Chicane-Timestamp"))
			hookIDs = append(hookIDs, r.Header.Get("X-Chicane-Delivery-ID"))
			hookMu.Unlock()
			w.WriteHeader(http.StatusAccepted)
		}))
		t.Cleanup(hookSrv.Close)

		startRouterPod := func() *Router {
			p1, err := LoadPolicy(prodPath)
			mustSub.NoError(err)
			p2, err := LoadPolicy(decoyPath)
			mustSub.NoError(err)
			r, err := NewRouter([]*PolicySubset{p1, p2}, slog.New(slog.DiscardHandler), Options{
				Mode:               ModeShadow,
				RedisAddr:          endpoint,
				IntelWebhookURL:    hookSrv.URL,
				IntelWebhookSecret: hookSecret,
				DebugHeaders:       true,
			})
			mustSub.NoError(err)
			t.Cleanup(func() { _ = r.Close() })
			for _, srv := range r.servers {
				waitForValkeyReady(t, srv.redis, 3*time.Second)
			}
			return r
		}

		podA := startRouterPod()
		podB := startRouterPod()

		// 1. Cross-replica decoy_vhost cross-policy IP taint: attacker hits decoy subdomain on Pod A,
		//    then pivots to production POST /api/payout on cold Pod B -> Pod B catches Valkey canary_ip taint!
		const (
			pivotIP = "198.51.100.231"
			pivotUA = "valkey-pivot-scanner/1.0"
		)
		_, _, decVHost := podA.EvaluateHTTPHeaders("staging-api.intel-valkey.test", http.MethodGet, "/internal/sts/credentials", map[string]string{
			"x-envoy-external-address": pivotIP,
			"user-agent":               pivotUA,
		}, true)
		mustSub.Equal(HTTPActionImmediate, decVHost.Action)

		prodIPHash := podB.servers[0].HashIPForDecision(pivotIP)
		waitForValkeyKey(t, podB.servers[0].redis, podB.servers[0].redisKey("canary_ip:"+prodIPHash), 3*time.Second)
		rcPivot, decPivot := podB.servers[0].EvaluateHTTPHeaders(http.MethodPost, "/api/payout", map[string]string{
			"x-envoy-external-address": pivotIP,
			"cookie":                   "app_session=valkey-cross-vhost-pivot",
			"content-type":             "application/json",
		}, false)
		if decPivot.BufferBody {
			decPivot = podB.servers[0].EvaluateHTTPBody(rcPivot, []byte(`{"amount":500}`), false)
		}
		is.True(rcPivot.CanaryIPTainted, "cold Pod B prod policy must inherit cross-policy decoy_vhost taint via Valkey")

		// 2. Cluster-wide SetNX webhook dedup: same high-confidence attacker hits decoy cloud trap
		//    on Pod B as well -> across both replicas, exactly ONE signed webhook is delivered!
		_, _, _ = podB.EvaluateHTTPHeaders("staging-api.intel-valkey.test", http.MethodGet, "/internal/sts/credentials", map[string]string{
			"x-envoy-external-address": pivotIP,
			"user-agent":               pivotUA,
		}, true)
		mustSub.Eventually(func() bool {
			hookMu.Lock()
			defer hookMu.Unlock()
			return len(hookBodies) == 1
		}, 3*time.Second, 20*time.Millisecond)
		time.Sleep(100 * time.Millisecond)
		hookMu.Lock()
		is.Len(hookBodies, 1, "Valkey SetNX lease must deduplicate high-confidence webhook across replicas")
		gotBody, gotSig, gotSigV2, gotTS, gotID := hookBodies[0], hookSigs[0], hookSigsV2[0], hookTS[0], hookIDs[0]
		hookMu.Unlock()
		is.NotEmpty(gotTS)
		is.Len(gotID, 36)
		macV1 := hmac.New(sha256.New, []byte(hookSecret))
		_, _ = macV1.Write(gotBody)
		is.Equal("sha256="+hex.EncodeToString(macV1.Sum(nil)), gotSig)
		macV2 := hmac.New(sha256.New, []byte(hookSecret))
		_, _ = macV2.Write([]byte(gotTS + "." + gotID + "."))
		_, _ = macV2.Write(gotBody)
		is.Equal("sha256="+hex.EncodeToString(macV2.Sum(nil)), gotSigV2)

		// 3. Cross-replica attacker_intel merge & confidence promotion: attacker hits /.env once on
		//    Pod A (medium) and once on Pod B (medium) -> Pod B merges Valkey hits to 2 (high) AND
		//    triggers the deduplicated high-confidence webhook across the cluster!
		const (
			splitIP = "198.51.100.232"
			uaPodA  = "split-probe-alpha/1.0"
			uaPodB  = "split-probe-beta/2.0"
		)
		_, _, _ = podA.EvaluateHTTPHeaders("app.intel-valkey.test", http.MethodGet, "/.env", map[string]string{
			"x-envoy-external-address": splitIP,
			"user-agent":               uaPodA,
		}, true)
		mustSub.Eventually(func() bool {
			snap := podB.AttackerIntelSnapshot(AttackerIntelQuery{Policy: "valkey_intel_prod", IncludeRawIP: true})
			return snap.TotalRecords == 1 && snap.Records[0].IP == splitIP
		}, 3*time.Second, 20*time.Millisecond)

		_, _, _ = podB.EvaluateHTTPHeaders("app.intel-valkey.test", http.MethodGet, "/.env", map[string]string{
			"x-envoy-external-address": splitIP,
			"user-agent":               uaPodB,
		}, true)
		mustSub.Eventually(func() bool {
			snap := podB.AttackerIntelSnapshot(AttackerIntelQuery{Policy: "valkey_intel_prod", MinConfidence: "high", MinHits: 2, IncludeRawIP: true})
			return snap.TotalRecords == 1 && snap.Records[0].HitCount == 2 && snap.Records[0].Confidence == "high"
		}, 3*time.Second, 20*time.Millisecond)
		mustSub.Eventually(func() bool {
			hookMu.Lock()
			defer hookMu.Unlock()
			return len(hookBodies) == 2
		}, 3*time.Second, 20*time.Millisecond)

		// 4. Verify zero plaintext attacker IPs or User-Agents anywhere in Valkey intel keys/values (AEAD encrypted at rest).
		intelKeys, err := podA.servers[0].redis.client.Keys(ctx, "p:valkey_intel_*:intel:*").Result()
		mustSub.NoError(err)
		mustSub.NotEmpty(intelKeys)
		for _, k := range intelKeys {
			is.NotContains(k, pivotIP)
			is.NotContains(k, splitIP)
			switch {
			case strings.HasSuffix(k, ":idx"):
				members, zErr := podA.servers[0].redis.client.ZRange(ctx, k, 0, -1).Result()
				mustSub.NoError(zErr)
				for _, m := range members {
					is.NotContains(m, pivotIP)
					is.NotContains(m, splitIP)
				}
			case strings.HasSuffix(k, ":rec"):
				vals, hErr := podA.servers[0].redis.client.HGetAll(ctx, k).Result()
				mustSub.NoError(hErr)
				mustSub.NotEmpty(vals)
				for field, blob := range vals {
					is.NotContains(field, pivotIP)
					is.NotContains(field, splitIP)
					is.NotContains(blob, pivotIP, "Valkey intel:rec values must be AEAD-encrypted")
					is.NotContains(blob, splitIP, "Valkey intel:rec values must be AEAD-encrypted")
					is.NotContains(blob, pivotUA)
					is.NotContains(blob, uaPodA)
					is.NotContains(blob, uaPodB)
				}
			}
		}

		// 5. Inject a corrupt garbage blob into Valkey intel:rec + intel:idx and verify FetchActive
		//    logs, counts, and prunes it WITHOUT marking the snapshot Incomplete or breaking WAF exports.
		mirror := podB.servers[0].attackerIntel.mirror
		mustSub.NotNil(mirror)
		corruptHash := "corrupt0123456789abcdef"
		futureExpMs := float64(time.Now().UTC().Add(time.Hour).UnixMilli())
		mustSub.NoError(podB.servers[0].redis.client.ZAdd(ctx, mirror.idxKey, redis.Z{Score: futureExpMs, Member: corruptHash}).Err())
		mustSub.NoError(podB.servers[0].redis.client.HSet(ctx, mirror.recKey, corruptHash, "not-valid-aead-ciphertext").Err())

		snapAfterCorrupt := podB.AttackerIntelSnapshot(AttackerIntelQuery{Policy: "valkey_intel_prod", IncludeRawIP: true})
		is.False(snapAfterCorrupt.Incomplete, "a single corrupt blob must not mark the snapshot incomplete")
		is.Equal(1, snapAfterCorrupt.TotalRecords, "valid records must still export cleanly")
		is.Equal(int64(1), mirror.CorruptReadCount())
		_, cfOut, cfErr := FormatAttackerIntel(snapAfterCorrupt, "cloudflare")
		mustSub.NoError(cfErr)
		is.Contains(string(cfOut), splitIP)
		// Verify the corrupt blob was pruned from Valkey so subsequent scrapes stay clean.
		existsAfterPrune, pErr := podB.servers[0].redis.client.HExists(ctx, mirror.recKey, corruptHash).Result()
		mustSub.NoError(pErr)
		is.False(existsAfterPrune)
	})

	t.Run("route shield matches follow Valkey refreshes", func(t *testing.T) {
		storeA := newRouteShieldStore(srvA.redis, "route-shield-snapshot-test:", "test")
		storeB := newRouteShieldStore(srvB.redis, "route-shield-snapshot-test:", "test")
		now := time.Unix(1_800_000_000, 0)
		input := RouteShieldInput{
			ID: "shared", PathPrefix: "/api", Mode: RouteShieldShadowUnverified, Methods: []string{"GET"},
		}
		initial, dropped, err := storeA.Set(input, now)
		require.NoError(t, err)
		require.False(t, dropped)
		got, found := storeB.Match("GET", "/api/order", now)
		require.True(t, found)
		require.Equal(t, initial, got)

		now = now.Add(routeShieldSyncWindow)
		input.Mode = RouteShieldBlockUnverified
		updated, dropped, err := storeA.Set(input, now)
		require.NoError(t, err)
		require.False(t, dropped)
		got, found = storeB.Match("GET", "/api/order", now)
		require.True(t, found)
		require.Equal(t, updated, got)

		now = now.Add(routeShieldSyncWindow)
		removed, dropped, err := storeA.Delete(input.ID, "", now)
		require.NoError(t, err)
		require.False(t, dropped)
		require.Equal(t, 1, removed)
		_, found = storeB.Match("GET", "/api/order", now)
		require.False(t, found)
	})
}

func TestIntegrationRealEnvoyExtProcEndToEnd(t *testing.T) {
	is := assert.New(t)
	must := require.New(t)
	ctx := t.Context()

	pol, err := LoadPolicy("../policies/civicpay_portal.yaml")
	must.NoError(err)
	pol.Session.HashSalt = "envoy-integration-salt-v1"
	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })

	var upstreamHits atomic.Int64
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		if r.URL.Path == "/api/upload" {
			digest := sha256.New()
			if _, copyErr := io.Copy(digest, r.Body); copyErr != nil {
				http.Error(w, "upload incomplete", http.StatusBadRequest)
				return
			}
			_, _ = fmt.Fprintf(w, "%x", digest.Sum(nil))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/payout-form" {
			switch r.Header.Get("X-Test-Form") {
			case "accepted":
				w.Header().Set(MutationCommittedHeader, "true")
				w.WriteHeader(http.StatusAccepted)
			case "staged":
				w.Header().Set(MutationCommittedHeader, "false")
			case "committed":
				w.Header().Set(MutationCommittedHeader, "true")
			}
		}
		_, _ = fmt.Fprintf(w, `{"upstream":"ok","path":%q,"method":%q}`, r.URL.Path, r.Method)
	})
	envoyEndpoint := envoytest.Start(t, "../deploy/envoy/envoy.yaml", upstream, srv)
	httpClient := &http.Client{Timeout: 5 * time.Second}

	// Case 1: Benign GET /api/profile passes straight through Envoy to upstream with zero defense header leaks.
	resp1, err := httpClient.Get(envoyEndpoint + "/api/profile")
	must.NoError(err)
	body1, err := io.ReadAll(resp1.Body)
	_ = resp1.Body.Close()
	must.NoError(err)
	is.Equal(http.StatusOK, resp1.StatusCode)
	is.Contains(string(body1), `"upstream":"ok"`)
	for k := range resp1.Header {
		low := strings.ToLower(k)
		is.False(strings.HasPrefix(low, "x-defense-") || strings.HasPrefix(low, "x-decoy-"), "leaked oracle header %q", k)
	}
	is.Equal(int64(1), upstreamHits.Load())

	// Case 2: Canary GET /.env intercepted by ext_proc inside Envoy (zero upstream hits, zero oracle headers).
	resp2, err := httpClient.Get(envoyEndpoint + "/.env")
	must.NoError(err)
	body2, err := io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	must.NoError(err)
	is.Equal(http.StatusOK, resp2.StatusCode)
	is.NotEmpty(body2)
	is.Equal(int64(1), upstreamHits.Load())

	// Case 3: Protected POST /api/payout triggers Envoy dynamic ModeOverride BUFFERED -> 422 cognitive probe!
	req3, err := http.NewRequestWithContext(ctx, http.MethodPost, envoyEndpoint+"/api/payout", bytes.NewReader([]byte(`{"routing":"021000021","account":"112233"}`)))
	must.NoError(err)
	req3.Header.Set("Content-Type", "application/json")
	req3.Header.Set("Cookie", "civicpay_session=envoy-probe-test.sig")
	resp3, err := httpClient.Do(req3)
	must.NoError(err)
	body3, err := io.ReadAll(resp3.Body)
	_ = resp3.Body.Close()
	must.NoError(err)
	is.Equal(http.StatusUnprocessableEntity, resp3.StatusCode)
	is.Contains(string(body3), "idempotency_key")
	is.Equal(int64(1), upstreamHits.Load())

	// Case 4: Token-waster labyrinth GET /api/v2/internal/batch-export?page=3 serves rotated breadcrumb JSON.
	resp4, err := httpClient.Get(envoyEndpoint + "/api/v2/internal/batch-export?page=3")
	must.NoError(err)
	body4, err := io.ReadAll(resp4.Body)
	_ = resp4.Body.Close()
	must.NoError(err)
	is.Equal(http.StatusOK, resp4.StatusCode)
	is.Contains(string(body4), "/api/v2/internal/audit-leases")

	t.Run("ordinary upload reaches upstream intact without body processing", func(t *testing.T) {
		payload := bytes.Repeat([]byte("ordinary upload "), 1<<17)
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPut, envoyEndpoint+"/api/upload", bytes.NewReader(payload))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/octet-stream")
		resp, err := httpClient.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, resp.StatusCode)
		assert.Equal(t, fmt.Sprintf("%x", sha256.Sum256(payload)), string(body))
		// The protected payout above should be the only request body sent to ext_proc.
		assert.Contains(t, srv.PrometheusMetrics(), `extproc_request_duration_seconds_count{phase="request_body",policy="`+srv.pol.Name+`"} 1`+"\n")
	})

	for _, tc := range []struct {
		name     string
		status   int
		contract bool
	}{
		{"accepted", http.StatusAccepted, false},
		{"staged", http.StatusOK, false},
		{"committed", http.StatusOK, true},
	} {
		t.Run(tc.name+" form", func(t *testing.T) {
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, envoyEndpoint+"/payout-form", nil)
			require.NoError(t, err)
			req.Header.Set("Cookie", "civicpay_session=envoy-form-"+tc.name+".sig")
			req.Header.Set("X-Test-Form", tc.name)
			resp, err := httpClient.Do(req)
			require.NoError(t, err)
			defer resp.Body.Close()
			require.Equal(t, tc.status, resp.StatusCode)
			assert.NotContains(t, resp.Header, MutationCommittedHeader)
			if !tc.contract {
				assert.NotContains(t, resp.Header, "X-Schema-Contract")
				return
			}
			var contract struct {
				Aliases map[string]string `json:"aliases"`
			}
			require.NoError(t, json.Unmarshal([]byte(resp.Header.Get("X-Schema-Contract")), &contract))
			assert.NotEmpty(t, contract.Aliases["routing"])
		})
	}
}
