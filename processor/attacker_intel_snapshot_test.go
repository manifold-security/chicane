package processor

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func localIntelFixture(n int) *Router {
	st := newAttackerIntelStore(nil)
	now := time.Now().UTC()
	for i := range n {
		id := fmt.Sprintf("%024x", i)
		rec := AttackerIntelRecord{
			Policy: "shop", IPHash: id,
			IP: fmt.Sprintf("11.0.%d.%d", i/256, i%256), CIDR: fmt.Sprintf("11.0.%d.0/24", i/256),
			Confidence: intelConfidenceMedium, HitCount: 1, Reasons: []string{"canary_replay"},
			UserAgents: []string{"synthetic"}, LastSeen: now.Add(-time.Duration(i) * time.Second), ExpiresAt: now.Add(time.Hour),
		}
		if i%16 == 0 {
			rec.Confidence = intelConfidenceHigh
			rec.HitCount = 3
		}
		enrichIntelRecordSummary(&rec)
		st.entries.Add(id, &attackerIntelEntry{record: rec})
	}
	return &Router{servers: []*Server{{pol: &PolicySubset{Name: "shop"}, attackerIntel: st}}}
}

func TestLocalIntelSnapshotIsolation(t *testing.T) {
	r := localIntelFixture(64)
	q := AttackerIntelQuery{Policy: "shop", MinHits: 2, MinConfidence: intelConfidenceHigh}
	snap := r.AttackerIntelSnapshot(q)
	require.False(t, snap.Incomplete)
	require.Equal(t, 4, snap.HighCount)
	require.Len(t, snap.Records, 4)
	for i, rec := range snap.Records {
		require.Empty(t, rec.IP)
		require.Empty(t, rec.CIDR)
		require.Equal(t, fmt.Sprintf("%024x", i*16), rec.IPHash)
		rec.UserAgents[0] = "mutated"
		rec.Reasons[0] = "mutated"
	}
	all := r.AttackerIntelSnapshot(AttackerIntelQuery{IncludeRawIP: true})
	require.Len(t, all.Records, 64)
	for _, rec := range all.Records {
		require.NotEmpty(t, rec.IP)
		require.NotEmpty(t, rec.CIDR)
		require.Equal(t, []string{"synthetic"}, rec.UserAgents)
		require.Equal(t, []string{"canary_replay"}, rec.Reasons)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	require.True(t, r.AttackerIntelSnapshotContext(ctx, q).Incomplete)
}

func TestLocalIntelSnapshotExclusions(t *testing.T) {
	r := localIntelFixture(4)
	store := r.servers[0].attackerIntel
	// The final export check still applies even when an address is present
	// in the local cache. Force compaction around two non-exportable entries.
	for i, ip := range []string{"127.0.0.1", "invalid"} {
		entry, ok := store.entries.Peek(fmt.Sprintf("%024x", i))
		require.True(t, ok)
		entry.record.IP = ip
	}
	expired, ok := store.entries.Peek(fmt.Sprintf("%024x", 2))
	require.True(t, ok)
	expired.record.ExpiresAt = time.Now().Add(-time.Second)
	snap := r.AttackerIntelSnapshot(AttackerIntelQuery{IncludeRawIP: true})
	require.Len(t, snap.Records, 1)
	require.Equal(t, "11.0.0.3", snap.Records[0].IP)
	require.Equal(t, 1, snap.MediumCount)
	empty := r.AttackerIntelSnapshot(AttackerIntelQuery{MinHits: 4})
	require.NotNil(t, empty.Records)
	require.Empty(t, empty.Records)
}

func BenchmarkLocalIntelSnapshot(b *testing.B) {
	r := localIntelFixture(maxTrackedAttackerIntel)
	for _, tc := range []struct {
		name string
		q    AttackerIntelQuery
		want int
	}{
		{"all", AttackerIntelQuery{IncludeRawIP: true}, maxTrackedAttackerIntel},
		{"high", AttackerIntelQuery{MinConfidence: intelConfidenceHigh}, maxTrackedAttackerIntel / 16},
		{"none", AttackerIntelQuery{MinHits: 10}, 0},
	} {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				snap := r.AttackerIntelSnapshot(tc.q)
				if snap.Incomplete || len(snap.Records) != tc.want {
					b.Fatalf("got %d records, incomplete=%v", len(snap.Records), snap.Incomplete)
				}
			}
		})
	}
}

// A sparse result should not hold the whole inventory's backing array.
func TestIntelSnapshotCompactResult(t *testing.T) {
	r := localIntelFixture(128)
	store := r.servers[0].attackerIntel
	for i := range 127 {
		entry, ok := store.entries.Peek(fmt.Sprintf("%024x", i))
		require.True(t, ok)
		entry.record.IP = "127.0.0.1"
	}
	snap := r.AttackerIntelSnapshot(AttackerIntelQuery{})
	require.Len(t, snap.Records, 1)
	require.Less(t, cap(snap.Records), 128)
}

func TestLocalIntelSnapshotLuredOnly(t *testing.T) {
	r := localIntelFixture(3)
	st := r.servers[0].attackerIntel
	// Earlier records may have a missing or stale derived flag. Filter on
	// the freshly enriched summary without changing the stored record.
	for i := range 3 {
		entry, ok := st.entries.Peek(fmt.Sprintf("%024x", i))
		require.True(t, ok)
		if i == 1 {
			entry.record.Lured = false
		} else {
			entry.record.Reasons = []string{"generic"}
		}
	}
	snap := r.AttackerIntelSnapshot(AttackerIntelQuery{LuredOnly: true})
	require.Len(t, snap.Records, 1)
	require.Equal(t, fmt.Sprintf("%024x", 1), snap.Records[0].IPHash)
	require.True(t, snap.Records[0].Lured)
	require.Empty(t, snap.Records[0].IP)
	require.Equal(t, 0, snap.HighCount)
	require.Equal(t, 1, snap.MediumCount)
	all := r.AttackerIntelSnapshot(AttackerIntelQuery{})
	require.Len(t, all.Records, 3)
	require.False(t, all.Records[0].Lured)
	require.True(t, all.Records[1].Lured)
	require.False(t, all.Records[2].Lured)
	stored, ok := st.entries.Peek(fmt.Sprintf("%024x", 1))
	require.True(t, ok)
	require.False(t, stored.record.Lured)
}
