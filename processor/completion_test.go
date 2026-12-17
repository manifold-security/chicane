package processor

import (
	"net/http"
	"strconv"
	"testing"
	"time"

	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var completionCases = []struct {
	name      string
	status    int
	committed string
	completed bool
}{
	{"accepted", http.StatusAccepted, "", false},
	{"staged", http.StatusOK, "false", false},
	{"coalesced", http.StatusCreated, "true, false", false},
	{"ok", http.StatusOK, "", true},
	{"created", http.StatusCreated, "true", true},
}

func TestResponseCompletionEvidence(t *testing.T) {
	for _, tc := range completionCases {
		t.Run(tc.name, func(t *testing.T) {
			client, srv := startTestExtProc(t, ModeShadow)
			headers := map[string]string{"cookie": "civicpay_session=completion", "user-agent": "Mozilla/5.0", "sec-fetch-site": "same-origin"}

			stream, err := client.Process(t.Context())
			require.NoError(t, err)
			require.NoError(t, stream.Send(&extprocv3.ProcessingRequest{
				Request: &extprocv3.ProcessingRequest_RequestHeaders{
					RequestHeaders: &extprocv3.HttpHeaders{Headers: makeHeaders(
						":method", http.MethodGet, ":path", "/payout-form", "cookie", headers["cookie"],
					), EndOfStream: true},
				},
			}))
			req, err := stream.Recv()
			require.NoError(t, err)
			require.NotNil(t, req.GetRequestHeaders())
			pairs := []string{":status", strconv.Itoa(tc.status)}
			if tc.committed != "" {
				pairs = append(pairs, mutationCommittedHeaderLower, tc.committed)
			}
			require.NoError(t, stream.Send(&extprocv3.ProcessingRequest{
				Request: &extprocv3.ProcessingRequest_ResponseHeaders{
					ResponseHeaders: &extprocv3.HttpHeaders{Headers: makeHeaders(pairs...), EndOfStream: true},
				},
			}))
			resp, err := stream.Recv()
			require.NoError(t, err)
			require.NoError(t, stream.CloseSend())
			require.NotNil(t, resp.GetResponseHeaders())
			mutations := resp.GetResponseHeaders().GetResponse().GetHeaderMutation()
			var contract bool
			for _, h := range mutations.GetSetHeaders() {
				if h.GetHeader().GetKey() == "x-schema-contract" {
					contract = true
				}
			}
			assert.Equal(t, tc.completed, contract, "schema contract")
			assert.Equal(t, tc.completed, srv.aliasOwners.Len() > 0, "registered aliases")
			if tc.committed != "" {
				assert.Contains(t, mutations.GetRemoveHeaders(), mutationCommittedHeaderLower)
			}

			email, dec := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/email", headers, true)
			require.Equal(t, HTTPActionContinue, dec.Action)
			assert.Equal(t, tc.completed, email.FormRendered, "session proof")
			email.UpstreamMutationStaged = IsMutationStagedHeaderValue(tc.committed)
			srv.EvaluateHTTPResponseHeaders(email, tc.status)
			_, completed := email.Telemetry.completed["email_change"]
			assert.Equal(t, tc.completed, completed, "session precursor")
			var want Trajectory
			if tc.completed {
				want = Trajectory{Score: 1, Completed: []string{"email_change"}}
			}
			assert.Equal(t, want, email.Trajectory)
		})
	}
}

func TestFormCompletionClearsSchemaRepairEvidence(t *testing.T) {
	for _, tc := range completionCases {
		t.Run(tc.name, func(t *testing.T) {
			pol := newEntityGraphTestPolicy(t, EntityHoldObserve)
			pol.Routing.FormRenderRoutes = []string{"/payout-form"}
			srv := NewServer(pol, nil, Options{Mode: ModeShadow})
			t.Cleanup(func() { _ = srv.Close() })
			now := time.Now()
			srv.entityGraph.now = func() time.Time { return now }
			headers := map[string]string{"cookie": "sid=repair", "x-user-id": "alice"}
			prior, _, _ := runHTTPFlow(t, srv, http.MethodPost, "/api/payout", headers, nil, http.StatusUnprocessableEntity)
			require.NotEmpty(t, prior.Telemetry.lastProtected4xxRoute)
			// Exercise the 1–30 second schema repair window without sleeping.
			now = now.Add(2 * time.Second)
			form, dec := srv.EvaluateHTTPHeaders(http.MethodGet, "/payout-form", headers, true)
			require.Equal(t, HTTPActionContinue, dec.Action)
			form.UpstreamMutationStaged = IsMutationStagedHeaderValue(tc.committed)
			mutations := srv.EvaluateHTTPResponseHeaders(form, tc.status)
			assert.Equal(t, tc.completed, mutations["x-schema-contract"] != "", "form contract")
			assert.Equal(t, tc.completed, form.FormRendered, "form proof")
			assert.Equal(t, tc.completed, form.Telemetry.lastProtected4xxRoute == "", "prior 422 cleared")
			retry, _, _ := runHTTPFlow(t, srv, http.MethodPost, "/api/payout", headers, nil, http.StatusOK)
			assert.Equal(t, !tc.completed, retry.SchemaRepairCandidate, "retry sees prior 422")
		})
	}
}
