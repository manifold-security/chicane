package processor

import (
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBulkExportDecoyDeterministicFormatsAndValidation(t *testing.T) {
	pol := &PolicySubset{
		Name:  "bulk-export-test",
		Hosts: []string{"app.example.test"},
		Decoys: []DecoySpec{
			{
				ID:    "customers-csv",
				Type:  "bulk_export",
				Paths: []string{"/exports/customers.csv"},
				BulkExport: &BulkExportConfig{
					Format:  "csv",
					Dataset: "customers",
					Rows:    300,
				},
			},
			{
				ID:    "ledger-sql",
				Type:  "bulk_export",
				Paths: []string{"/backups/ledger.sql"},
				BulkExport: &BulkExportConfig{
					Format:  "sql",
					Dataset: "ledger",
					Rows:    200,
				},
			},
			{
				ID:    "tokens-jsonl",
				Type:  "bulk_export",
				Paths: []string{"/exports/card-tokens.jsonl"},
				BulkExport: &BulkExportConfig{
					Format:  "jsonl",
					Dataset: "card_tokens",
					Rows:    150,
				},
			},
		},
	}
	pol.Session.CookieName = "session_id"
	pol.Session.HashSalt = "bulk-export-test-salt-0123456789abcd"
	require.NoError(t, pol.Validate())

	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	defer func() { _ = srv.Close() }()

	hdrs := map[string]string{"host": "app.example.test", "user-agent": "python-httpx/0.28"}

	_, decCSV1 := srv.EvaluateHTTPHeaders(http.MethodGet, "/exports/customers.csv", hdrs, true)
	_, decCSV2 := srv.EvaluateHTTPHeaders(http.MethodGet, "/exports/customers.csv", hdrs, true)
	require.Equal(t, HTTPActionImmediate, decCSV1.Action)
	assert.Equal(t, decCSV1.Immediate.Body, decCSV2.Immediate.Body, "bulk export must be deterministic")
	assert.Contains(t, decCSV1.Immediate.Headers["content-type"], "text/csv")
	assert.Equal(t, 301, strings.Count(string(decCSV1.Immediate.Body), "\n"))
	assert.Contains(t, string(decCSV1.Immediate.Body), "+1-555-01")

	_, decSQL := srv.EvaluateHTTPHeaders(http.MethodGet, "/backups/ledger.sql", hdrs, true)
	require.Equal(t, HTTPActionImmediate, decSQL.Action)
	assert.Contains(t, decSQL.Immediate.Headers["content-type"], "application/sql")
	assert.Contains(t, string(decSQL.Immediate.Body), "INSERT INTO ledger_entries")
	assert.Contains(t, string(decSQL.Immediate.Body), "COMMIT;")

	_, decJSONL := srv.EvaluateHTTPHeaders(http.MethodGet, "/exports/card-tokens.jsonl", hdrs, true)
	require.Equal(t, HTTPActionImmediate, decJSONL.Action)
	assert.Contains(t, decJSONL.Immediate.Headers["content-type"], "application/x-ndjson")
	assert.Equal(t, 150, strings.Count(string(decJSONL.Immediate.Body), "\n"))

	// Strict 4 MiB ceiling even with a long persona domain and maximum row count.
	longDom := strings.Repeat("subdomain.", 18) + "example.test"
	capped := renderBulkExport(BulkExportConfig{Format: "sql", Dataset: "customers", Rows: 50000}, longDom, "cap-salt")
	assert.LessOrEqual(t, len(capped), maxBulkExportBytes)
	assert.True(t, strings.HasSuffix(string(capped), "COMMIT;\n"))
}
