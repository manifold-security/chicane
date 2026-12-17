package observability

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestResolveLogLevel(t *testing.T) {
	t.Parallel()

	cases := []struct {
		raw  string
		want slog.Level
	}{
		{raw: "", want: slog.LevelInfo},
		{raw: "debug", want: slog.LevelDebug},
		{raw: " INFO ", want: slog.LevelInfo},
		{raw: "warn", want: slog.LevelWarn},
		{raw: "ERROR", want: slog.LevelError},
		{raw: "bogus", want: slog.LevelInfo},
	}

	for _, tc := range cases {
		t.Run(tc.raw, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, ResolveLogLevel(tc.raw))
		})
	}
}

func TestResolveLogFormat(t *testing.T) {
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	t.Setenv("CI", "")

	assert.Equal(t, FormatJSON, ResolveLogFormat("json", true))
	assert.Equal(t, FormatText, ResolveLogFormat("text", false))
	assert.Equal(t, FormatText, ResolveLogFormat("auto", true))
	assert.Equal(t, FormatJSON, ResolveLogFormat("auto", false))

	t.Setenv("KUBERNETES_SERVICE_HOST", "10.0.0.1")
	assert.Equal(t, FormatJSON, ResolveLogFormat("auto", true))
}

func TestNewLoggerFormatsAndLevels(t *testing.T) {
	t.Parallel()

	var jsonBuf bytes.Buffer
	jsonLog := NewLogger(&jsonBuf, "warn", "json", false)
	jsonLog.Info("suppressed")
	jsonLog.Warn("visible", "policy", "demo")

	var decoded map[string]any
	require.NoError(t, json.Unmarshal(jsonBuf.Bytes(), &decoded))
	assert.Equal(t, "WARN", decoded["level"])
	assert.Equal(t, "visible", decoded["msg"])
	assert.Equal(t, "demo", decoded["policy"])

	var textBuf bytes.Buffer
	textLog := NewLogger(&textBuf, "debug", "text", true)
	textLog.Debug("local dev line", "component", "proxy")
	assert.Contains(t, textBuf.String(), "level=DEBUG")
	assert.Contains(t, textBuf.String(), "component=proxy")
}
