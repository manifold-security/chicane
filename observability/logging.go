package observability

import (
	"io"
	"log/slog"
	"os"
	"strings"
)

// Format controls the structured log output format.
type Format string

const (
	FormatAuto Format = "auto"
	FormatJSON Format = "json"
	FormatText Format = "text"
)

// SetupLogging builds the service's structured *slog.Logger for the current environment
// (JSON in Kubernetes/containers/pipes for OpenTelemetry ingestion; optional human-readable text
// on interactive local terminals when format is "auto" or "text"), installs it as the slog
// default, and returns it so callers pass it explicitly through the dependency graph.
func SetupLogging(rawLevel, rawFormat string) *slog.Logger {
	logger := NewLogger(os.Stdout, rawLevel, rawFormat, isInteractiveTerminal(os.Stdout))
	slog.SetDefault(logger)
	return logger
}

// NewLogger constructs a configured *slog.Logger writing to w without mutating global slog state.
func NewLogger(w io.Writer, rawLevel, rawFormat string, isTTY bool) *slog.Logger {
	if w == nil {
		return slog.New(slog.DiscardHandler)
	}
	opts := &slog.HandlerOptions{Level: ResolveLogLevel(rawLevel)}
	if ResolveLogFormat(rawFormat, isTTY) == FormatText {
		return slog.New(slog.NewTextHandler(w, opts))
	}
	return slog.New(slog.NewJSONHandler(w, opts))
}

// ResolveLogLevel parses a LOG_LEVEL string into a slog.Level, defaulting to INFO when empty
// or unparseable (matching structured JSON logging defaults).
func ResolveLogLevel(raw string) slog.Level {
	level := slog.LevelInfo
	if err := level.UnmarshalText([]byte(strings.ToUpper(strings.TrimSpace(raw)))); err != nil {
		return slog.LevelInfo
	}
	return level
}

// ResolveLogFormat selects JSON or text formatting based on rawFormat ("auto", "json", "text")
// and whether output is attached to an interactive terminal outside Kubernetes.
func ResolveLogFormat(rawFormat string, isTTY bool) Format {
	switch Format(strings.ToLower(strings.TrimSpace(rawFormat))) {
	case FormatJSON:
		return FormatJSON
	case FormatText:
		return FormatText
	default:
		if isTTY && os.Getenv("KUBERNETES_SERVICE_HOST") == "" && os.Getenv("CI") == "" {
			return FormatText
		}
		return FormatJSON
	}
}

func isInteractiveTerminal(f *os.File) bool {
	if f == nil {
		return false
	}
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & os.ModeCharDevice) != 0
}
