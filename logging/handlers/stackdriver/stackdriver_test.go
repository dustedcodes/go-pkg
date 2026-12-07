package stackdriver

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dustedcodes/go-pkg/logging/slogctx"
)

func TestParseLogLevel(t *testing.T) {
	cases := []struct {
		in   string
		want slog.Level
	}{
		{"debug", DEBUG},
		{"INFO", INFO},
		{"notice", NOTICE},
		{"warn", WARNING},
		{"warning", WARNING},
		{"error", ERROR},
		{"critical", CRITICAL},
		{"alert", ALERT},
		{"emergency", EMERGENCY},
		{" 4 ", slog.Level(4)},
		{"", INFO},
		{"unknown", INFO},
	}

	for _, tc := range cases {
		if got := ParseLogLevel(tc.in).Level(); got != tc.want {
			t.Errorf("ParseLogLevel(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

func TestHandler_FormattingAndSafety(t *testing.T) {
	var buf bytes.Buffer
	h := NewHandler(&HandlerOptions{
		ServiceName:    "svc",
		ServiceVersion: "1.2.3",
		MinLevel:       DEBUG,
		Writer:         &buf,
	})
	logger := slog.New(h)

	// User attribute named "level" with a string value must NOT panic.
	logger.Error("failed op",
		"err", errors.New("boom"),
		slog.Group("nested", slog.String("level", "high"), slog.String("msg", "inner")),
	)

	var record map[string]any
	if err := json.Unmarshal(buf.Bytes(), &record); err != nil {
		t.Fatalf("invalid JSON output %q: %v", buf.String(), err)
	}

	if record["severity"] != "ERROR" {
		t.Errorf("severity = %v, want ERROR", record["severity"])
	}
	if record["message"] != "failed op" {
		t.Errorf("message = %v, want failed op", record["message"])
	}
	if record["@type"] != attrErrorTypeVal {
		t.Errorf("@type = %v", record["@type"])
	}
	nested, ok := record["nested"].(map[string]any)
	if !ok || nested["msg"] != "inner" || nested["level"] != "high" {
		t.Errorf("nested group attributes were altered: %v", record["nested"])
	}

	// Nil options must not panic.
	_ = NewHandler(nil)
}

func TestLoggingMiddleware(t *testing.T) {
	var buf bytes.Buffer
	mw := Logging(
		&HandlerOptions{ServiceName: "api", Writer: &buf},
		&MiddlewareOptions{AddHTTPRequest: true},
	)

	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		slogctx.GetLogger(r.Context()).Info("handled")
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "https://example.com/items?token=secret123", nil)
	req.RemoteAddr = "203.0.113.5:54321"
	req.Header.Set("X-Request-ID", "bad\nid\r\n")
	handler.ServeHTTP(httptest.NewRecorder(), req)

	out := buf.String()
	if strings.Contains(out, "secret123") {
		t.Errorf("query secret leaked in log output: %s", out)
	}
	if strings.Contains(out, "bad\\nid") {
		t.Errorf("unsanitized X-Request-ID leaked in log output: %s", out)
	}
	if !strings.Contains(out, `"remoteIp":"203.0.113.5"`) {
		t.Errorf("expected stripped remoteIp in log output: %s", out)
	}
}
