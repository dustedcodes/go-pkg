package stackdriver

import (
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"

	"github.com/dustedcodes/go-pkg/logging/slogctx"
	"github.com/google/uuid"
	"go.opentelemetry.io/otel/trace"
)

const maxRequestIDLen = 128

// HandlerOptions configures the Stackdriver slog handler.
type HandlerOptions struct {
	ServiceName    string
	ServiceVersion string
	MinLevel       slog.Leveler
	AddSource      bool
	Writer         io.Writer
}

// MiddlewareOptions configures the Stackdriver HTTP logging middleware.
type MiddlewareOptions struct {
	GCPProjectID   string
	AddTrace       bool
	AddHTTPRequest bool
}

// Official Google Cloud Logging docs for structured logs:
// - https://cloud.google.com/run/docs/logging#writing_structured_logs
// Documentation on JSON payloads and special fields:
// - https://cloud.google.com/logging/docs/agent/logging/configuration#process-payload
func stackdriverAttrs(groups []string, a slog.Attr) slog.Attr {
	if len(groups) == 0 {
		if a.Key == slog.MessageKey {
			a.Key = "message"
			return a
		}
		if a.Key == slog.SourceKey {
			a.Key = "logging.googleapis.com/sourceLocation"
			return a
		}
	}
	if err, ok := a.Value.Any().(error); ok {
		key := a.Key
		if key == "" {
			key = "error"
		}
		return slog.Group(key,
			slog.String("message", err.Error()),
			slog.Any("stack", CaptureStack().Slice()),
		)
	}
	return ReplaceLogLevel(groups, a)
}

// NewHandler creates a new Google Cloud Logging structured slog Handler.
func NewHandler(opts *HandlerOptions) *Handler {
	if opts == nil {
		opts = &HandlerOptions{}
	}
	writer := opts.Writer
	if writer == nil {
		writer = os.Stdout
	}
	handlerOpts := &slog.HandlerOptions{
		Level:       opts.MinLevel,
		AddSource:   opts.AddSource,
		ReplaceAttr: stackdriverAttrs,
	}
	handler := slog.
		NewJSONHandler(writer, handlerOpts).
		WithAttrs([]slog.Attr{
			slog.Group("serviceContext",
				slog.String("service", opts.ServiceName),
				slog.String("version", opts.ServiceVersion),
			),
		})
	return &Handler{h: handler}
}

func getTraceAttrs(googleProjectID string, span trace.SpanContext) (slog.Attr, slog.Attr, slog.Attr) {
	googleTraceID := fmt.Sprintf(
		"projects/%s/traces/%s",
		googleProjectID,
		span.TraceID().String())
	return slog.String("logging.googleapis.com/trace", googleTraceID),
		slog.String("logging.googleapis.com/spanId", span.SpanID().String()),
		slog.Bool("logging.googleapis.com/trace_sampled", span.IsSampled())
}

// WithTrace returns a derived logger enriched with Google Cloud Trace correlation attributes.
func WithTrace(
	logger *slog.Logger,
	span trace.Span,
	googleProjectID string,
) *slog.Logger {
	spanCtx := span.SpanContext()
	if spanCtx.IsValid() {
		traceID, spanID, sampled := getTraceAttrs(googleProjectID, spanCtx)
		return logger.With(traceID, spanID, sampled)
	}
	return logger
}

func sanitizeRequestID(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > maxRequestIDLen {
		return uuid.NewString()
	}
	for _, r := range raw {
		if r < 0x20 || r == 0x7f {
			return uuid.NewString()
		}
	}
	return raw
}

func remoteIP(remoteAddr string) string {
	if host, _, err := net.SplitHostPort(remoteAddr); err == nil {
		return host
	}
	return remoteAddr
}

// Logging creates an HTTP middleware that attaches a request-scoped Stackdriver logger
// to the request context with request ID, optional trace correlation, and HTTP metadata.
func Logging(
	hOpts *HandlerOptions,
	mOpts *MiddlewareOptions,
) func(http.Handler) http.Handler {
	if mOpts == nil {
		mOpts = &MiddlewareOptions{}
	}
	handler := NewHandler(hOpts)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				ctx := r.Context()

				requestID := sanitizeRequestID(r.Header.Get("X-Request-ID"))
				reqHandler := handler.WithAttrs(
					[]slog.Attr{slog.String("requestId", requestID)})

				if mOpts.AddTrace {
					span := trace.SpanFromContext(ctx).SpanContext()
					if span.IsValid() {
						traceID, spanID, sampled := getTraceAttrs(mOpts.GCPProjectID, span)
						reqHandler = reqHandler.WithAttrs([]slog.Attr{traceID, spanID, sampled})
					}
				}
				if mOpts.AddHTTPRequest {
					reqHandler = reqHandler.WithAttrs([]slog.Attr{
						slog.Group("httpRequest",
							slog.String("requestMethod", r.Method),
							slog.String("requestUrl", r.URL.Path),
							slog.String("protocol", r.Proto),
							slog.String("remoteIp", remoteIP(r.RemoteAddr)),
							slog.String("userAgent", r.UserAgent()),
							slog.String("referer", r.Referer()),
						),
					})
				}
				logger := slog.New(reqHandler)
				ctx = slogctx.WithLogger(ctx, logger)
				r = r.WithContext(ctx)
				next.ServeHTTP(w, r)
			},
		)
	}
}
