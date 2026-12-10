package logfmt_test

import (
	"log/slog"
	"os"

	"github.com/dustedcodes/go-pkg/logging/handler/logfmt"
)

func ExampleNewLogger() {
	logger := logfmt.NewLogger(logfmt.Options{
		Writer:         os.Stdout,
		Level:          logfmt.ParseLevelOrDefault(os.Getenv("LOG_LEVEL"), slog.LevelInfo),
		ServiceName:    "my-service",
		ServiceVersion: "1.0.0",
		// Drop the timestamp only so this example's output is stable.
		ReplaceAttr: func(groups []string, a slog.Attr) slog.Attr {
			if len(groups) == 0 && a.Key == slog.TimeKey {
				return slog.Attr{}
			}
			return a
		},
	})

	logger.Info("Application started", "env", "prod")
	logger.WithGroup("http").Warn("Slow request", "path", "/search", "ms", 1250)
	// Output:
	// level=INFO msg="Application started" service.name=my-service service.version=1.0.0 env=prod
	// level=WARN msg="Slow request" service.name=my-service service.version=1.0.0 http.path=/search http.ms=1250
}
