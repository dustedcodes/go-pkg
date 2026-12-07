# go-pkg

Reusable Go packages for building web services and applications at Dusted Codes.

## Installation

```bash
go get github.com/dustedcodes/go-pkg
```

## Packages

### `config`

Configuration helpers for loading and parsing environment variables:
- `config/dotenv` — Load `.env` files into environment variables.
- `config/env` — Typed environment variable getters with defaults.
- `config/parse` — Typed value parsers.

### `encoding`

Compact encoding schemes:
- `encoding/base36` — Base36 encoding and decoding.
- `encoding/base62` — Base62 encoding and decoding.

### `http`

Utilities and middleware built on top of `net/http`:
- `http/atom`, `http/rss`, `http/sitemap` — Feed and sitemap generators.
- `http/htmlview` — HTML template view rendering helpers.
- `http/middleware/*` — HTTP middleware (`assets`, `firewall`, `headers`, `healthz`, `mware`, `proxy`, `recoverer`, `redirect`).
- `http/route` — Lightweight path routing helpers.
- `http/webfile` — Helpers for working with uploaded `multipart.File` objects.

### `logging`

A collection of `log/slog` integrations, context helpers, and HTTP request logging middleware.

#### `logging/handlers/prettylog`

`prettylog` is a `log/slog` handler for pretty console output, designed to be used during development time only. It supports colorized output and human-readable formatting.

```go
import (
	"log/slog"

	"github.com/dustedcodes/go-pkg/logging/handlers/prettylog"
)

func main() {
	handler := prettylog.NewHandler(&slog.HandlerOptions{
		Level: slog.LevelDebug,
	})

	logger := slog.New(handler)
	logger.Info("Application started", "env", "dev")
}
```

#### `logging/handlers/stackdriver`

The `stackdriver` package provides a `log/slog` handler that outputs logs in the Google Cloud Logging structured format. It also includes an HTTP middleware for request logging and trace integration.

**Handler usage:**

```go
import (
	"log/slog"

	"github.com/dustedcodes/go-pkg/logging/handlers/stackdriver"
)

func main() {
	opts := &stackdriver.HandlerOptions{
		ServiceName:    "my-service",
		ServiceVersion: "1.0.0",
		MinLevel:       slog.LevelInfo,
	}

	handler := stackdriver.NewHandler(opts)
	logger := slog.New(handler)
}
```

**Middleware usage:**

The middleware automatically adds a request-scoped logger to the context, handles trace ID propagation, and logs HTTP request details.

```go
import (
	"net/http"

	"github.com/dustedcodes/go-pkg/logging/handlers/stackdriver"
)

func main() {
	hOpts := &stackdriver.HandlerOptions{
		ServiceName: "my-service",
	}
	mOpts := &stackdriver.MiddlewareOptions{
		GCPProjectID:   "my-project-id",
		AddTrace:       true,
		AddHTTPRequest: true,
	}

	mw := stackdriver.Logging(hOpts, mOpts)

	http.Handle("/", mw(myHandler))
}
```

#### `logging/middlewares/httplogger`

`httplogger` provides a generic HTTP middleware that creates a request-scoped logger with attributes based on [OpenTelemetry HTTP Server Semantic Conventions](https://opentelemetry.io/docs/specs/semconv/http/http-spans/#http-server).

It handles:
- `X-Request-ID` generation/propagation
- Trace context extraction
- Request attribute extraction (method, path, user agent, etc.)
- `Forwarded` header parsing (RFC 7239)

```go
import (
	"net/http"

	"github.com/dustedcodes/go-pkg/logging/middlewares/httplogger"
	"github.com/dustedcodes/go-pkg/logging/slogctx"
)

func main() {
	cfg := httplogger.Config{
		LogRequest: true,
		// BaseHandler: jsonHandler, // Optional: use a specific handler
	}

	mw := httplogger.RequestScoped(cfg)

	http.Handle("/", mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		logger := slogctx.GetLogger(r.Context())
		logger.Info("Handling request")
	})))
}
```

#### `logging/slogctx`

`slogctx` is a helper package for storing and retrieving `*slog.Logger` from `context.Context`. It is used by the middlewares to propagate the request-scoped logger.

```go
import (
	"context"
	"log/slog"

	"github.com/dustedcodes/go-pkg/logging/slogctx"
)

func main() {
	ctx := context.Background()

	// Add logger to context
	ctx = slogctx.WithLogger(ctx, slog.Default())

	// Retrieve logger from context (returns slog.Default() if not found)
	logger := slogctx.GetLogger(ctx)
	logger.Info("Log from context")
}
```

### `security`

Cryptographic and authentication helpers:
- `security/aes` — AES encryption/decryption helpers.
- `security/compare` — Constant-time comparison helpers.
- `security/pkcs7` — PKCS#7 padding.
- `security/pwd` — Password hashing and policy validation.
- `security/rng` — Cryptographically secure random number/string generators.
- `security/sig` — HMAC signing and verification.
- `security/token` — Encrypted, signed token generation and validation.

### `utils`

Small generic helpers:
- `utils/array` — Slice/array utility functions.
- `utils/assert` — Lightweight test assertions.
- `utils/mapsort` — Generic map sorting functions.

## License

Licensed under the [Apache License 2.0](LICENSE).
