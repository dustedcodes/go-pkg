# go-pkg

[![CI](https://github.com/dustedcodes/go-pkg/actions/workflows/build.yml/badge.svg)](https://github.com/dustedcodes/go-pkg/actions/workflows/build.yml)
[![Go Version](https://img.shields.io/badge/Go-1.27.4-00ADD8?logo=go)](https://go.dev/dl/)

Reusable Go packages for building web services and applications at Dusted Codes.

## Requirements

- Go `1.27.4` or later

## Installation

```bash
go get github.com/dustedcodes/go-pkg
```

## Packages

### `config`

Configuration helpers for loading and parsing environment variables:
- `config/dotenv` — Load `.env` files into environment variables (supports comments, quoted values, `export ` prefix, CRLF, and preserves already-set environment variables).
- `config/env` — Typed environment variable getters with defaults.
- `config/parse` — Typed value parsers with fallbacks.

### `encoding`

Compact integer encoding schemes:
- `encoding/base36` — Base36 encoding and decoding (`EncodeToString`, `Decode`, `DecodeToInt`).
- `encoding/base62` — Base62 encoding and decoding (`EncodeToString`, `Decode`, `DecodeToInt`).

### `http`

Utilities and middleware built on top of `net/http`:
- `http/atom`, `http/rss`, `http/sitemap` — Feed and XML sitemap generators.
- `http/htmlview` — Buffered HTML template view rendering helpers with optional dev hot reload.
- `http/middleware/assets` — Thread-safe CSS/JS bundler, minifier (`minify/v2`), SHA-256 cache buster, and static file server confined with `os.OpenInRoot`.
- `http/middleware/firewall` — Request size limiting (`LimitRequestSize`) and fail-closed IPv4/IPv6 IP allowlisting (`RestrictByIP`).
- `http/middleware/headers` — Security headers middleware (`Security`, `SecurityWithOptions`).
- `http/middleware/healthz` — `GET`/`HEAD /ping` liveness probe.
- `http/middleware/mware` — Middleware chain composition (`Bind`).
- `http/middleware/proxy` — Reverse proxy forwarding header helpers. Prefer `GetRealIPFromTrusted` and `ForwardedHeadersFromTrusted` with explicit trusted proxy CIDRs (`[]netip.Prefix`).
- `http/middleware/recoverer` — Panic recovery middleware (properly re-panics `http.ErrAbortHandler`).
- `http/middleware/redirect` — Safe HTTPS enforcement (`ForceHTTPS` / `ForceHTTPSFromTrusted`), canonical host redirects (`Hosts` / `HostsFromTrusted`), and relative `TrailingSlash` normalization.
- `http/route` — Lightweight path routing helper (`ShiftPath`).
- `http/webfile` — Content-sniffed MIME detection and streaming SHA-256 hashing for uploaded `multipart.File` objects.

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
- Sanitized `X-Request-ID` propagation or UUID generation
- Trace context extraction
- Request attribute extraction (method, path, user agent, etc.)
- `Forwarded` header parsing (RFC 7239)
- Sensitive header redaction by default (`Authorization`, `Cookie`, `Set-Cookie`, `Proxy-Authorization`, `X-API-Key`, `X-Auth-Token`) and opt-in query logging (`IncludeQuery: true`)

```go
import (
	"net/http"

	"github.com/dustedcodes/go-pkg/logging/middlewares/httplogger"
	"github.com/dustedcodes/go-pkg/logging/slogctx"
)

func main() {
	cfg := httplogger.Config{
		LogRequest: true,
		// IncludeQuery: true,       // Optional: opt in to logging URL query strings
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

	// Retrieve logger from context (returns slog.Default() if not found or nil)
	logger := slogctx.GetLogger(ctx)
	logger.Info("Log from context")
}
```

### `security`

Cryptographic and authentication helpers:
- `security/aes` — AES-GCM authenticated encryption (`EncryptGCM`/`DecryptGCM`, recommended) and legacy AES-CBC helpers (`Encrypt`/`Decrypt`).
- `security/compare` — Constant-time byte comparison (`crypto/subtle`).
- `security/pkcs7` — PKCS#7 padding and constant-time unpadding.
- `security/pwd` — Password hashing (defaults to **Argon2id** with automatic upgrade detection for legacy PBKDF2 hashes) and rune-aware password policy validation.
- `security/rng` — Cryptographically secure random byte generation (`crypto/rand`).
- `security/sig` — HMAC signing and constant-time verification (`crypto/hmac`).
- `security/token` — Authenticated, encrypted, expiring tokens. Prefer `NewGCMGenerator` / `NewGCMValidator` for versioned `v2` AES-GCM tokens with zero-downtime key rotation and optional legacy `v1` migration support.

```go
gen, err := token.NewGCMGenerator("k2", currentKey)
if err != nil {
	return err
}
tok, err := gen.Generate("session", payload, 30*time.Minute)

val, err := token.NewGCMValidator(map[string][]byte{
	"k1": previousKey,
	"k2": currentKey,
})
data, expiresAt, err := val.Validate("session", tok)
```

### `utils`

Small generic helpers:
- `utils/array` — Slice utility functions.
- `utils/assert` — Lightweight test assertions.
- `utils/mapsort` — Generic map sorting functions (`cmp.Ordered`).

## Development

Run the full local build, test (with race detector), format check, and `golangci-lint` v2 suite:

```bash
./build.sh
```

Run fuzz tests on parsers and cryptographic boundaries (one target per invocation):

```bash
go test -fuzz=FuzzUnpad -fuzztime=10s ./security/pkcs7
go test -fuzz=FuzzDecryptGCM -fuzztime=10s ./security/aes
go test -fuzz=FuzzValidate -fuzztime=10s ./security/token
go test -fuzz=FuzzDecode -fuzztime=10s ./encoding/base62
go test -fuzz=FuzzParseForwarded -fuzztime=10s ./logging/middlewares/httplogger
go test -fuzz=FuzzParseEnv -fuzztime=10s ./config/dotenv
```

## Security

See [SECURITY.md](SECURITY.md) for security guidance and how to report vulnerabilities.

## License

Licensed under the [Apache License 2.0](LICENSE).
