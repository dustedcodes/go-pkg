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
- `http/htmlview` — Buffered HTML template view rendering helpers with optional dev hot reload (`NewWriter`, `NewWriterFS` for `fs.FS`/`embed.FS`).
- `http/middleware/assets` — Thread-safe CSS/JS bundler, minifier (`minify/v2`), SHA-256 cache buster, and static file server confined with `os.OpenInRoot` (`NewMiddleware`, `NewMiddlewareFS` for `fs.FS`/`embed.FS`).
- `http/middleware/firewall` — Request size limiting (`LimitRequestSize`), fail-closed IPv4/IPv6 IP allowlisting (`RestrictByIP`), and fail-closed `Host` allowlisting (`AllowHosts`).
- `http/middleware/headers` — Security headers middleware (`Security`, `DefaultSecurityOptions`, `SecurityWithOptions`, and header/HSTS duration constants, including CSP, CSP-Report-Only, Permissions-Policy, COOP, and CORP).
- `http/middleware/healthz` — `GET`/`HEAD /ping` liveness probe.
- `http/middleware/mware` — Middleware chain composition (`Bind`).
- `http/middleware/proxy` — Reverse proxy forwarding header helpers. Prefer `GetRealIPFromTrusted` and `ForwardedHeadersFromTrusted` with explicit trusted proxy CIDRs (`[]netip.Prefix`).
- `http/middleware/recoverer` — Panic recovery middleware (properly re-panics `http.ErrAbortHandler`).
- `http/middleware/redirect` — Safe HTTPS enforcement (`ForceHTTPS` / `ForceHTTPSFromTrusted`), canonical host redirects (`Hosts` / `HostsFromTrusted`), and relative `TrailingSlash` normalization.
- `http/route` — Lightweight path routing helper (`ShiftPath`).
- `http/webfile` — Content-sniffed MIME detection and streaming SHA-256 hashing for uploaded `multipart.File` objects.

### `logging`

A collection of `log/slog` helpers, a Kubernetes/OpenTelemetry-ready `logfmt` handler, context helpers, and HTTP request logging middleware.

#### `logging/handlers/logfmt`

`logfmt` provides a `log/slog` handler backed by Go's standard `slog.TextHandler` tailored for Kubernetes pod logs scraped by an OpenTelemetry Collector into ClickHouse:
- Writes clean `logfmt` to `os.Stdout` by default with UTC `RFC3339Nano` timestamps
- Automatically extracts OpenTelemetry `trace_id` and `span_id` from `context.Context` (with deduplication)
- Optional static `service.name` and `service.version` attributes
- Level parsing helpers (`ParseLevel`, `ParseLevelOrDefault`) for environment variable configuration
- Optional compact, ANSI-colorized mode (`Color: true`) for local development

```go
import (
	"log/slog"
	"os"

	"github.com/dustedcodes/go-pkg/logging/handlers/logfmt"
)

func main() {
	logger := logfmt.NewLogger(&logfmt.Options{
		Level:          logfmt.ParseLevelOrDefault(os.Getenv("LOG_LEVEL"), slog.LevelInfo),
		ServiceName:    "my-service",
		ServiceVersion: "1.0.0",
		// Color: true, // Optional: enable colorized compact output for local dev only
	})
	slog.SetDefault(logger)

	logger.Info("Application started", "env", "prod")
}
```

#### `logging/middlewares/httplogger`

`httplogger` provides a generic HTTP middleware that creates a request-scoped logger and logs completed HTTP requests with attributes based on [OpenTelemetry HTTP Server Semantic Conventions](https://opentelemetry.io/docs/specs/semconv/http/http-spans/#http-server).

It handles:
- Sanitized `X-Request-ID` propagation or UUID generation
- Completed request logging with `http.response.status_code`, `http.response.body.size`, and `http.server.request.duration`
- Context-aware log levels based on response status (`5xx` -> `ERROR`, `4xx` -> `WARN`, others -> `INFO`)
- Optional explicit trace attribute attachment (`AddTrace`) or automatic trace extraction via `logfmt.Handler`
- `Forwarded` header parsing (RFC 7239)
- Sensitive header redaction by default (`Authorization`, `Cookie`, `Set-Cookie`, `Proxy-Authorization`, `X-API-Key`, `X-Auth-Token`), opt-in query logging (`IncludeQuery: true`), optional `DisableHeaderLogging`, and optional `TrustedProxies` CIDR checks for forwarding headers

```go
import (
	"net/http"

	"github.com/dustedcodes/go-pkg/logging/middlewares/httplogger"
	"github.com/dustedcodes/go-pkg/logging/slogctx"
)

func main() {
	cfg := httplogger.Config{
		LogRequest: true,
		// IncludeQuery: true,         // Optional: opt in to logging URL query strings
		// BaseHandler: logfmtHandler, // Optional: defaults to slog.Default().Handler()
	}

	mw := httplogger.RequestScoped(cfg)

	http.Handle("/", mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		slogctx.GetLogger(ctx).InfoContext(ctx, "Handling request")
	})))
}
```

#### `logging/slogctx`

`slogctx` is a helper package for storing, enriching, and retrieving `*slog.Logger` from `context.Context`.

```go
import (
	"context"
	"log/slog"

	"github.com/dustedcodes/go-pkg/logging/slogctx"
)

func main() {
	ctx := context.Background()

	// Add logger to context and enrich it with additional attributes
	ctx = slogctx.WithLogger(ctx, slog.Default())
	ctx = slogctx.With(ctx, slog.String("user.id", "u_42"))

	// Retrieve logger from context (returns slog.Default() if not found or nil)
	logger := slogctx.GetLogger(ctx)
	logger.InfoContext(ctx, "Log from context")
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
go test -fuzz=FuzzParseLevel -fuzztime=10s ./logging/handlers/logfmt
go test -fuzz=FuzzParseEnv -fuzztime=10s ./config/dotenv
```

## Security

See [SECURITY.md](SECURITY.md) for security guidance and how to report vulnerabilities.

## License

Licensed under the [Apache License 2.0](LICENSE).
