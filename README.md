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

## Documentation

See [DOCUMENTATION.md](DOCUMENTATION.md) for the full reference of every package: its purpose, how it works, usage examples, and important caveats.

## Packages

### Dependency graph

How the packages in this repository depend on each other (an arrow `A --> B` means `A` imports `B`). External dependencies and test-only imports are not shown.

```mermaid
graph TD
    subgraph config
        dotenv["config/dotenv"]
        env["config/env"]
    end

    subgraph http
        atom["http/atom"]
        rss["http/rss"]
        sitemap["http/sitemap"]
        htmlview["http/htmlview"]
        webfile["http/webfile"]
        assets["http/middleware/assets"]
        chain["http/middleware/chain"]
        firewall["http/middleware/firewall"]
        headers["http/middleware/headers"]
        healthz["http/middleware/healthz"]
        proxy["http/middleware/proxy"]
        recoverer["http/middleware/recoverer"]
        redirect["http/middleware/redirect"]
    end

    subgraph logging
        logfmt["logging/handler/logfmt"]
        httplogger["logging/middleware/httplogger"]
        slogctx["logging/slogctx"]
    end

    subgraph security
        aescrypt["security/aescrypt"]
        passwd["security/passwd"]
        rng["security/rng"]
        sig["security/sig"]
        token["security/token"]
    end

    netutil["internal/netutil"]
    xmlenc["internal/xmlenc"]

    env --> netutil
    firewall --> chain
    firewall --> netutil
    headers --> chain
    healthz --> chain
    proxy --> chain
    proxy --> netutil
    recoverer --> chain
    redirect --> chain
    redirect --> proxy
    redirect --> netutil
    httplogger --> chain
    httplogger --> proxy
    httplogger --> slogctx
    token --> aescrypt
    atom --> xmlenc
    rss --> xmlenc
    sitemap --> xmlenc
```

### `config`

Configuration helpers for loading and parsing environment variables:
- `config/dotenv` — Load `.env` files into environment variables (`Load`, `LoadOptional`, `Parse`; supports full-line and inline comments, UTF-8 BOM, quoted values, key validation, `export`, CRLF, NUL-byte rejection, last-key-wins for duplicates, and preserves pre-existing environment variables).
- `config/env` — Typed, non-panicking environment variable getters (`String`, `Require`, `Bool`, `Int`, `Int64`, `Float64`, `Duration`, `Strings`, `Prefixes`) with `ErrNotSet` and `ErrInvalidValue` sentinels.

### `http`

Utilities and middleware built on top of `net/http`:
- `http/atom`, `http/rss`, `http/sitemap` — Fluent Atom, RSS, XML sitemap and sitemap index builders (`ToXML`) with typed `time.Time`/`rss.Date` timestamps; everything is validated against RFC 4287 / RSS 2.0 / sitemaps.org before encoding (`ErrInvalid`), and sitemaps enforce the 50,000-URL / 50 MiB limits (`ErrTooLarge`).
- `http/htmlview` — Buffered HTML template rendering from any `fs.FS` (`embed.FS`, or `os.OpenRoot(dir).FS()` with dev hot reload) via `Renderer` (`New`, `Render`, `WriteView` with status-code validation).
- `http/middleware/assets` — Thread-safe CSS/JS bundler, minifier (`minify/v2`) and SHA-256 cache buster with always-immutable bundles, plus a static file server with SHA-256 `ETag`s, all from one `fs.FS` (`embed.FS`, or `os.OpenRoot(dir).FS()` with dev-mode rebuilds) (`New`, `(*Middleware).Handler`, `CSSPath`/`JSPath`/`CSSBundle`/`JSBundle`, `Options.ExtraMIMETypes`).
- `http/middleware/firewall` — Request size limiting (`LimitRequestSize`), fail-closed CIDR allowlisting (`AllowPrefixes`), and fail-closed `Host` allowlisting (`AllowHosts`).
- `http/middleware/headers` — Security headers middleware (`Security`, `SecurityWithOptions`, zero-value safe `SecurityOptions`, and header/HSTS `time.Duration` constants, including CSP, CSP-Report-Only, Permissions-Policy, COOP, and CORP).
- `http/middleware/healthz` — Liveness & readiness probe middleware (`LivenessProbe`, `Probe`) with `Cache-Control: no-store`.
- `http/middleware/chain` — Middleware chain composition (`Compose`, `Middleware` type alias).
- `http/middleware/proxy` — Reverse proxy forwarding header and trust helpers (`RealIPFromTrusted`, `ForwardedHeadersFromTrusted` with RFC 7239 `Forwarded` & `X-Forwarded-*` support, `ParseTrustedProxies`, `ParseForwarded`, `PeerAddr`, `IsTrustedPeer`, `IsTrustedRequest`, `IsHTTPS`, `ClientIPFromXFF`).
- `http/middleware/recoverer` — Panic recovery middleware (`HandlePanics` with direct `PanicHandler` and captured stack trace; properly re-panics `http.ErrAbortHandler`).
- `http/middleware/redirect` — Safe case-insensitive HTTPS enforcement (`ForceHTTPSFromTrusted`), validated canonical host redirects (`HostsFromTrusted`), and relative `TrailingSlash` normalization.
- `http/webfile` — Content-sniffed `Content-Type` detection and streaming SHA-256 hashing for any `io.ReadSeeker`, always rewinding to the start (`DetectContentType`, `SHA256`).

### `logging`

A collection of `log/slog` helpers, a Kubernetes/OpenTelemetry-ready `logfmt` handler, context helpers, and HTTP request logging middleware.

#### `logging/handler/logfmt`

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

	"github.com/dustedcodes/go-pkg/logging/handler/logfmt"
)

func main() {
	logger := logfmt.NewLogger(logfmt.Options{
		Level:          logfmt.ParseLevelOrDefault(os.Getenv("LOG_LEVEL"), slog.LevelInfo),
		ServiceName:    "my-service",
		ServiceVersion: "1.0.0",
		// Color: true, // Optional: enable colorized compact output for local dev only
	})
	slog.SetDefault(logger)

	logger.Info("Application started", "env", "prod")
}
```

#### `logging/middleware/httplogger`

`httplogger` provides a generic HTTP middleware that creates a request-scoped logger and logs completed HTTP requests with attributes based on [OpenTelemetry HTTP Server Semantic Conventions](https://opentelemetry.io/docs/specs/semconv/http/http-spans/#http-server).

It handles:
- Sanitized `X-Request-ID` propagation or UUID generation
- Completed request logging enabled by default (`DisableRequestLogging: true` to disable) with `http.response.status_code`, `http.response.body.size`, and `http.server.request.duration`, plus optional `Skip` filter and `WriteRequestIDHeader`
- Context-aware log levels based on response status (`5xx` -> `ERROR`, `4xx` -> `WARN`, others -> `INFO`)
- Optional explicit trace attribute attachment (`AddTrace`) or automatic trace extraction via `logfmt.Handler`
- Logs already-resolved client address (`r.RemoteAddr`), scheme (`r.URL.Scheme` / `r.TLS`), host (`r.URL.Host` / `r.Host`), and original TCP peer (`proxy.PeerAddr`); compose after `http/middleware/proxy` when behind reverse proxies
- Safe opt-in logging defaults: query strings (`IncludeQuery: true`) and arbitrary request headers (`IncludeHeaders`) are omitted by default, and sensitive headers (`Authorization`, `Cookie`, `Set-Cookie`, `Proxy-Authorization`, `X-API-Key`, `X-Auth-Token`) are always excluded

```go
import (
	"net/http"

	"github.com/dustedcodes/go-pkg/logging/middleware/httplogger"
	"github.com/dustedcodes/go-pkg/logging/slogctx"
)

func main() {
	opts := httplogger.DefaultOptions()
	// opts.IncludeQuery = true                      // Optional: opt in to logging URL query strings
	// opts.IncludeHeaders = []string{"X-Tenant-ID"} // Optional: opt in to specific headers

	mw := httplogger.Middleware(opts)

	http.Handle("/", mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		slogctx.Info(r.Context(), "Handling request")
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
	logger := slogctx.FromContext(ctx)
	logger.InfoContext(ctx, "Log from context")
}
```

### `security`

Cryptographic and authentication helpers:
- `security/aescrypt` — Authenticated AES-GCM encryption (`NewGCM`, `EncryptGCM`/`DecryptGCM`).
- `security/passwd` — Password hashing (`Hash`/`Verify`, `Hasher`; **Argon2id** in PHC string format with configurable `Argon2Params`, `ErrMismatch`/`ErrInvalidHash` sentinels, and automatic upgrade detection when parameters change) and rune-aware, error-returning password policy checks (`Policy`, `CheckFunc`, `Violations`).
- `security/rng` — Cryptographically secure random byte, hex, Base64URL, and uniform integer generation (`Bytes`, `Hex`, `Base64URL`, `IntN`).
- `security/sig` — HMAC signing and constant-time verification via `Signer` (`New(crypto.Hash, key)` with SHA-2/SHA-3 only, `Sign`, `SignHex`, `SignReader`, `Verify`, `VerifyHex`, `VerifyReader`).
- `security/token` — Authenticated, encrypted, expiring tokens (`NewGenerator` / `NewValidator` for versioned AES-GCM tokens with zero-downtime key rotation via key IDs).

```go
gen, err := token.NewGenerator("k2", currentKey)
if err != nil {
	return err
}
tok, err := gen.Generate("session", payload, 30*time.Minute)

val, err := token.NewValidator(map[string][]byte{
	"k1": previousKey,
	"k2": currentKey,
})
vt, err := val.Validate("session", tok) // vt.Data, vt.ExpiresAt, vt.KeyID
```

## Development

Run the full local build, test (with race detector), format check, and `golangci-lint` v2 suite:

```bash
./build.sh
```

Run fuzz tests on parsers and cryptographic boundaries (one target per invocation):

```bash
go test -fuzz=FuzzDecryptGCM -fuzztime=10s ./security/aescrypt
go test -fuzz=FuzzVerify -fuzztime=10s ./security/passwd
go test -fuzz=FuzzValidate -fuzztime=10s ./security/token
go test -fuzz=FuzzProxyParsers -fuzztime=10s ./http/middleware/proxy
go test -fuzz=FuzzParseForwarded -fuzztime=10s ./http/middleware/proxy
go test -fuzz=FuzzParseLevel -fuzztime=10s ./logging/handler/logfmt
go test -fuzz=FuzzParseEnv -fuzztime=10s ./config/dotenv
```

## Security

See [SECURITY.md](SECURITY.md) for security guidance and how to report vulnerabilities.

## License

Licensed under the [Apache License 2.0](LICENSE).
