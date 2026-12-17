# AGENTS.md

Default context, guiding principles, and engineering standards for agentic work on `github.com/dustedcodes/go-pkg`.

---

## 1. Repository Overview

`go-pkg` is a reusable Go library monorepo providing foundational packages for web services and applications at Dusted Codes.

- **Module**: `github.com/dustedcodes/go-pkg`
- **Go version**: `1.27.5` (defined in `go.mod`)
- **Default branch**: `master`
- **Dependency philosophy**: Keep third-party dependencies minimal and up to date. Prefer the Go standard library (`crypto/subtle`, `net/netip`, `os.OpenInRoot`, `slices`, `maps`, `cmp`, `log/slog`, etc.) over adding new external modules.

---

## 2. Core Guiding Principles

Every change — new package, refactor, bug fix, or API addition — must follow four primary principles:

### A. Security First

Assume all external input (HTTP requests, headers, paths, query strings, multipart uploads, tokens, ciphertexts, password hashes, `.env` files) is untrusted and potentially adversarial.

- **Fail closed by default**: Empty allowlists deny traffic (`firewall.AllowPrefixes`, `firewall.AllowHosts`); unknown key IDs, expired tokens, and invalid signatures are rejected; untrusted peers cannot spoof proxy headers.
- **No secrets in logs or errors**: Redact sensitive headers (`Authorization`, `Cookie`, `Set-Cookie`, `Proxy-Authorization`, `X-API-Key`, `X-Auth-Token`) and omit URL query strings by default; never echo raw `.env` lines, credentials, or password hashes into error messages.
- **Modern cryptography & constant-time checks**:
  - Use authenticated encryption (**AES-GCM AEAD**) rather than unauthenticated modes.
  - Use `crypto/subtle.ConstantTimeCompare` and `crypto/hmac.Equal` for all secret/MAC comparisons — never hand-roll equality loops.
  - Use strong memory-hard password hashing (**Argon2id**) with bounded parameter validation to prevent CPU/memory DoS from crafted stored hashes.
  - Use `base64.RawURLEncoding.Strict()` when decoding security tokens to prevent trailing-bit malleability.
- **No panics or unbounded allocations on untrusted input**: Validate lengths, bounds, and divisors before slicing, allocating, or invoking crypto/parser primitives; stream large I/O (e.g., `io.Copy` for file hashing) instead of loading entire payloads into memory.
- **Prevent path traversal and open redirects**: Confine filesystem reads with `os.OpenInRoot` / `os.Root`; construct redirects with `url.URL` or normalized relative paths (collapsing leading `//`) rather than interpolating raw `r.Host` or `r.RequestURI`.

### B. Misuse-Resistant Interfaces (Make Mistakes Impossible)

Design APIs so that the **safest path is the easiest and default path**, and dangerous mistakes are either prevented at compile time or require explicit, self-documenting opt-in.

- **Safe defaults, explicit opt-in for risk**: Sensitive data stays redacted unless the caller explicitly enables it (e.g., `requestlog.Options.IncludeQuery`); proxy forwarding headers require explicit trusted proxy CIDRs (`[]netip.Prefix`) in `*FromTrusted` constructors.
- **Strong types over raw strings**: Use `netip.Prefix`, `time.Duration`, `slog.Leveler`, and typed option structs (`headers.Options`, `requestlog.Options`, `logfmt.Options`) instead of loosely typed strings or `any`.
- **Consistent API shapes**:
  - Options structs are passed **by value** and their zero value means safe defaults (`logfmt.Options`, `requestlog.Options`, …).
  - Middleware without configuration is itself a `chain.Middleware` (`healthz.LivenessProbe`, `redirect.TrailingSlash`); configurable middleware constructors return `chain.Middleware` (or `(chain.Middleware, error)` when they validate input; security-enforcing middleware such as `firewall.AllowHosts` returns a deny-all middleware alongside its error, because `chain.Compose` skips a `nil` middleware and an ignored error must not fail open). No `enable bool` parameters: callers omit a middleware to disable it (`chain.Compose` skips `nil`).
  - Context lookups return `(value, ok bool)` (`proxy.PeerAddrFromContext`, `requestlog.RequestIDFromContext`).
  - Use `time.Duration` for durations and `netip.Addr`/`netip.AddrPort`/`netip.Prefix` for IPs, never raw `int` seconds or address strings in return values.
  - Report failures with `error` values wrapping sentinels, not `(ok bool, message string)` pairs; verification functions return `nil` only on success (`passwd.Verify`). Function types are defined types (`type CheckFunc func(...)`), not aliases — with `chain.Middleware = func(http.Handler) http.Handler` as the intentional exception for seamless `net/http` and third-party middleware interoperability.
  - Prefer one constructor with explicit arguments over several `NewXWithY` variants.
- **Return errors in new constructors and decoders**: Avoid `panic` in library code (prefer error-returning constructors like `token.NewGenerator`, `htmlview.New`).
- **Guard nil/zero-value receivers**: Exported methods on types that require a constructor must never panic when called on a `nil` or zero-value receiver; return an `ErrUninitialized` sentinel (or `false` for boolean checks such as `Verify`) instead (e.g., `aescrypt.GCM`, `sig.Signer`, `token.Generator`/`Validator`, `htmlview.Renderer`, `logfmt.Handler`). Types with safe zero values (such as `passwd.Hasher`/`Verifier`, which default to Argon2id) must still guard `nil` receivers with `ErrUninitialized`.
- **Sentinel errors**: Every package that can fail must export sentinel errors (`var ErrX = errors.New("<pkg>: ...")`), and returned errors must wrap them (`fmt.Errorf("...: %w", ErrX)`) so callers can branch with `errors.Is` instead of matching error strings. Packages under `internal/` are the exception: callers outside the module cannot import them, so they export no sentinels and their error messages carry no package prefix. They return plain reasons (`errors.New("invalid CIDR prefix")`, unexported if they need matching in tests), which public packages wrap under their own sentinel (`fmt.Errorf("%w at index %d: %w", ErrInvalidPrefix, i, err)`).
- **Defensive ownership**: Clone caller-provided slices/maps (especially cryptographic keys and allowlists) on construction so caller mutation cannot corrupt internal state, and never mutate caller backing arrays.
- **Design for rotation and migration**: Version wire formats (`v1.<kid>.<payload>`) and support upgrade signaling (`needsUpgrade` in `security/passwd`, key-ring rotation via `KeyID` in `security/token`) so consumers can rotate keys or algorithms with zero downtime.

### C. Minimal External Dependencies (Prefer the Go Standard Library)

Keep external dependencies as few as possible to minimize supply-chain risk, maintenance burden, and transitive dependency bloat for downstream consumers.

- **Prefer the official Go standard library**: Whenever writing new code or extending existing packages, use functionality from the Go standard library (`crypto/subtle`, `net/netip`, `os.OpenInRoot`, `slices`, `maps`, `cmp`, `log/slog`, `testing/slogtest`, etc.) instead of introducing third-party packages.
- **Avoid adding new external dependencies**: Treat adding a new module to `go.mod` as a last resort. Only introduce an external dependency when the capability cannot be safely and reasonably built on the standard library and the dependency is well-maintained and trustworthy.
- **Drop dependencies when the standard library catches up**: When newer Go releases provide standard-library equivalents for existing third-party functionality, migrate to the standard library and remove the external dependency.

### D. Avoid Code Duplication (Single Source of Truth)

Avoid duplicating logic across packages or within a package so bugs, security fixes, and edge cases only have to be solved once and callers never experience subtle behavior drift.

- **One owner per responsibility**: Compose existing packages instead of re-implementing their behavior in another package (e.g., `http/middleware/proxy` owns all reverse-proxy header parsing and trust checks; `http/middleware/redirect` delegates HTTPS checks to `proxy.IsHTTPS`, and `http/middleware/requestlog` logs the already-resolved request rather than re-parsing forwarding headers).
- **Share non-public helpers via `internal/`**: When multiple packages genuinely need the same low-level parsing, validation, or normalization logic that does not belong in a public API, extract it into a focused package under `internal/` (such as `internal/netutil`) rather than copying helper functions across packages (`internal/xmlenc` does the same for XML serialization, and `internal/httprec` for the response recorder shared by `requestlog` and `recoverer`).
- **Reuse repo packages**: Prefer existing sibling packages (`security/sig`, `http/middleware/proxy`, etc.) over duplicating local utilities.

---

## 3. Repository Layout & Package Invariants

| Directory | Purpose | Key Invariants (Do Not Regress) |
|---|---|---|
| `config/dotenv` | `.env` loader | Ignores `#` comment lines and blank lines, strips ` #` inline comments after unquoted values or closing quotes (`#` inside quotes and without preceding whitespace is literal), handles CRLF, BOM and `export`, strips matching quotes and rejects unterminated quotes or text after a closing quote, validates keys against `[-._a-zA-Z][-._a-zA-Z0-9]*`, rejects NUL bytes, parses the whole file before setting anything, does not overwrite pre-existing env vars, never echoes raw lines in parse errors; `Load` requires the file while `LoadOptional` ignores only `os.ErrNotExist`. |
| `config/env` | Typed env getters | Every getter trims whitespace and treats unset/empty/blank as absent (raw access is `os.LookupEnv`); typed getters share one generic `parse` helper; clean fallbacks (copied slices), reject `NaN`/`Inf` in float parsers, wrap `ErrNotSet`/`ErrInvalidValue` without echoing raw values, keep zero external dependencies. |
| `http/atom`, `http/rss`, `http/sitemap` | XML feed & sitemap builders | Fluent builders are intentional (feeds are built up in loops); the sitemap namespace is fixed in the `XMLName` tags of `URLSet` and `Index` (no `XMLNS` field); sitemap `ToXML` rejects bad entries (`ErrInvalid`: absolute http(s) `loc` under 2048 chars, known `ChangeFreq`, priority 0.0–1.0 in steps of 0.1) and enforces `MaxURLs`/`MaxBytes` (`ErrTooLarge`); `ToXML(XMLOptions)` defaults to compact XML with header and encodes through the shared `internal/xmlenc.Marshal`; the Atom namespace is fixed in `Feed.XMLName`'s tag (no overridable `xmlns` field) and `rss.Feed.MarshalXML` always writes `version="2.0"` (no `Version` field); `atom` and `rss` `ToXML` validate the spec's required elements first, returning `ErrInvalid` naming the field; dates are typed, never strings (`atom`: `time.Time`, `*time.Time` when optional; `rss`: `rss.Date` writing RFC 1123Z and omitted when zero); `rss.Channel.SetTTL` takes a `time.Duration` rounded up to minutes; `int64` media lengths; `sitemap.URL.SetPriority(float64)` clamps `[0.0, 1.0]`, rounds to one decimal and clears `NaN`/`Inf`; sitemap `LastMod` is `*time.Time` and `Priority` `*float64` so `0.0` is still written; optional attributes use `,omitempty`. |
| `http/conditional` | Conditional GET/HEAD (`If-None-Match`) for rendered responses | `NotModified` evaluates `If-None-Match` only for `GET`/`HEAD` and only with a non-zero `ETag` under a storing `Policy`; the zero `Policy` (and any unknown `Scope`) sends `Cache-Control: no-store`, deletes any `ETag`, and never answers `304`; `MaxAge` is truncated to whole seconds and clamped at `0`; `If-None-Match` is tokenized as quoted strings (opaque tags may contain commas), uses RFC 9110 weak comparison (`W/` ignored, case-sensitive prefix), accepts `*` only as the whole field value, and any malformed member stops the scan with no match (fail closed, pinned by `FuzzNotModified`); `ETag` is a validated type (`NewETag` rejects empty and non-`etagc` bytes with `ErrInvalidETag`, never echoing the value, and returns the zero `ETag` on error); `ETagFromFields` delegates to `security/digest.Fields`; nil `w`/`r` return `false` without writing; stateless and goroutine-safe. |
| `http/htmlview` | HTML template rendering | `Renderer` built by `New`, which requires an `fs.FS` (embed.FS, or `os.OpenRoot(dir).FS()` for confined disk reads; no direct-disk path) and pre-parses every view through one `load` helper shared with `HotReload`; buffer rendered output in memory before calling `w.WriteHeader`; set `Content-Type: text/html; charset=utf-8` only when unset; reject status codes outside 200–599 (`ErrInvalidStatusCode`) before writing anything; ignore `http.ErrBodyNotAllowed` on body writes; configuration errors wrap `ErrInvalidOptions`, broken templates (including a missing layout) `ErrParseTemplate`; every error wraps a sentinel; a nil or zero-value `*Renderer` returns `ErrUninitialized` without writing, and a nil `http.ResponseWriter` returns `ErrNilResponseWriter`. |
| `http/webfile` | `io.ReadSeeker` file helpers | `DetectContentType` sniffs up to 512 bytes via `http.DetectContentType` (never trusting filename extensions) and `SHA256` streams via `io.Copy`; both go through one `fromStart` helper that seeks to the start, reads, and always seeks back to the start (including on read errors), wrapping `ErrRead` (preserving the reader's own errors such as `io.ErrUnexpectedEOF`) and `ErrSeek`, joined when both fail; no HMAC here (keyed signing belongs to `security/sig`). |
| `http/middleware/assets` | CSS/JS bundler & static server | One constructor `New(fs.FS, Options)` (disk via `os.OpenRoot(dir).FS()`, never raw paths); one walk and one serve path; protect `devMode` reloads with `sync.RWMutex` and expose bundles only via lock-safe accessors (`CSSPath`/`JSPath`/`CSSBundle`/`JSBundle`); DevMode rebuilds only on bundle/static-asset requests (never page requests) and sends `Cache-Control: no-cache`; skip hidden dotfiles/dot-directories (except `.well-known`); serve via `http.ServeContent`; enforce `GET`/`HEAD` (`405`) on both bundles and static files; use `minify/v2` and SHA-256 cache busting; bundles always get `public, max-age=31536000, immutable` (outside DevMode) while `Options.CacheControl` applies only to static files, which carry a SHA-256 `ETag` computed when indexing; per-file logs at Debug, one summary per build; constructor errors wrap `ErrNilFS`/`ErrBuild`; a nil or zero-value `*Middleware` returns empty accessors and passes requests to `next`. |
| `http/middleware/firewall` | Body limits & CIDR/Host allowlists | Fail closed on empty allowlist (`AllowPrefixes`, `AllowHosts`); `AllowHosts` validates entries via `netutil.IsValidHost` (skipping blanks) and on error returns `ErrInvalidHost` *with a deny-all middleware*, so an ignored error never drops the allowlist from the chain; `LimitRequestBody` rejects a declared `Content-Length` over the limit with `413` before `next` and caps other bodies with `http.MaxBytesReader`; match hosts via `netutil.MatchHost` (port-less entries match any port, ported entries only that port); parse IPv4 & IPv6 via `netutil.ParseAddr` and normalize 4-in-6 CIDR prefixes via `netutil.NormalizePrefix`. |
| `http/middleware/headers` | Security response headers | `HSTSMaxAge`/`Security` and HSTS constants are `time.Duration`; omit `Strict-Transport-Security` when the max-age is under one second; `Security` leaves `includeSubDomains` opt-in; guard `HSTSPreload` on `HSTSIncludeSubDomains && HSTSMaxAge >= HSTSOneYear`; one constructor `Security(Options)` whose zero value applies safe defaults (`nosniff`, `SAMEORIGIN`, `strict-origin-when-cross-origin`) with explicit `DisableFrameOptions`/`DisableReferrerPolicy` opt-outs and opt-in CSP/CSP-Report-Only/Permissions/COOP/COEP/CORP; enumerated header values are typed strings (`FrameOptions`, `ReferrerPolicy`, `CrossOriginOpenerPolicy`, `CrossOriginEmbedderPolicy`, `CrossOriginResourcePolicy`); the header list is computed once at construction. |
| `http/middleware/healthz` | Liveness & readiness probes | Handle `GET` and `HEAD` with `Cache-Control: no-store` and answer other methods on the probe path with `405` + `Allow: GET, HEAD`; omit body on `HEAD`; `Probe` always answers `ok` (only `LivenessProbe` says `pong`); log `check` errors at Warn via `slogctx`, never in the response; normalize path trimming/leading `/` in `Probe`. |
| `http/middleware/chain` | Middleware composition | Clone input slice and skip `nil` entries; outermost middleware executes first. |
| `http/middleware/proxy` | Reverse proxy headers & trust helpers | `StripHeaders` unconditionally strips canonicalized, deduplicated header names (not validated, so custom headers work; blanks ignored; an empty list strips nothing) on a cloned `r.Header` (zero-alloc pass-through when none are present, pinned by an `AllocsPerRun` test) so forwarding headers a proxy passes through cannot reach downstream middleware or `IsHTTPS`; docs never claim specific vendors' forwarding-header behaviour; combine all header values and walk right-to-left (`RealIPFromTrusted`, `ForwardedHeadersFromTrusted` stopping at untrusted hops); strict RFC 7239 `Forwarded` scanning (`ParseForwarded`/`ForwardedElement`) reading `for`/`host`/`proto` only from the trusted proxy suffix (bounded by `proxyCount`, clamped to at least 1, never mutating `r.Host`); enforce trusted proxy CIDRs (`[]netip.Prefix`) via shared `IsTrustedRequest`/`IsHTTPS` and preserve original peer in `PeerAddrFromContext`; keep the exported surface to what callers need (raw-string trust checks and the XFF walk stay unexported); `ParseTrustedProxies` errors wrap `ErrInvalidPrefix` with the entry index and reason, never the raw value; return addresses as `netip.Addr`/`netip.AddrPort` (`PeerAddr`), never raw strings; stop header lookup in `RealIPFromTrusted` once a configured header is present. |
| `http/middleware/recoverer` | Panic recovery | Always re-panic `http.ErrAbortHandler` (the original value, so wrapping survives); capture `debug.Stack()`; a `nil` `PanicHandler` logs the panic and stack at Error via `slogctx` and writes `500`; track the response with `internal/httprec` and, once it has started, give the handler a discarding writer and abort with `http.ErrAbortHandler` instead of appending an error to a partial response. |
| `http/middleware/redirect` | HTTPS, host, trailing slash | Relative redirects in `TrailingSlash` collapsing leading `//` while preserving safe `RawPath`; build absolute URLs via `url.URL` (never raw `r.RequestURI`); `308` for non-GET/HEAD; case-insensitive host matching via `netutil.MatchHost` (shared with `firewall.AllowHosts`), including in `HostsFromTrusted` cycle detection; clone host maps; `ForceHTTPSFromTrusted` and `HostsFromTrusted` validate hosts/cycles and return sentinel errors (`ErrNoHosts`, `ErrInvalidHost`, `ErrCycle`) identifying the entry (index, or quoted source host) (no `enable` flag: callers omit the middleware to disable it); `HostsFromTrusted` resolves chains at construction so every source takes one redirect; build absolute targets with one `absoluteURL(r, scheme, host)` helper; delegate HTTPS/proxy checks to `proxy.IsHTTPS`. |
| `http/middleware/requestlog` | OTel HTTP request logger | Completed-request logging enabled by default (`DisableRequestLogging` to disable), including panicking requests (logged with `error.type=panic`/`aborted`, then re-panicked); never parses forwarding headers directly — logs resolved `r.RemoteAddr`, `r.URL.Scheme`, `r.URL.Host`/`r.Host`, and `proxy.PeerAddr(r)` (mount `http/middleware/proxy` earlier in the chain when behind reverse proxies), splitting host/port via `netutil.SplitHostPort`; `IncludeQuery` and `IncludeHeaders` opt-in by default with sensitive headers always excluded; honour `X-Request-ID` only from `TrustedProxies` (checked with `proxy.IsTrustedRequest`, fail closed) and sanitize it to printable non-whitespace ASCII, otherwise generate a UUIDv4; expose `RequestIDFromContext` returning `(string, bool)`; record the response with the shared `internal/httprec.Recorder` (`Unwrap`, `ReadFrom`, `FlushError`, 1xx-aware). |
| `logging/handler/logfmt` | Kubernetes/OTel logfmt `slog.Handler` | Default writer to `os.Stdout`; UTC `RFC3339Nano` timestamps; automatic top-level OTel `trace_id`/`span_id` extraction (including across `WithGroup`, ignoring empty groups) with deduplication; `Color` off by default, synchronized under mutex, escaping C0/C1 controls and preserving user `time`/`level`/`msg` attrs; pass `testing/slogtest.TestHandler`; a nil/zero-value `Handler` is a no-op (`Enabled` false, `Handle` returns `ErrUninitialized`, `WithAttrs`/`WithGroup` return the receiver). |
| `logging/slogctx` | Context logger helpers | Guard `nil` context in `WithLogger`/`With`/`WithAttrs`/`WithGroup`/log helpers; return `slog.Default()` when context is `nil`, missing, or stores a `nil` `*slog.Logger`. |
| `security/aescrypt` | AES-GCM (AEAD) | Reusable `NewGCM` and one-shot `EncryptGCM`/`DecryptGCM` built on `cipher.NewGCMWithRandomNonce` (random 96-bit nonces prepended to ciphertext and tag, wire format pinned by a known-answer test, works in FIPS 140-only mode), AAD support, and nil/zero-value `GCM` guards returning `ErrUninitialized`; validates key length (16/24/32 bytes) and minimum ciphertext length without panicking. |
| `security/sig` | HMAC signing | One constructor `New(alg crypto.Hash, key)` accepting only SHA-2/SHA-3 (`ErrUnsupportedHash` for MD5, SHA-1, …) and keys of at least `MinKeyLength` (16) bytes (`ErrKeyTooShort`), so it also works in FIPS 140-only mode; key copied; always backed by `crypto/hmac.Equal`; symmetric `Sign`/`SignHex`/`SignReader` and `Verify`/`VerifyHex`/`VerifyReader`; guards zero/nil receivers (`ErrUninitialized`, or `false` from `Verify`/`VerifyHex`) and nil readers (`ErrNilReader`); RFC 4231 known-answer tests. |
| `security/digest` | Field-list SHA-256 fingerprints | `Fields` length-prefixes every field (`len:bytes`) before hashing so distinct field lists never collide (pinned by literal known-answer vectors and `FuzzFieldsInjective`); output is lowercase hex and a stable wire format (changing it would silently change every stored digest and ETag); SHA-256 only (FIPS 140-approved); not a MAC (keyed integrity belongs to `security/sig`). |
| `security/passwd` | Password hashing & policy | Argon2id (`m=65536,t=3,p=2`, 32-byte key default) stored as canonical PHC strings (`$argon2id$v=19$m=…,t=…,p=…$salt$hash`, pinned by an OpenSSL-computed known-answer test); a single `Hasher` (one `NewHasher(Argon2Params)` constructor; zero value = defaults; nil guarded with `ErrUninitialized`) both hashes and verifies so `needsUpgrade` always targets the hashing params; `Verify` returns `(needsUpgrade, err)` where only a `nil` error means success (`ErrMismatch`, `ErrInvalidHash`, …); stored hashes are untrusted: length-capped (512 bytes) before parsing, canonical re-encoding required, salt 8–64 bytes, Argon2id params bounds-checked via `Argon2Params.Validate`; `MaxPasswordBytes` (4096) enforced in `Hash`/`Verify` (`ErrPasswordExceedsMaxBytes`) before hashing; rune-based checks; `DefaultPolicy()` is length-only (8–1024 runes, NIST SP 800-63B); `Policy` returns a composable `CheckFunc` whose violations wrap sentinels and are split with `Violations`. |
| `security/rng` | CSPRNG helpers | Backed by `crypto/rand`; return errors only on invalid lengths/bounds (`ErrInvalidLength` for `Bytes`/`Hex`/`Base64URL`, `ErrInvalidBound` for `IntN`), never for random-source failure (Go 1.24+ `crypto/rand` crashes instead); `IntN` is unbiased via rejection sampling over `crypto/rand.Read`. |
| `security/token` | Expiring encrypted tokens | Versioned AES-GCM (`v1.<kid>.<payload>`) with `kid` key rotation and AAD binding `"v1.<kid>.<kind>"`; strict base64 & CR/LF rejection; `MaxLength` (4096) enforced in `Generate` and before decoding in `Validate` (`ErrTooLong`); reject `.` in `kind` and `keyID`; cached ciphers; guard zero/nil receivers (`ErrUninitialized`); binary plaintext (12-byte Unix seconds + nanoseconds expiry, then raw data) inside the ciphertext; a token is valid up to and including its expiry instant, and `ErrExpired` deliberately does not wrap `ErrInvalid`; time comes from `time.Now` (tests use `testing/synctest`, no injected clocks); `Validate` returns `*Validated` with `Data`, `ExpiresAt`, and `KeyID`. |

---

## 4. Coding, Linting & Concurrency Standards

- **Modern Go idioms**: Use `any` (not `interface{}`), `slices`/`maps`/`cmp`, `strings.SplitSeq`, `WaitGroup.Go`, `slog.DiscardHandler`, and `for range N` where appropriate.
- **Linter**: `golangci-lint` **v2** configured via `.golangci.yml` (`version: "2"`).
  - Enabled linters include `gosec` (audit mode), `govet` (all except `fieldalignment`), `errcheck` (`check-type-assertions` + `check-blank`), `errorlint`, `forcetypeassert`, `modernize`, `gocritic`, `revive`, `sloglint`, `spancheck`, `thelper`, `nolintlint`.
  - Formatters: `gofumpt` and `goimports` via `golangci-lint fmt`.
  - Any `//nolint` directive must have no space before `nolint`, specify the exact linter name(s), and include a clear justification comment (e.g., `//nolint:gosec // reason`).
- **Concurrency**: All HTTP middlewares, `slog.Handler` implementations, and constructed types (ciphers, signers, hashers/verifiers, token generators/validators, asset middleware, etc.) must be goroutine-safe and verified under `go test -race`. Treat constructed values as immutable after construction; any state that must change at runtime (e.g., `assets` dev-mode reloads) must be guarded by a mutex and exposed only through lock-safe accessors.
- **Documentation**: Every package must have a package doc comment and every exported type, function, method, and constant must have a godoc comment. Keep `README.md` and `SECURITY.md` updated when adding or changing public APIs or defaults.
- **`DOCUMENTATION.md` must stay in sync**: Any change to a library (new package, new or changed exported API, changed defaults, behaviour, or security caveats) must update that package's section in `DOCUMENTATION.md` (purpose, how it works, API table, usage examples, and "Be aware" notes) in the same commit. Usage examples must compile against the current API.
- **Good test coverage is mandatory for every change**: New or changed library code must ship with tests covering happy paths, error and malformed inputs, security boundaries, and concurrency where applicable (see Section 5). Do not reduce existing coverage.

---

## 5. Verification & Testing Requirements

Run the full check suite before concluding any code change:

```bash
./build.sh
```

Which executes:
```bash
go mod tidy
go build ./...
go vet ./...
go test -race -count=1 ./...
GODEBUG=fips140=only go test -count=1 ./...
golangci-lint fmt --diff
golangci-lint run ./...
```

Testing expectations:
- **Every package must have tests** covering happy paths, error/malformed inputs, security boundaries (e.g., spoofing, tampering, open redirect, nil inputs), and concurrency where applicable.
- **Test helpers must call `t.Helper()`**.
- **FIPS 140-only mode**: The whole module must keep passing `GODEBUG=fips140=only go test ./...`; use FIPS-approved constructions such as `cipher.NewGCMWithRandomNonce` and HMAC keys of at least 112 bits. Note that this mode only enforces the standard library's cryptography: `security/passwd` uses Argon2id from `golang.org/x/crypto`, which is not a FIPS-approved algorithm, so its passing tests do not make it FIPS-compliant.
- **Fuzz testing**: Parsers and cryptographic verification paths must maintain native `Fuzz*` targets (`internal/netutil` including `SplitHostPort`, `security/aescrypt`, `security/passwd`, `security/sig`, `security/token`, `http/middleware/proxy`, `logging/handler/logfmt`, `config/dotenv`). Run modified fuzz targets with `go test -fuzz=<Target> -fuzztime=2s <pkg>`.

---

## 6. Commit Messages & Automated Releases

Write every commit message as a [Conventional Commit (v1.0.0)](https://www.conventionalcommits.org/): CI rejects pull requests whose commits fail `cog verify`, and Cocogitto derives the next release version from the commit types below.

Format:
```text
<type>[optional scope][!]: <short imperative description>

[optional body]

[optional footer(s), e.g. BREAKING CHANGE: <description>]
```

Allowed types and their automated SemVer release impact:

| Type | SemVer Bump | Purpose |
|---|---|---|
| `feat` | **minor** (`0.X.0`) | New exported capability or feature |
| `fix` | **patch** (`0.0.X`) | Bug fix |
| `security` | **patch** (`0.0.X`) | Security hardening or vulnerability fix |
| `perf` | **patch** (`0.0.X`) | Performance improvement |
| `revert` | **patch** (`0.0.X`) | Revert of a previous commit |
| `feat!` / `fix!` / `BREAKING CHANGE:` | **major** (`X.0.0`) | Breaking public API change |
| `docs`, `refactor`, `test`, `ci`, `build`, `chore`, `style` | *(none)* | Non-release maintenance (unless marked breaking with `!`) |

Release & Go module rules:
- Every push/merge to `master` automatically runs the `release` job in `.github/workflows/build.yml` (after `Build & Test`, `Lint & Format`, and `Vulnerability Check` pass).
- **Cocogitto** (configured in `cog.toml`) determines the next SemVer version from Conventional Commits since the previous tag, updates `RELEASE_NOTES.md`, creates a `[skip ci]` release commit and `vX.Y.Z` Git tag, and pushes both to `master`.
- **Go major version rule**: Once the module is on `v1+`, any breaking change (`!` or `BREAKING CHANGE:`) that cuts `v2.0.0+` also requires updating the module path in `go.mod` and internal imports to `/v2` per Go module semantics.
- Pull requests are validated in CI (`Commit Conventions` job) via `cog verify` against the exact rules in `cog.toml`. Locally, developers can also run `cog check` or install hooks with `cog install-hook commit-msg`.

---

## 7. CI/CD & Supply-Chain Rules

- **GitHub Actions** (`.github/workflows/build.yml`):
  - Keep top-level `permissions: contents: read` and `persist-credentials: false` on all read-only jobs; grant `contents: write` only on the `release` job.
  - **SHA-pin all GitHub Actions** to exact commit SHAs with trailing version comments (e.g., `# v7`, `# v4.2.0`) so Dependabot can update them safely.
  - Pin `golangci-lint-action` to an explicit minor version (avoid `version: latest`).
  - Maintain `Build & Test` (`-race`, plus a `GODEBUG=fips140=only` step), `Lint & Format`, `Vulnerability Check` (`govulncheck`), `Commit Conventions` (PRs via Cocogitto), and `Release` (`master` pushes via Cocogitto) jobs.
- **Dependabot** (`.github/dependabot.yml`): Keep weekly updates active for both `gomod` and `github-actions`.
