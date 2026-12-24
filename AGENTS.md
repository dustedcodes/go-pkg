# AGENTS.md

Default context, guiding principles, and engineering standards for agentic work on `github.com/dustedcodes/go-pkg`.

---

## 1. Repository Overview

`go-pkg` is a reusable Go library monorepo providing foundational packages for web services and applications at Dusted Codes.

- **Module**: `github.com/dustedcodes/go-pkg`
- **Go version**: `1.27.5` (defined in `go.mod`)
- **Default branch**: `master`
- **Dependency philosophy**: Keep third-party dependencies minimal and up to date. Prefer the Go standard library (`crypto/subtle`, `net/netip`, `os.OpenInRoot`, `slices`, `maps`, `cmp`, `log/slog`, etc.) over adding new external modules.
- **Agent harness & tools**: Shared skills (`review`) live in `.claude/skills/` and are registered for Antigravity via `.agents/skills.json`. Shared lifecycle hooks live in `scripts/hooks/` (wired in `.claude/settings.json` and `.agents/hooks.json`). Prefer `gopls` MCP (`.mcp.json`) over text grep for Go symbol navigation (`go_search`, `go_symbol_references`), inspecting APIs (`go_package_api`), safe cross-package renames (`go_rename_symbol`), incremental diagnostics (`go_diagnostics`), and `go_vulncheck`. Keep every `AGENTS.md` file under 24,000 bytes (enforced by `build.sh` and CI) so Antigravity never truncates it.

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

Detailed per-package invariants live in subdirectory `AGENTS.md` files (loaded hierarchically by Antigravity and via companion `CLAUDE.md` files in Claude Code) so every rule file stays comfortably under Antigravity's 24,000-byte cap. Update the relevant subdirectory `AGENTS.md` in the same commit that adds a package or changes an invariant.

| Subtree | Packages | Detailed Invariants |
|---|---|---|
| `config/` | `config/dotenv`, `config/env` | [`config/AGENTS.md`](config/AGENTS.md) |
| `http/` | `http/atom`, `http/rss`, `http/sitemap`, `http/conditional`, `http/htmlview`, `http/webfile`, `http/middleware/{assets,chain,firewall,headers,healthz,proxy,recoverer,redirect,requestlog}` | [`http/AGENTS.md`](http/AGENTS.md) |
| `logging/` | `logging/handler/logfmt`, `logging/slogctx` | [`logging/AGENTS.md`](logging/AGENTS.md) |
| `security/` | `security/aescrypt`, `security/sig`, `security/digest`, `security/passwd`, `security/rng`, `security/token` | [`security/AGENTS.md`](security/AGENTS.md) |
| `internal/` | `internal/httprec`, `internal/netutil`, `internal/xmlenc` | Shared internal helpers (no exported sentinels; wrapped by public packages) |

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

`build.sh` mirrors the CI checks (tidy, verify, build, vet, `-race -cover`, FIPS 140-only tests, fmt diff, lint, shell/hook/JSON/`AGENTS.md` checks, and `govulncheck`).

Testing expectations:
- **Every package must have tests** covering happy paths, error/malformed inputs, security boundaries (e.g., spoofing, tampering, open redirect, nil inputs), and concurrency where applicable.
- **Test helpers must call `t.Helper()`**.
- **FIPS 140-only mode**: The whole module must keep passing `GODEBUG=fips140=only go test ./...`; use FIPS-approved constructions such as `cipher.NewGCMWithRandomNonce` and HMAC keys of at least 112 bits. Note that this mode only enforces the standard library's cryptography: `security/passwd` uses Argon2id from `golang.org/x/crypto`, which is not a FIPS-approved algorithm, so its passing tests do not make it FIPS-compliant.
- **Fuzz testing**: Parsers and cryptographic verification paths must maintain native `Fuzz*` targets (`internal/netutil` including `SplitHostPort`, `security/aescrypt`, `security/passwd`, `security/sig`, `security/token`, `http/middleware/chain`, `http/middleware/proxy`, `logging/handler/logfmt`, `config/dotenv`). Run modified fuzz targets with `go test -fuzz=<Target> -fuzztime=2s <pkg>`.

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
