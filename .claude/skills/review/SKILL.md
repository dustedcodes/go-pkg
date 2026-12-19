---
name: review
description: Pre-PR diff, library API, and security review checklist for go-pkg — verifies AGENTS.md and subdirectory package invariants, sentinel errors, nil/zero receiver guards, fail-closed constructors, DOCUMENTATION.md sync, fuzz/known-answer/FIPS tests, and CI supply-chain rules. Use before committing, opening a PR, or when asked to review changes.
---

# Review changes against `go-pkg` standards

Use this checklist before concluding a substantial change or reviewing a diff/PR.

## 1. Security & cryptography review (AGENTS.md §2A)

- **Fail closed by default**: empty allowlists deny; unknown key IDs, expired tokens, and invalid signatures are rejected; untrusted peers cannot spoof proxy headers; security-enforcing middleware constructors return a deny-all middleware alongside any error.
- **No secret leaks**: sensitive headers (`Authorization`, `Cookie`, `Set-Cookie`, `Proxy-Authorization`, `X-API-Key`, `X-Auth-Token`) redacted; URL query strings omitted by default; never echo raw `.env` lines, credentials, invalid ETags, CIDR strings, or password hashes into errors or logs.
- **Cryptography & constant-time checks**: AES-GCM AEAD (`cipher.NewGCMWithRandomNonce`), `crypto/subtle.ConstantTimeCompare` / `crypto/hmac.Equal`, Argon2id with bounded params, `crypto/rand`, `base64.RawURLEncoding.Strict()`.
- **Bounded untrusted input & path confinement**: lengths/bounds/divisors checked before slicing or allocating; disk reads via `fs.FS` / `os.OpenInRoot` / `os.Root`; redirects built with `url.URL` or normalized relative paths.

## 2. Library API & package invariants (AGENTS.md §2B–§4 + subdirectory `AGENTS.md`)

- Prefer `gopls` MCP (`go_diagnostics`, `go_symbol_references`, `go_package_api`, `go_rename_symbol`) to audit callers, unused symbols, and exported API surface.
- **Library discipline**: exported sentinel errors (`var ErrX = errors.New("<pkg>: ...")`) wrapped with `%w` (except `internal/` packages); nil/zero-value receiver guards returning `ErrUninitialized` (or `false`); options structs passed by value with safe zero values; no `enable bool` flags; defensive cloning of caller slices/maps.
- Check touched packages against their subdirectory `AGENTS.md` (`config/AGENTS.md`, `http/AGENTS.md`, `logging/AGENTS.md`, `security/AGENTS.md`) and update it in the same commit if an invariant changed.
- **`DOCUMENTATION.md` sync**: any new package, exported API change, default change, or security caveat is updated in `DOCUMENTATION.md` (with compiling usage examples) and `README.md`/`SECURITY.md` where relevant.

## 3. Tests & verification (AGENTS.md §5)

- Happy paths, malformed/error inputs, security boundaries, and concurrency (`-race`) covered without reducing coverage.
- Known-answer test vectors preserved for cryptographic/wire formats; native `Fuzz*` targets updated and run with `-fuzztime=2s` when parsers/verifiers change.
- Test helpers call `t.Helper()`; time-dependent tests use `testing/synctest`; `GODEBUG=fips140=only go test ./...` passes.

## 4. Releases, CI & harness (AGENTS.md §6–§7)

- Planned Conventional Commit type matches the intended SemVer release bump (note `/v2` module path rule for `v1+` breaking changes); `RELEASE_NOTES.md` was not hand-edited and no tags were created.
- GitHub Actions keep `permissions: contents: read`, `persist-credentials: false`, full 40-char SHA pins (`# vN`), and pass `github.event.*` via `env:`.
- Root and subdirectory `AGENTS.md` files each stay under 24,000 bytes; `./build.sh` passes cleanly.
