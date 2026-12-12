# Security Policy

## Supported Versions

Security fixes are applied to the latest release on the default branch (`master`) targeting the latest stable Go toolchain.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report suspected vulnerabilities privately via GitHub's **Private Vulnerability Reporting** ("Report a vulnerability" under the repository's **Security** tab) or by emailing the maintainer directly via the contact details on [dusted.codes](https://dusted.codes).

Please include:
- Affected package(s) and version/commit SHA
- A clear description of the vulnerability and potential impact
- Minimal reproduction steps or a proof-of-concept test case

We aim to acknowledge reports within 48 hours and coordinate a fix and disclosure timeline with the reporter.

## Security Guidance for Consumers

- **`security/aescrypt`**: Uses authenticated AES-GCM (`NewGCM`, `EncryptGCM` / `DecryptGCM`) with random 96-bit nonces and optional AAD binding.
- **`security/sig`**: Construct a `Signer` once with `New(crypto.SHA256, key)` (only SHA-2 and SHA-3 are accepted, and keys must be at least `MinKeyLength` = 16 bytes) and always verify with `Verify`/`VerifyHex`/`VerifyReader` (constant time) rather than comparing MACs yourself. Sign a timestamp or nonce with the message to prevent replay.
- **`security/token`**: Use `NewGenerator` / `NewValidator` for versioned AES-GCM tokens with URL-safe key IDs for zero-downtime key rotation and sentinel errors (`ErrExpired`, `ErrInvalid`, `ErrUnknownKeyID`).
- **`security/passwd`**: Default hashing uses Argon2id (`64 MiB`, `t=3`, `p=2`). Hashes are stored in the standard PHC string format. Prefer `Hash` / `Verify` (or one `Hasher` from `NewHasher` for both hashing and verifying with custom parameters), rely on the built-in `MaxPasswordBytes` (4096-byte) cap in `Hash`/`Verify` and on `DefaultPolicy()` (1024 runes) or your own `MaxLengthCheck` on public registration endpoints, treat any non-nil error from `Verify` as a failed login (returning the same response for `ErrMismatch` and `ErrInvalidHash`), always check `needsUpgrade` on successful login to re-hash passwords with outdated parameters, and verify against a dummy hash for unknown usernames so response times don't reveal which accounts exist.
- **`http/middleware/proxy` & `http/middleware/redirect`**: All forwarding-header helpers (`RealIPFromTrusted`, `ForwardedHeadersFromTrusted`, `ForceHTTPSFromTrusted`, `HostsFromTrusted`) require explicit trusted proxy CIDRs (`[]netip.Prefix`), strictly parse RFC 7239 `Forwarded` headers (reading `for`, `host`, and `proto` only from the trusted proxy suffix) and walk `X-Forwarded-For` right-to-left skipping trusted proxies, and share peer-trust checks via `proxy.IsTrustedRequest` / `proxy.IsHTTPS`. Trust is only as narrow as the CIDRs you list (a whole cluster range lets every workload in it set forwarding headers), and with several proxies that append `X-Forwarded-Proto`/`X-Forwarded-Host` the innermost proxy wins, so prefer RFC 7239 `Forwarded` there. Redirect targets are built only from configured hosts (never `r.Host`), and a `redirect` constructor error returns a `nil` middleware (redirects are not access control), so never ignore it and rely on HSTS for downgrade protection.
- **`http/middleware/firewall`**: Both `AllowPrefixes` and `AllowHosts` fail closed if given an empty allowlist, and `AllowHosts` rejects invalid entries with `ErrInvalidHost` while still returning a deny-all middleware, so an ignored error cannot remove the allowlist. Behind a proxy, `AllowPrefixes` checks the forwarded client IP, so it is only as strict as the proxy middleware's trusted CIDRs. `LimitRequestBody` rejects oversized declared bodies with `413`, but handlers must still check read errors for chunked bodies. Host entries without a port match any port; entries with a port match only that port (the same rule applies to the `redirect` host lists).
- **`http/middleware/headers`**: `headers.Security(headers.Options{})` preserves baseline `X-Content-Type-Options: nosniff`, `X-Frame-Options: SAMEORIGIN`, and `Referrer-Policy: strict-origin-when-cross-origin` unless explicitly opted out via `DisableFrameOptions` / `DisableReferrerPolicy`. Roll out HSTS gradually (e.g., `HSTSFiveMinutes` / `HSTSOneDay` before `HSTSOneYear`), only enable `HSTSIncludeSubDomains` once all subdomains serve valid HTTPS, test new CSP policies with `ContentSecurityPolicyReportOnly` first, prefer `COOPSameOriginAllowPopups` over `COOPSameOrigin` if your application uses OAuth/SSO or payment popups, and only add `COEPRequireCORP` once every cross-origin resource you embed sends CORP or CORS headers.
- **`http/middleware/healthz`**: `check` errors are logged at Warn but never written to the response. Every probe request runs `check`, so keep probes off the public internet (or keep `check` cheap / cached) to avoid turning `/ready` into a database-load amplifier.
- **`http/middleware/recoverer`**: Panic values and stacks are logged (by default through `slogctx` at Error) but never written to the response. A panic after the response started aborts the connection rather than appending an error to a partial `200`, so CDNs and caches cannot store a corrupted response as successful.
- **`http/middleware/requestlog`**: Never trusts raw forwarding headers directly — logs the already-resolved request attributes (mount `http/middleware/proxy` earlier in the chain when behind reverse proxies so proxy trust is enforced in one place). Honours an incoming `X-Request-ID` only from `TrustedProxies` (otherwise generates one, so clients cannot forge or collide request IDs), omits query strings (`IncludeQuery`) and arbitrary request headers (`IncludeHeaders`) by default, and always excludes sensitive headers (`Authorization`, `Cookie`, `Set-Cookie`, `Proxy-Authorization`, `X-API-Key`, `X-Auth-Token`). `url.path` is always logged, so redact secret-bearing paths.
- **`http/atom` & `http/rss`**: `ToXML` refuses (`ErrInvalid`) to encode feeds that break RFC 4287 / RSS 2.0. All text is XML-escaped, but `NewHTML` content (Atom) and item descriptions (RSS) are rendered as HTML by feed readers, so sanitize user-supplied HTML before adding it to a feed.
