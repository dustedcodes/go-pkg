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

- **`security/aes`**: Prefer `EncryptGCM` / `DecryptGCM` (authenticated AES-GCM). `Encrypt` / `Decrypt` use unauthenticated AES-CBC and must only be used when paired with Encrypt-then-MAC authentication.
- **`security/token`**: Prefer `NewGCMGenerator` / `NewGCMValidator` (versioned `v2` AES-GCM tokens with key IDs for zero-downtime key rotation). Use `LegacyKeys` only during migration from `v1` tokens.
- **`security/pwd`**: Default hashing uses Argon2id (`64 MiB`, `t=3`, `p=2`). Always check the `needsUpgrade` return value from `ValidatePassword` and re-hash passwords on successful login when `true`.
- **`http/middleware/proxy` & `http/middleware/redirect`**: Use `GetRealIPFromTrusted`, `ForwardedHeadersFromTrusted`, `ForceHTTPSFromTrusted`, and `HostsFromTrusted` with explicit trusted proxy CIDRs (`[]netip.Prefix`) whenever clients can reach your service directly.
- **`http/middleware/firewall`**: Both `RestrictByIP` and `AllowHosts` fail closed if given an empty allowlist.
- **`http/middleware/headers`**: Start from `DefaultSecurityOptions()` when customizing headers with `SecurityWithOptions` so baseline `X-Frame-Options` and `Referrer-Policy` headers are preserved. Roll out HSTS gradually (e.g., `HSTSFiveMinutes` / `HSTSOneDay` before `HSTSOneYear`), only enable `HSTSIncludeSubDomains` once all subdomains serve valid HTTPS, test new CSP policies with `ContentSecurityPolicyReportOnly` first, and prefer `COOPSameOriginAllowPopups` over `COOPSameOrigin` if your application uses OAuth/SSO or payment popups.
- **`logging/middlewares/httplogger`**: Sensitive headers (`Authorization`, `Cookie`, `Set-Cookie`, `Proxy-Authorization`, `X-API-Key`, `X-Auth-Token`) and URL query strings are excluded by default. Enable `IncludeQuery` only if your application does not pass secrets or PII in query parameters, set `DisableHeaderLogging: true` to omit arbitrary request headers, and configure `TrustedProxies` whenever untrusted clients can reach the service directly.
