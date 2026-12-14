// Package headers provides HTTP middleware for setting standard security response headers.
package headers

import (
	"net/http"
	"strconv"
	"time"

	"github.com/dustedcodes/go-pkg/http/middleware/chain"
)

// Common Strict-Transport-Security max-age durations.
// Start with a short duration (such as HSTSFiveMinutes or HSTSOneDay) when rolling out
// HSTS to verify HTTPS works reliably before increasing to HSTSOneYear or HSTSTwoYears.
const (
	HSTSFiveMinutes = 5 * time.Minute //nolint:revive,nolintlint // Names the duration value (like HSTSOneDay), not a unit; only some revive builds flag it.
	HSTSOneDay      = 24 * time.Hour
	HSTSOneWeek     = 7 * HSTSOneDay
	HSTSOneYear     = 365 * HSTSOneDay
	HSTSTwoYears    = 2 * HSTSOneYear
)

// FrameOptions is an X-Frame-Options directive value.
type FrameOptions string

// Standard X-Frame-Options directive values.
const (
	FrameOptionsDeny       FrameOptions = "DENY"
	FrameOptionsSameOrigin FrameOptions = "SAMEORIGIN"
)

// ReferrerPolicy is a Referrer-Policy directive value.
type ReferrerPolicy string

// Standard Referrer-Policy directive values.
const (
	ReferrerPolicyNoReferrer                  ReferrerPolicy = "no-referrer"
	ReferrerPolicyNoReferrerWhenDowngrade     ReferrerPolicy = "no-referrer-when-downgrade"
	ReferrerPolicyOrigin                      ReferrerPolicy = "origin"
	ReferrerPolicyOriginWhenCrossOrigin       ReferrerPolicy = "origin-when-cross-origin"
	ReferrerPolicySameOrigin                  ReferrerPolicy = "same-origin"
	ReferrerPolicyStrictOrigin                ReferrerPolicy = "strict-origin"
	ReferrerPolicyStrictOriginWhenCrossOrigin ReferrerPolicy = "strict-origin-when-cross-origin"
	ReferrerPolicyUnsafeURL                   ReferrerPolicy = "unsafe-url"
)

// CrossOriginOpenerPolicy is a Cross-Origin-Opener-Policy (COOP) directive value.
type CrossOriginOpenerPolicy string

// Standard Cross-Origin-Opener-Policy (COOP) directive values.
const (
	COOPUnsafeNone            CrossOriginOpenerPolicy = "unsafe-none"
	COOPSameOriginAllowPopups CrossOriginOpenerPolicy = "same-origin-allow-popups"
	COOPSameOrigin            CrossOriginOpenerPolicy = "same-origin"
)

// CrossOriginResourcePolicy is a Cross-Origin-Resource-Policy (CORP) directive value.
type CrossOriginResourcePolicy string

// Standard Cross-Origin-Resource-Policy (CORP) directive values.
const (
	CORPSameOrigin  CrossOriginResourcePolicy = "same-origin"
	CORPSameSite    CrossOriginResourcePolicy = "same-site"
	CORPCrossOrigin CrossOriginResourcePolicy = "cross-origin"
)

// CrossOriginEmbedderPolicy is a Cross-Origin-Embedder-Policy (COEP) directive value.
type CrossOriginEmbedderPolicy string

// Standard Cross-Origin-Embedder-Policy (COEP) directive values.
const (
	COEPUnsafeNone     CrossOriginEmbedderPolicy = "unsafe-none"
	COEPRequireCORP    CrossOriginEmbedderPolicy = "require-corp"
	COEPCredentialless CrossOriginEmbedderPolicy = "credentialless" //nolint:gosec // G101 false positive: a COEP directive name, not a credential.
)

// Options configures the HTTP security headers applied by Security.
// Its zero value provides safe defaults: X-Content-Type-Options: nosniff,
// X-Frame-Options: SAMEORIGIN, and Referrer-Policy: strict-origin-when-cross-origin.
// High-impact headers (HSTS, CSP, Permissions-Policy, COOP, COEP, and CORP) remain
// disabled until explicitly configured.
type Options struct {
	// HSTSMaxAge sets the Strict-Transport-Security max-age. It is truncated to whole
	// seconds; values below one second omit the header. Use constants such as
	// HSTSFiveMinutes, HSTSOneDay, HSTSOneYear, or HSTSTwoYears.
	//
	// Caution: Browsers refuse to connect if HTTPS breaks before max-age expires.
	// Start with a short max-age when rolling out HSTS.
	HSTSMaxAge time.Duration

	// HSTSIncludeSubDomains appends "; includeSubDomains" to Strict-Transport-Security
	// when the header is set.
	//
	// Caution: Only enable this once every subdomain (including staging and internal hosts)
	// serves valid HTTPS, or browsers will refuse to connect to those subdomains.
	HSTSIncludeSubDomains bool

	// HSTSPreload appends "; preload" to Strict-Transport-Security.
	// To prevent emitting invalid preload directives, it is only applied when
	// HSTSIncludeSubDomains is true and HSTSMaxAge >= HSTSOneYear.
	//
	// Caution: Submitting a domain to browser HSTS preload lists is effectively permanent
	// and takes months to undo.
	HSTSPreload bool

	// FrameOptions sets X-Frame-Options (e.g., FrameOptionsSameOrigin, FrameOptionsDeny).
	// When empty, it defaults to FrameOptionsSameOrigin unless DisableFrameOptions is true.
	FrameOptions FrameOptions

	// DisableFrameOptions omits X-Frame-Options even when FrameOptions is empty.
	DisableFrameOptions bool

	// ReferrerPolicy sets Referrer-Policy (e.g., ReferrerPolicyStrictOriginWhenCrossOrigin,
	// ReferrerPolicyNoReferrer). When empty, it defaults to
	// ReferrerPolicyStrictOriginWhenCrossOrigin unless DisableReferrerPolicy is true.
	ReferrerPolicy ReferrerPolicy

	// DisableReferrerPolicy omits Referrer-Policy even when ReferrerPolicy is empty.
	DisableReferrerPolicy bool

	// ContentSecurityPolicy sets Content-Security-Policy. Empty omits the header.
	// Test new policies with ContentSecurityPolicyReportOnly first to avoid blocking
	// legitimate scripts, styles, or third-party integrations.
	ContentSecurityPolicy string

	// ContentSecurityPolicyReportOnly sets Content-Security-Policy-Report-Only so browsers
	// report CSP violations without blocking resources. Empty omits the header.
	ContentSecurityPolicyReportOnly string

	// PermissionsPolicy sets Permissions-Policy (e.g., "camera=(), microphone=()").
	// Empty omits the header.
	PermissionsPolicy string

	// CrossOriginOpenerPolicy sets Cross-Origin-Opener-Policy (e.g., COOPSameOriginAllowPopups,
	// COOPSameOrigin). Empty omits the header.
	//
	// Caution: COOPSameOrigin severs window.opener for cross-origin popups and can break
	// OAuth/SSO or payment popup flows.
	CrossOriginOpenerPolicy CrossOriginOpenerPolicy

	// CrossOriginResourcePolicy sets Cross-Origin-Resource-Policy (e.g., CORPSameOrigin,
	// CORPSameSite, CORPCrossOrigin). Empty omits the header.
	//
	// Caution: Setting CORPSameOrigin or CORPSameSite globally blocks cross-origin loading
	// of images, scripts, and other assets even when CORS headers allow it.
	CrossOriginResourcePolicy CrossOriginResourcePolicy

	// CrossOriginEmbedderPolicy sets Cross-Origin-Embedder-Policy (e.g., COEPRequireCORP,
	// COEPCredentialless). Empty omits the header. Together with COOPSameOrigin it makes
	// the page cross-origin isolated (required for SharedArrayBuffer).
	//
	// Caution: COEPRequireCORP blocks every cross-origin resource that does not send
	// Cross-Origin-Resource-Policy or CORS headers.
	CrossOriginEmbedderPolicy CrossOriginEmbedderPolicy
}

// Security sets HTTP security response headers on every response, computed once from
// opts. X-Content-Type-Options: nosniff is always set; X-Frame-Options defaults to SAMEORIGIN
// and Referrer-Policy defaults to strict-origin-when-cross-origin unless explicitly
// disabled via DisableFrameOptions / DisableReferrerPolicy. All other headers are only set
// when configured on opts; Strict-Transport-Security needs an HSTSMaxAge of at least one
// second and applies only to the current host unless HSTSIncludeSubDomains is set.
// Headers are applied before calling the next handler so downstream handlers may override
// or remove individual headers per route.
func Security(opts Options) chain.Middleware {
	var hsts string
	if seconds := int64(opts.HSTSMaxAge / time.Second); seconds > 0 {
		hsts = "max-age=" + strconv.FormatInt(seconds, 10)
		if opts.HSTSIncludeSubDomains {
			hsts += "; includeSubDomains"
			if opts.HSTSPreload && opts.HSTSMaxAge >= HSTSOneYear {
				hsts += "; preload"
			}
		}
	}

	frameOptions := opts.FrameOptions
	if opts.DisableFrameOptions {
		frameOptions = ""
	} else if frameOptions == "" {
		frameOptions = FrameOptionsSameOrigin
	}

	referrerPolicy := opts.ReferrerPolicy
	if opts.DisableReferrerPolicy {
		referrerPolicy = ""
	} else if referrerPolicy == "" {
		referrerPolicy = ReferrerPolicyStrictOriginWhenCrossOrigin
	}

	var set []header
	for _, h := range []header{
		{"Strict-Transport-Security", hsts},
		{"X-Content-Type-Options", "nosniff"},
		{"X-Frame-Options", string(frameOptions)},
		{"Referrer-Policy", string(referrerPolicy)},
		{"Content-Security-Policy", opts.ContentSecurityPolicy},
		{"Content-Security-Policy-Report-Only", opts.ContentSecurityPolicyReportOnly},
		{"Permissions-Policy", opts.PermissionsPolicy},
		{"Cross-Origin-Opener-Policy", string(opts.CrossOriginOpenerPolicy)},
		{"Cross-Origin-Embedder-Policy", string(opts.CrossOriginEmbedderPolicy)},
		{"Cross-Origin-Resource-Policy", string(opts.CrossOriginResourcePolicy)},
	} {
		if h.value != "" {
			set = append(set, h)
		}
	}

	return func(next http.Handler) http.Handler {
		if next == nil {
			next = http.NotFoundHandler()
		}
		return http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				h := w.Header()
				for _, kv := range set {
					h.Set(kv.name, kv.value)
				}
				next.ServeHTTP(w, r)
			},
		)
	}
}

// header is one response header set by Security.
type header struct{ name, value string }
