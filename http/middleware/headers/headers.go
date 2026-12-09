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
	HSTSFiveMinutes = 5 * time.Minute //nolint:revive // Names the duration value (like HSTSOneDay), not a unit.
	HSTSOneDay      = 24 * time.Hour
	HSTSOneWeek     = 7 * HSTSOneDay
	HSTSOneYear     = 365 * HSTSOneDay
	HSTSTwoYears    = 2 * HSTSOneYear
)

// Standard X-Frame-Options directive values.
const (
	FrameOptionsDeny       = "DENY"
	FrameOptionsSameOrigin = "SAMEORIGIN"
)

// Standard Referrer-Policy directive values.
const (
	ReferrerPolicyNoReferrer                  = "no-referrer"
	ReferrerPolicyNoReferrerWhenDowngrade     = "no-referrer-when-downgrade"
	ReferrerPolicyOrigin                      = "origin"
	ReferrerPolicyOriginWhenCrossOrigin       = "origin-when-cross-origin"
	ReferrerPolicySameOrigin                  = "same-origin"
	ReferrerPolicyStrictOrigin                = "strict-origin"
	ReferrerPolicyStrictOriginWhenCrossOrigin = "strict-origin-when-cross-origin"
	ReferrerPolicyUnsafeURL                   = "unsafe-url"
)

// Standard Cross-Origin-Opener-Policy (COOP) directive values.
const (
	COOPUnsafeNone            = "unsafe-none"
	COOPSameOriginAllowPopups = "same-origin-allow-popups"
	COOPSameOrigin            = "same-origin"
)

// Standard Cross-Origin-Resource-Policy (CORP) directive values.
const (
	CORPSameOrigin  = "same-origin"
	CORPSameSite    = "same-site"
	CORPCrossOrigin = "cross-origin"
)

// SecurityOptions configures the HTTP security headers applied by SecurityWithOptions.
// Its zero value provides safe defaults: X-Content-Type-Options: nosniff,
// X-Frame-Options: SAMEORIGIN, and Referrer-Policy: strict-origin-when-cross-origin.
// High-impact headers (HSTS, CSP, Permissions-Policy, COOP, and CORP) remain disabled
// until explicitly configured.
type SecurityOptions struct {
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
	FrameOptions string

	// DisableFrameOptions omits X-Frame-Options even when FrameOptions is empty.
	DisableFrameOptions bool

	// ReferrerPolicy sets Referrer-Policy (e.g., ReferrerPolicyStrictOriginWhenCrossOrigin,
	// ReferrerPolicyNoReferrer). When empty, it defaults to
	// ReferrerPolicyStrictOriginWhenCrossOrigin unless DisableReferrerPolicy is true.
	ReferrerPolicy string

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
	CrossOriginOpenerPolicy string

	// CrossOriginResourcePolicy sets Cross-Origin-Resource-Policy (e.g., CORPSameOrigin,
	// CORPSameSite, CORPCrossOrigin). Empty omits the header.
	//
	// Caution: Setting CORPSameOrigin or CORPSameSite globally blocks cross-origin loading
	// of images, scripts, and other assets even when CORS headers allow it.
	CrossOriginResourcePolicy string
}

// Security sets safe default HTTP security response headers on every response:
// X-Content-Type-Options: nosniff, X-Frame-Options: SAMEORIGIN, and
// Referrer-Policy: strict-origin-when-cross-origin.
//
// Strict-Transport-Security is only set when hstsMaxAge is at least one second and applies
// only to the current host. To opt into includeSubDomains, preload, or additional
// headers such as Content-Security-Policy, pass SecurityOptions to SecurityWithOptions.
func Security(hstsMaxAge time.Duration) chain.Middleware {
	return SecurityWithOptions(SecurityOptions{HSTSMaxAge: hstsMaxAge})
}

// SecurityWithOptions sets configurable HTTP security response headers on every response.
// X-Content-Type-Options: nosniff is always set; X-Frame-Options defaults to SAMEORIGIN
// and Referrer-Policy defaults to strict-origin-when-cross-origin unless explicitly
// disabled via DisableFrameOptions / DisableReferrerPolicy. All other headers are only set
// when configured on opts. Headers are applied before calling the next handler so downstream
// handlers may override or remove individual headers per route.
func SecurityWithOptions(opts SecurityOptions) chain.Middleware {
	var hstsValue string
	if seconds := int64(opts.HSTSMaxAge / time.Second); seconds > 0 {
		hstsValue = "max-age=" + strconv.FormatInt(seconds, 10)
		if opts.HSTSIncludeSubDomains {
			hstsValue += "; includeSubDomains"
			if opts.HSTSPreload && opts.HSTSMaxAge >= HSTSOneYear {
				hstsValue += "; preload"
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

	return func(next http.Handler) http.Handler {
		if next == nil {
			next = http.NotFoundHandler()
		}
		return http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				h := w.Header()
				if hstsValue != "" {
					h.Set("Strict-Transport-Security", hstsValue)
				}
				h.Set("X-Content-Type-Options", "nosniff")
				if frameOptions != "" {
					h.Set("X-Frame-Options", frameOptions)
				}
				if referrerPolicy != "" {
					h.Set("Referrer-Policy", referrerPolicy)
				}
				if opts.ContentSecurityPolicy != "" {
					h.Set("Content-Security-Policy", opts.ContentSecurityPolicy)
				}
				if opts.ContentSecurityPolicyReportOnly != "" {
					h.Set("Content-Security-Policy-Report-Only", opts.ContentSecurityPolicyReportOnly)
				}
				if opts.PermissionsPolicy != "" {
					h.Set("Permissions-Policy", opts.PermissionsPolicy)
				}
				if opts.CrossOriginOpenerPolicy != "" {
					h.Set("Cross-Origin-Opener-Policy", opts.CrossOriginOpenerPolicy)
				}
				if opts.CrossOriginResourcePolicy != "" {
					h.Set("Cross-Origin-Resource-Policy", opts.CrossOriginResourcePolicy)
				}
				next.ServeHTTP(w, r)
			},
		)
	}
}
