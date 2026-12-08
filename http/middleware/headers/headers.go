// Package headers provides HTTP middleware for setting standard security response headers.
package headers

import (
	"fmt"
	"net/http"
)

// SecurityOptions configures the HTTP security headers applied by SecurityWithOptions.
type SecurityOptions struct {
	HSTSMaxAge                int
	HSTSIncludeSubDomains     bool
	HSTSPreload               bool
	FrameOptions              string
	ReferrerPolicy            string
	ContentSecurityPolicy     string
	PermissionsPolicy         string
	CrossOriginOpenerPolicy   string
	CrossOriginResourcePolicy string
}

// Security sets standard HTTP security response headers on every response.
// Strict-Transport-Security is only set when hstsMaxAge > 0.
func Security(hstsMaxAge int) func(http.Handler) http.Handler {
	return SecurityWithOptions(SecurityOptions{
		HSTSMaxAge:            hstsMaxAge,
		HSTSIncludeSubDomains: true,
		FrameOptions:          "SAMEORIGIN",
		ReferrerPolicy:        "strict-origin-when-cross-origin",
	})
}

// SecurityWithOptions sets configurable HTTP security response headers on every response.
func SecurityWithOptions(opts SecurityOptions) func(http.Handler) http.Handler {
	var hstsValue string
	if opts.HSTSMaxAge > 0 {
		hstsValue = fmt.Sprintf("max-age=%d", opts.HSTSMaxAge)
		if opts.HSTSIncludeSubDomains {
			hstsValue += "; includeSubDomains"
		}
		if opts.HSTSPreload {
			hstsValue += "; preload"
		}
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				h := w.Header()
				if hstsValue != "" {
					h.Set("Strict-Transport-Security", hstsValue)
				}
				h.Set("X-Content-Type-Options", "nosniff")
				if opts.FrameOptions != "" {
					h.Set("X-Frame-Options", opts.FrameOptions)
				}
				if opts.ReferrerPolicy != "" {
					h.Set("Referrer-Policy", opts.ReferrerPolicy)
				}
				if opts.ContentSecurityPolicy != "" {
					h.Set("Content-Security-Policy", opts.ContentSecurityPolicy)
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
