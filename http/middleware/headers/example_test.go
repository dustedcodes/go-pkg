package headers_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"

	"github.com/dustedcodes/go-pkg/http/middleware/headers"
)

func ExampleSecurity() {
	secure := headers.Security(headers.Options{
		HSTSMaxAge:              headers.HSTSOneDay, // raise to HSTSOneYear once HTTPS is proven
		ContentSecurityPolicy:   "default-src 'self'",
		CrossOriginOpenerPolicy: headers.COOPSameOriginAllowPopups,
	})

	app := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		// Routes may override a header per route, e.g. to forbid framing entirely.
		w.Header().Set("X-Frame-Options", string(headers.FrameOptionsDeny))
	})

	rec := httptest.NewRecorder()
	secure(app).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://example.com/", nil))
	for _, name := range []string{
		"Strict-Transport-Security",
		"X-Content-Type-Options",
		"X-Frame-Options",
		"Referrer-Policy",
		"Content-Security-Policy",
		"Cross-Origin-Opener-Policy",
	} {
		fmt.Printf("%s: %s\n", name, rec.Header().Get(name))
	}

	// Output:
	// Strict-Transport-Security: max-age=86400
	// X-Content-Type-Options: nosniff
	// X-Frame-Options: DENY
	// Referrer-Policy: strict-origin-when-cross-origin
	// Content-Security-Policy: default-src 'self'
	// Cross-Origin-Opener-Policy: same-origin-allow-popups
}
