package headers

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestSecurity(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	rec := httptest.NewRecorder()
	Security(Options{HSTSMaxAge: HSTSOneYear})(ok).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))

	want := map[string]string{
		"Strict-Transport-Security":           "max-age=31536000",
		"X-Content-Type-Options":              "nosniff",
		"X-Frame-Options":                     string(FrameOptionsSameOrigin),
		"Referrer-Policy":                     string(ReferrerPolicyStrictOriginWhenCrossOrigin),
		"Content-Security-Policy":             "",
		"Content-Security-Policy-Report-Only": "",
		"Permissions-Policy":                  "",
		"Cross-Origin-Opener-Policy":          "",
		"Cross-Origin-Resource-Policy":        "",
	}
	for k, v := range want {
		if got := rec.Header().Get(k); got != v {
			t.Errorf("%s = %q, want %q", k, got, v)
		}
	}

	// hstsMaxAge below one second omits HSTS header while keeping other defaults.
	for _, maxAge := range []time.Duration{0, -1, -time.Hour, 999 * time.Millisecond} {
		rec2 := httptest.NewRecorder()
		Security(Options{HSTSMaxAge: maxAge})(ok).ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "/", nil))
		if got := rec2.Header().Get("Strict-Transport-Security"); got != "" {
			t.Errorf("maxAge=%v: expected empty HSTS, got %q", maxAge, got)
		}
		if got := rec2.Header().Get("X-Frame-Options"); got != string(FrameOptionsSameOrigin) {
			t.Errorf("maxAge=%v: X-Frame-Options = %q, want %q", maxAge, got, string(FrameOptionsSameOrigin))
		}
		if got := rec2.Header().Get("Referrer-Policy"); got != string(ReferrerPolicyStrictOriginWhenCrossOrigin) {
			t.Errorf("maxAge=%v: Referrer-Policy = %q, want %q", maxAge, got, string(ReferrerPolicyStrictOriginWhenCrossOrigin))
		}
	}
}

func TestSecurityPreservesBaseline(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	rec := httptest.NewRecorder()
	Security(Options{
		ContentSecurityPolicyReportOnly: "default-src 'self'",
	})(ok).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))

	want := map[string]string{
		"Strict-Transport-Security":           "",
		"X-Content-Type-Options":              "nosniff",
		"X-Frame-Options":                     string(FrameOptionsSameOrigin),
		"Referrer-Policy":                     string(ReferrerPolicyStrictOriginWhenCrossOrigin),
		"Content-Security-Policy":             "",
		"Content-Security-Policy-Report-Only": "default-src 'self'",
	}
	for k, v := range want {
		if got := rec.Header().Get(k); got != v {
			t.Errorf("%s = %q, want %q", k, got, v)
		}
	}
}

func TestSecurityAllOptions(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	mw := Security(Options{
		HSTSMaxAge:                      HSTSTwoYears,
		HSTSIncludeSubDomains:           true,
		HSTSPreload:                     true,
		FrameOptions:                    FrameOptionsDeny,
		ReferrerPolicy:                  ReferrerPolicyNoReferrer,
		ContentSecurityPolicy:           "default-src 'self'",
		ContentSecurityPolicyReportOnly: "default-src 'none'",
		PermissionsPolicy:               "camera=()",
		CrossOriginOpenerPolicy:         COOPSameOrigin,
		CrossOriginResourcePolicy:       CORPSameSite,
		CrossOriginEmbedderPolicy:       COEPRequireCORP,
	})

	rec := httptest.NewRecorder()
	mw(ok).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))

	want := map[string]string{
		"Strict-Transport-Security":           "max-age=63072000; includeSubDomains; preload",
		"X-Content-Type-Options":              "nosniff",
		"X-Frame-Options":                     "DENY",
		"Referrer-Policy":                     "no-referrer",
		"Content-Security-Policy":             "default-src 'self'",
		"Content-Security-Policy-Report-Only": "default-src 'none'",
		"Permissions-Policy":                  "camera=()",
		"Cross-Origin-Opener-Policy":          "same-origin",
		"Cross-Origin-Resource-Policy":        "same-site",
		"Cross-Origin-Embedder-Policy":        "require-corp",
	}
	for k, v := range want {
		if got := rec.Header().Get(k); got != v {
			t.Errorf("%s = %q, want %q", k, got, v)
		}
	}
}

func TestSecurityZeroValueAndExplicitDisable(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	// Zero-value Options applies safe baseline defaults.
	rec := httptest.NewRecorder()
	Security(Options{})(ok).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))

	wantZero := map[string]string{
		"X-Content-Type-Options":              "nosniff",
		"X-Frame-Options":                     string(FrameOptionsSameOrigin),
		"Referrer-Policy":                     string(ReferrerPolicyStrictOriginWhenCrossOrigin),
		"Strict-Transport-Security":           "",
		"Content-Security-Policy":             "",
		"Content-Security-Policy-Report-Only": "",
		"Permissions-Policy":                  "",
		"Cross-Origin-Opener-Policy":          "",
		"Cross-Origin-Resource-Policy":        "",
	}
	for k, v := range wantZero {
		if got := rec.Header().Get(k); got != v {
			t.Errorf("zero value %s = %q, want %q", k, got, v)
		}
	}

	// Explicit DisableFrameOptions and DisableReferrerPolicy omit those headers.
	recDisabled := httptest.NewRecorder()
	Security(Options{
		FrameOptions:          FrameOptionsDeny,
		DisableFrameOptions:   true,
		ReferrerPolicy:        ReferrerPolicyNoReferrer,
		DisableReferrerPolicy: true,
	})(ok).ServeHTTP(recDisabled, httptest.NewRequest(http.MethodGet, "/", nil))

	if got := recDisabled.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("X-Content-Type-Options = %q, want nosniff", got)
	}
	if got := recDisabled.Header().Get("X-Frame-Options"); got != "" {
		t.Errorf("X-Frame-Options = %q, want empty when DisableFrameOptions=true", got)
	}
	if got := recDisabled.Header().Get("Referrer-Policy"); got != "" {
		t.Errorf("Referrer-Policy = %q, want empty when DisableReferrerPolicy=true", got)
	}
}

func TestHSTSPreloadGuard(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	tests := []struct {
		name string
		opts Options
		want string
	}{
		{
			name: "preload ignored without includeSubDomains",
			opts: Options{
				HSTSMaxAge:            HSTSOneYear,
				HSTSIncludeSubDomains: false,
				HSTSPreload:           true,
			},
			want: "max-age=31536000",
		},
		{
			name: "preload ignored when max-age below one year",
			opts: Options{
				HSTSMaxAge:            HSTSOneDay,
				HSTSIncludeSubDomains: true,
				HSTSPreload:           true,
			},
			want: "max-age=86400; includeSubDomains",
		},
		{
			name: "preload included at exactly one year with includeSubDomains",
			opts: Options{
				HSTSMaxAge:            HSTSOneYear,
				HSTSIncludeSubDomains: true,
				HSTSPreload:           true,
			},
			want: "max-age=31536000; includeSubDomains; preload",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			Security(tc.opts)(ok).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
			if got := rec.Header().Get("Strict-Transport-Security"); got != tc.want {
				t.Errorf("Strict-Transport-Security = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestDownstreamOverride(t *testing.T) {
	custom := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Del("X-Frame-Options")
		w.Header().Set("Referrer-Policy", string(ReferrerPolicyNoReferrer))
		w.WriteHeader(http.StatusOK)
	})

	rec := httptest.NewRecorder()
	Security(Options{})(custom).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))

	if got := rec.Header().Get("X-Frame-Options"); got != "" {
		t.Errorf("X-Frame-Options = %q, want empty after downstream Del", got)
	}
	if got := rec.Header().Get("Referrer-Policy"); got != string(ReferrerPolicyNoReferrer) {
		t.Errorf("Referrer-Policy = %q, want %q", got, string(ReferrerPolicyNoReferrer))
	}
}

func TestHSTSMaxAgeFormatsWholeSeconds(t *testing.T) {
	ok := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	cases := map[time.Duration]string{
		HSTSFiveMinutes:                       "max-age=300",
		HSTSOneDay:                            "max-age=86400",
		HSTSOneWeek:                           "max-age=604800",
		HSTSOneYear:                           "max-age=31536000",
		HSTSTwoYears:                          "max-age=63072000",
		90*time.Second + 500*time.Millisecond: "max-age=90",
	}
	for d, want := range cases {
		rec := httptest.NewRecorder()
		Security(Options{HSTSMaxAge: d})(ok).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
		if got := rec.Header().Get("Strict-Transport-Security"); got != want {
			t.Errorf("Security(%v) HSTS = %q, want %q", d, got, want)
		}
	}
}

func TestNilNextFallsBackToNotFound(t *testing.T) {
	rec := httptest.NewRecorder()
	Security(Options{})(nil).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusNotFound {
		t.Errorf("Security(Options{})(nil) status = %d, want 404", rec.Code)
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("expected security headers on 404 response")
	}
}
