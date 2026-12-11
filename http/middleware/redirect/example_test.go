package redirect_test

import (
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"net/netip"

	"github.com/dustedcodes/go-pkg/http/middleware/chain"
	"github.com/dustedcodes/go-pkg/http/middleware/redirect"
)

func Example() {
	trusted := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}

	forceHTTPS, err := redirect.ForceHTTPSFromTrusted(trusted, "example.com", "www.example.com")
	if err != nil {
		log.Fatal(err)
	}
	canonical, err := redirect.HostsFromTrusted(trusted, map[string]string{
		"www.example.com": "example.com",
	})
	if err != nil {
		log.Fatal(err)
	}
	handler := chain.Compose(forceHTTPS, canonical, redirect.TrailingSlash)(http.NotFoundHandler())

	for _, target := range []string{
		"http://example.com/about",
		"https://www.example.com/about",
		"https://example.com/about/?ref=nav",
	} {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
		fmt.Println(rec.Code, rec.Header().Get("Location"))
	}

	// Output:
	// 301 https://example.com/about
	// 301 https://example.com/about
	// 301 /about?ref=nav
}
