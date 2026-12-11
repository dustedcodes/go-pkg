package firewall_test

import (
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"net/netip"

	"github.com/dustedcodes/go-pkg/http/middleware/chain"
	"github.com/dustedcodes/go-pkg/http/middleware/firewall"
)

func Example() {
	hosts, err := firewall.AllowHosts([]string{"example.com", "www.example.com"}, nil)
	if err != nil {
		log.Fatal(err)
	}
	admins := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}

	handler := chain.Compose(
		hosts,
		firewall.AllowPrefixes(admins, nil),
		firewall.LimitRequestBody(1<<20), // 1 MiB
	)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "welcome, admin")
	}))

	for _, tc := range []struct{ host, remote string }{
		{"example.com", "10.1.2.3:5555"},
		{"example.com", "203.0.113.9:5555"},
		{"evil.test", "10.1.2.3:5555"},
	} {
		req := httptest.NewRequest(http.MethodGet, "/admin", nil)
		req.Host, req.RemoteAddr = tc.host, tc.remote
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		fmt.Println(tc.host, tc.remote, rec.Code)
	}

	// Output:
	// example.com 10.1.2.3:5555 200
	// example.com 203.0.113.9:5555 403
	// evil.test 10.1.2.3:5555 421
}
