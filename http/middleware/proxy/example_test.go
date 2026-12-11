package proxy_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"

	"github.com/dustedcodes/go-pkg/http/middleware/proxy"
)

func ExampleForwardedHeadersFromTrusted() {
	// Typically loaded with env.Prefixes("TRUSTED_PROXIES", nil).
	trusted, err := proxy.ParseTrustedProxies("10.0.0.0/8")
	if err != nil {
		panic(err)
	}

	app := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		fmt.Println("client:", r.RemoteAddr)
		fmt.Println("peer:", proxy.PeerAddr(r))
		fmt.Println("https:", proxy.IsHTTPS(r, trusted))
		fmt.Println("url:", r.URL.String())
	})
	handler := proxy.ForwardedHeadersFromTrusted(trusted, 1)(app)

	// A request relayed by a load balancer at 10.0.0.7.
	req := httptest.NewRequest(http.MethodGet, "http://internal:8080/orders", nil)
	req.RemoteAddr = "10.0.0.7:51234"
	req.Header.Set("Forwarded", `for=203.0.113.9;host=shop.example.com;proto=https`)
	handler.ServeHTTP(httptest.NewRecorder(), req)

	// Output:
	// client: 203.0.113.9
	// peer: 10.0.0.7:51234
	// https: true
	// url: https://shop.example.com/orders
}
