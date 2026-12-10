package assets_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing/fstest"

	"github.com/dustedcodes/go-pkg/http/middleware/assets"
)

func ExampleNew() {
	// In an application this is usually an embed.FS, or os.OpenRoot(dir) and
	// its FS method together with DevMode during development.
	static := fstest.MapFS{
		"css/site.css": {Data: []byte("body { margin: 0px; }")},
		"img/logo.svg": {Data: []byte("<svg/>")},
	}
	a, err := assets.New(static, assets.Options{CacheControl: "public, max-age=3600"})
	if err != nil {
		fmt.Println(err)
		return
	}

	// Templates link to the content-hashed bundle via a.CSSPath().
	pages := http.NotFoundHandler()
	h := a.Handler(pages)

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, a.CSSPath(), nil))
	fmt.Println(rec.Body.String(), "|", rec.Header().Get("Cache-Control"))

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/img/logo.svg", nil))
	fmt.Println(rec.Header().Get("Content-Type"), "|", rec.Header().Get("Cache-Control"))
	// Output:
	// body{margin:0} | public, max-age=31536000, immutable
	// image/svg+xml | public, max-age=3600
}
