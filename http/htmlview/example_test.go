package htmlview_test

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing/fstest"

	"github.com/dustedcodes/go-pkg/http/htmlview"
)

func ExampleRenderer_WriteView() {
	// In an application FS is usually an embed.FS, or os.OpenRoot(dir) and
	// its FS method together with HotReload during development.
	templates := fstest.MapFS{
		"layout.html": {Data: []byte(`{{define "layout"}}<main>{{template "body" .}}</main>{{end}}`)},
		"home.html":   {Data: []byte(`{{define "body"}}<h1>Hello, {{.Name}}</h1>{{end}}`)},
	}
	views, err := htmlview.New(htmlview.Options{
		FS:            templates,
		LayoutName:    "layout",
		TemplateFiles: map[string][]string{"home": {"layout.html", "home.html"}},
	})
	if err != nil {
		fmt.Println(err)
		return
	}

	handler := func(w http.ResponseWriter, _ *http.Request) {
		err := views.WriteView(w, http.StatusOK, "home", struct{ Name string }{"<Ann>"})
		if errors.Is(err, htmlview.ErrWriteResponse) {
			return // headers already sent; log and move on
		}
		if err != nil {
			http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		}
	}

	rec := httptest.NewRecorder()
	handler(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	fmt.Println(rec.Code, rec.Header().Get("Content-Type"))
	fmt.Println(rec.Body.String())
	// Output:
	// 200 text/html; charset=utf-8
	// <main><h1>Hello, &lt;Ann&gt;</h1></main>
}
