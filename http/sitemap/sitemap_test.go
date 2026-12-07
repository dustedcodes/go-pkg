package sitemap

import (
	"strings"
	"testing"
	"time"
)

func TestURLSet_ToXML(t *testing.T) {
	urlSet := NewURLSet().AddURL(
		NewURL("https://example.com/").
			SetLastMod(time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)).
			SetChangeFreq("daily").
			SetPriority("1.0"),
	)

	data, err := urlSet.ToXML(false, true)
	if err != nil {
		t.Fatalf("ToXML failed: %v", err)
	}

	got := string(data)
	wantRoot := `<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">`
	if !strings.Contains(got, wantRoot) {
		t.Fatalf("expected root element %q in %q", wantRoot, got)
	}
	if strings.Contains(got, "<URLSet") {
		t.Fatalf("unexpected <URLSet> wrapper in %q", got)
	}
	if !strings.Contains(got, "<loc>https://example.com/</loc>") {
		t.Errorf("missing <loc> in %q", got)
	}
	if !strings.Contains(got, "<lastmod>2026-12-07</lastmod>") {
		t.Errorf("missing <lastmod> in %q", got)
	}
}
