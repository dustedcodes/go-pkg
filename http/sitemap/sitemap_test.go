package sitemap

import (
	"errors"
	"math"
	"strings"
	"testing"
	"time"
)

func TestURLSet_ToXML(t *testing.T) {
	urlSet := NewURLSet().AddURL(
		NewURL("https://example.com/").
			SetLastMod(time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)).
			SetChangeFreq("daily").
			SetPriority(1.0),
	)

	data, err := urlSet.ToXML(XMLOptions{})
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

func TestURLSet_DefaultsZeroTimeAndPriority(t *testing.T) {
	u := NewURL("https://example.com/a").
		SetLastMod(time.Time{}).
		SetChangeFreq(ChangeFreqWeekly).
		SetPriority(1.5)
	if u.Priority != "1.0" || u.LastMod != "" {
		t.Fatalf("unexpected URL fields: %+v", u)
	}
	u2 := NewURL("https://example.com/b").SetPriority(-0.5)
	if u2.Priority != "0.0" {
		t.Fatalf("expected clamped priority 0.0, got %q", u2.Priority)
	}
	uNaN := NewURL("https://example.com/nan").SetPriority(0.8).SetPriority(math.NaN())
	if uNaN.Priority != "" {
		t.Fatalf("expected empty priority for NaN, got %q", uNaN.Priority)
	}
	uInf := NewURL("https://example.com/inf").SetPriority(math.Inf(1))
	if uInf.Priority != "" {
		t.Fatalf("expected empty priority for +Inf, got %q", uInf.Priority)
	}

	// Zero-value URLSet defaults XMLNS automatically.
	data, err := (&URLSet{URLs: []*URL{u, u2}}).ToXML(XMLOptions{OmitHeader: true})
	if err != nil {
		t.Fatalf("ToXML failed: %v", err)
	}
	if !strings.Contains(string(data), `xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"`) {
		t.Fatalf("missing default xmlns in %q", string(data))
	}
}

func TestNilReceiversDoNotPanic(t *testing.T) {
	var set *URLSet
	if _, err := set.ToXML(XMLOptions{}); !errors.Is(err, ErrUninitialized) {
		t.Errorf("nil URLSet.ToXML err = %v, want ErrUninitialized", err)
	}
	if set.AddURL(nil) != nil {
		t.Error("AddURL on nil *URLSet must return nil")
	}
	var u *URL
	if u.SetLastMod(time.Now()).SetChangeFreq(ChangeFreqDaily).SetPriority(0.5) != nil {
		t.Error("fluent methods on nil *URL must return nil")
	}
}
