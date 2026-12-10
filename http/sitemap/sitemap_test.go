package sitemap

import (
	"encoding/xml"
	"errors"
	"math"
	"reflect"
	"strings"
	"testing"
	"time"
)

var testTime = time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)

func fullURLSet() *URLSet {
	return NewURLSet().
		AddURL(NewURL("https://example.org/").
			SetLastMod(testTime).
			SetChangeFreq(ChangeFreqDaily).
			SetPriority(1.0)).
		AddURL(NewURL("https://example.org/search?q=go&page=2").
			SetPriority(0)).
		AddURL(NewURL("http://example.org/about").
			SetChangeFreq(ChangeFreqNever).
			SetPriority(0.75))
}

const fullURLSetGolden = `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url>
    <loc>https://example.org/</loc>
    <lastmod>2026-05-01T12:00:00Z</lastmod>
    <changefreq>daily</changefreq>
    <priority>1</priority>
  </url>
  <url>
    <loc>https://example.org/search?q=go&amp;page=2</loc>
    <priority>0</priority>
  </url>
  <url>
    <loc>http://example.org/about</loc>
    <changefreq>never</changefreq>
    <priority>0.8</priority>
  </url>
</urlset>`

func TestURLSetToXMLGolden(t *testing.T) {
	got, err := fullURLSet().ToXML(XMLOptions{Indent: true})
	if err != nil {
		t.Fatalf("ToXML: %v", err)
	}
	if string(got) != fullURLSetGolden {
		t.Errorf("got:\n%s\nwant:\n%s", got, fullURLSetGolden)
	}
}

func TestToXMLOptions(t *testing.T) {
	set := NewURLSet().AddURL(NewURL("https://example.org/"))
	const body = `<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>https://example.org/</loc></url></urlset>`
	tests := []struct {
		name string
		opts XMLOptions
		want string
	}{
		{"zero value is compact with header", XMLOptions{}, xml.Header + body},
		{"omit header", XMLOptions{OmitHeader: true}, body},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := set.ToXML(tt.opts)
			if err != nil {
				t.Fatalf("ToXML: %v", err)
			}
			if string(got) != tt.want {
				t.Errorf("got:\n%s\nwant:\n%s", got, tt.want)
			}
		})
	}
}

func TestEmptyURLSet(t *testing.T) {
	got, err := NewURLSet().ToXML(XMLOptions{OmitHeader: true})
	if err != nil {
		t.Fatalf("ToXML: %v", err)
	}
	if want := `<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"></urlset>`; string(got) != want {
		t.Errorf("got %s, want %s", got, want)
	}
}

func TestURLSetRoundTrip(t *testing.T) {
	want := fullURLSet()
	data, err := want.ToXML(XMLOptions{})
	if err != nil {
		t.Fatalf("ToXML: %v", err)
	}
	var got URLSet
	if err := xml.Unmarshal(data, &got); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	want.XMLName = xml.Name{Space: "http://www.sitemaps.org/schemas/sitemap/0.9", Local: "urlset"}
	if !reflect.DeepEqual(&got, want) {
		t.Errorf("round trip mismatch:\ngot:  %+v\nwant: %+v", got, *want)
	}
}

func TestUnmarshalRejectsForeignNamespace(t *testing.T) {
	var set URLSet
	if err := xml.Unmarshal([]byte(`<urlset xmlns="http://example.org/other"></urlset>`), &set); err == nil {
		t.Error("Unmarshal accepted a <urlset> outside the sitemap namespace")
	}
}

func TestSetPriority(t *testing.T) {
	tests := []struct {
		in   float64
		want *float64
	}{
		{0.5, new(0.5)},
		{0.75, new(0.8)},
		{0.04, new(0.0)},
		{-1, new(0.0)},
		{2, new(1.0)},
		{math.NaN(), nil},
		{math.Inf(1), nil},
		{math.Inf(-1), nil},
	}
	for _, tt := range tests {
		got := NewURL("https://example.org/").SetPriority(0.3).SetPriority(tt.in).Priority
		if !reflect.DeepEqual(got, tt.want) {
			t.Errorf("SetPriority(%v) = %v, want %v", tt.in, deref(got), deref(tt.want))
		}
	}
}

func deref(p *float64) any {
	if p == nil {
		return nil
	}
	return *p
}

func TestZeroTimeClearsLastMod(t *testing.T) {
	if u := NewURL("https://example.org/").SetLastMod(testTime).SetLastMod(time.Time{}); u.LastMod != nil {
		t.Errorf("URL.LastMod = %v, want nil", u.LastMod)
	}
	if s := NewSitemap("https://example.org/s.xml").SetLastMod(testTime).SetLastMod(time.Time{}); s.LastMod != nil {
		t.Errorf("Sitemap.LastMod = %v, want nil", s.LastMod)
	}
}

func TestURLSetValidation(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(s *URLSet)
		want   string
	}{
		{"nil entry", func(s *URLSet) { s.URLs[1] = nil }, "urls[1] is nil"},
		{"empty loc", func(s *URLSet) { s.URLs[0].Loc = "" }, "urls[0].loc must be an absolute http or https URL"},
		{"relative loc", func(s *URLSet) { s.URLs[0].Loc = "/about" }, "urls[0].loc must be an absolute http or https URL"},
		{"protocol-relative loc", func(s *URLSet) { s.URLs[0].Loc = "//example.org/" }, "urls[0].loc must be an absolute"},
		{"javascript loc", func(s *URLSet) { s.URLs[0].Loc = "javascript:alert(1)" }, "urls[0].loc must be an absolute"},
		{"ftp loc", func(s *URLSet) { s.URLs[0].Loc = "ftp://example.org/" }, "urls[0].loc must be an absolute"},
		{"no host", func(s *URLSet) { s.URLs[0].Loc = "https:///path" }, "urls[0].loc must be an absolute"},
		{"unparsable loc", func(s *URLSet) { s.URLs[0].Loc = "https://example.org/\x7f" }, "urls[0].loc must be an absolute"},
		{"loc too long", func(s *URLSet) { s.URLs[2].Loc = "https://example.org/" + strings.Repeat("a", 2028) }, "urls[2].loc must be shorter than 2048 characters"},
		{"zero lastmod", func(s *URLSet) { s.URLs[0].LastMod = new(time.Time) }, "urls[0].lastmod must not be the zero time"},
		{"unknown changefreq", func(s *URLSet) { s.URLs[0].ChangeFreq = "sometimes" }, "urls[0].changefreq must be one of"},
		{"priority above 1", func(s *URLSet) { s.URLs[0].Priority = new(1.5) }, "urls[0].priority must be between"},
		{"priority negative", func(s *URLSet) { s.URLs[0].Priority = new(-0.1) }, "urls[0].priority must be between"},
		{"priority NaN", func(s *URLSet) { s.URLs[0].Priority = new(math.NaN()) }, "urls[0].priority must be between"},
		{"priority tiny", func(s *URLSet) { s.URLs[0].Priority = new(1e-7) }, "urls[0].priority must be between"},
		{"priority two decimals", func(s *URLSet) { s.URLs[0].Priority = new(0.25) }, "urls[0].priority must be between"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := fullURLSet()
			tt.mutate(s)
			data, err := s.ToXML(XMLOptions{})
			if !errors.Is(err, ErrInvalid) {
				t.Fatalf("err = %v, want ErrInvalid", err)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("err = %q, want it to contain %q", err, tt.want)
			}
			if data != nil {
				t.Errorf("data = %q, want nil on error", data)
			}
		})
	}
}

func TestLocAtLengthLimit(t *testing.T) {
	loc := "https://example.org/" + strings.Repeat("a", maxLocLength-len("https://example.org/"))
	if _, err := NewURLSet().AddURL(NewURL(loc)).ToXML(XMLOptions{}); err != nil {
		t.Errorf("ToXML with a %d-character loc: %v", len(loc), err)
	}
}

func TestURLCountLimit(t *testing.T) {
	s := NewURLSet()
	for range MaxURLs {
		s.AddURL(NewURL("https://example.org/"))
	}
	if _, err := s.ToXML(XMLOptions{}); err != nil {
		t.Fatalf("ToXML with MaxURLs entries: %v", err)
	}
	s.AddURL(NewURL("https://example.org/"))
	if _, err := s.ToXML(XMLOptions{}); !errors.Is(err, ErrTooLarge) {
		t.Errorf("err = %v, want ErrTooLarge", err)
	}
}

func TestByteLimit(t *testing.T) {
	// 30,000 near-maximal URLs are well under MaxURLs but over 50 MiB.
	loc := "https://example.org/" + strings.Repeat("a", maxLocLength-len("https://example.org/"))
	s := NewURLSet()
	for range 30_000 {
		s.AddURL(NewURL(loc))
	}
	if _, err := s.ToXML(XMLOptions{}); !errors.Is(err, ErrTooLarge) {
		t.Errorf("err = %v, want ErrTooLarge", err)
	}
}

func TestIndex(t *testing.T) {
	idx := NewIndex().
		AddSitemap(NewSitemap("https://example.org/sitemap-1.xml").SetLastMod(testTime)).
		AddSitemap(NewSitemap("https://example.org/sitemap-2.xml"))
	got, err := idx.ToXML(XMLOptions{Indent: true, OmitHeader: true})
	if err != nil {
		t.Fatalf("ToXML: %v", err)
	}
	const want = `<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <sitemap>
    <loc>https://example.org/sitemap-1.xml</loc>
    <lastmod>2026-05-01T12:00:00Z</lastmod>
  </sitemap>
  <sitemap>
    <loc>https://example.org/sitemap-2.xml</loc>
  </sitemap>
</sitemapindex>`
	if string(got) != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}

	var back Index
	if err := xml.Unmarshal(got, &back); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	idx.XMLName = xml.Name{Space: "http://www.sitemaps.org/schemas/sitemap/0.9", Local: "sitemapindex"}
	if !reflect.DeepEqual(&back, idx) {
		t.Errorf("round trip mismatch:\ngot:  %+v\nwant: %+v", back, *idx)
	}
}

func TestIndexValidation(t *testing.T) {
	tests := []struct {
		name  string
		entry *Sitemap
		want  string
	}{
		{"nil entry", nil, "sitemaps[1] is nil"},
		{"relative loc", NewSitemap("/sitemap.xml"), "sitemaps[1].loc must be an absolute http or https URL"},
		{"zero lastmod", &Sitemap{Loc: "https://example.org/s.xml", LastMod: new(time.Time)}, "sitemaps[1].lastmod must not be the zero time"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			idx := NewIndex().AddSitemap(NewSitemap("https://example.org/s.xml")).AddSitemap(tt.entry)
			_, err := idx.ToXML(XMLOptions{})
			if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("err = %v, want ErrInvalid containing %q", err, tt.want)
			}
		})
	}
}

func TestIndexCountLimit(t *testing.T) {
	idx := NewIndex()
	idx.Sitemaps = make([]*Sitemap, MaxURLs+1)
	if _, err := idx.ToXML(XMLOptions{}); !errors.Is(err, ErrTooLarge) {
		t.Errorf("err = %v, want ErrTooLarge", err)
	}
}

func TestToXMLDoesNotModify(t *testing.T) {
	s := fullURLSet()
	if _, err := s.ToXML(XMLOptions{Indent: true}); err != nil {
		t.Fatalf("ToXML: %v", err)
	}
	if !reflect.DeepEqual(s, fullURLSet()) {
		t.Error("ToXML modified the URLSet")
	}
}

func TestEncodeError(t *testing.T) {
	// time.Time cannot be written as RFC 3339 outside the years 0-9999.
	s := NewURLSet().AddURL(NewURL("https://example.org/").SetLastMod(time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)))
	if _, err := s.ToXML(XMLOptions{}); !errors.Is(err, ErrEncode) {
		t.Errorf("err = %v, want ErrEncode", err)
	}
}

func TestNilReceiversDoNotPanic(t *testing.T) {
	var s *URLSet
	if _, err := s.ToXML(XMLOptions{}); !errors.Is(err, ErrUninitialized) {
		t.Errorf("nil URLSet.ToXML err = %v, want ErrUninitialized", err)
	}
	if s.AddURL(nil) != nil {
		t.Error("AddURL on nil *URLSet must return nil")
	}
	var u *URL
	if u.SetLastMod(time.Now()).SetChangeFreq(ChangeFreqDaily).SetPriority(0.5) != nil {
		t.Error("fluent methods on nil *URL must return nil")
	}
	var idx *Index
	if _, err := idx.ToXML(XMLOptions{}); !errors.Is(err, ErrUninitialized) {
		t.Errorf("nil Index.ToXML err = %v, want ErrUninitialized", err)
	}
	if idx.AddSitemap(nil) != nil {
		t.Error("AddSitemap on nil *Index must return nil")
	}
	var sm *Sitemap
	if sm.SetLastMod(time.Now()) != nil {
		t.Error("SetLastMod on nil *Sitemap must return nil")
	}
}
