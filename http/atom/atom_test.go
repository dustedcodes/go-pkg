package atom

import (
	"encoding/xml"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

var testTime = time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)

// fullFeed returns a valid feed that sets every field the package supports.
func fullFeed() *Feed {
	return NewFeed("urn:uuid:feed", NewText("Feed"), testTime).
		SetAuthor(NewPerson("Jane").SetEmail("jane@example.org").SetURI("https://example.org/jane")).
		AddLink(NewLink("https://example.org/feed.atom").SetRel(RelSelf).SetType(ContentType).
			SetHrefLang("en").SetTitle("Atom Feed").SetLength(1024)).
		AddCategory(NewCategory("go").SetScheme("https://example.org/tags").SetLabel("Go")).
		AddContributor(NewPerson("Bob")).
		SetGenerator(NewGenerator("Unit Test").SetURI("https://example.org/gen").SetVersion("v1")).
		SetIcon("https://example.org/icon.png").
		SetLogo("https://example.org/logo.png").
		SetRights(NewText("© 2026 Example")).
		SetSubtitle(NewHTML("<b>Sub</b>")).
		AddEntry(NewEntry("urn:uuid:entry-1", NewText("Post 1"), testTime).
			SetAuthor(NewPerson("Alice")).
			SetContent(NewHTML("<p>Body</p>")).
			AddLink(NewLink("https://example.org/1").SetRel(RelAlternate)).
			SetSummary(NewText("Excerpt")).
			AddCategory(NewCategory("news")).
			AddContributor(NewPerson("Carol")).
			SetPublished(testTime.Add(-time.Hour)).
			SetRights(NewText("CC-BY")).
			SetSource(NewSource("urn:uuid:origin").SetTitle("Origin").SetUpdated(testTime))).
		AddEntry(NewEntry("urn:uuid:entry-2", NewText("Post 2"), testTime).
			AddLink(NewLink("https://example.org/2")))
}

const fullFeedGolden = `<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <id>urn:uuid:feed</id>
  <title type="text">Feed</title>
  <updated>2026-05-01T12:00:00Z</updated>
  <author>
    <name>Jane</name>
    <email>jane@example.org</email>
    <uri>https://example.org/jane</uri>
  </author>
  <link href="https://example.org/feed.atom" rel="self" type="application/atom+xml; charset=utf-8" hreflang="en" title="Atom Feed" length="1024"></link>
  <category term="go" scheme="https://example.org/tags" label="Go"></category>
  <contributor>
    <name>Bob</name>
  </contributor>
  <generator uri="https://example.org/gen" version="v1">Unit Test</generator>
  <icon>https://example.org/icon.png</icon>
  <logo>https://example.org/logo.png</logo>
  <rights type="text">© 2026 Example</rights>
  <subtitle type="html">&lt;b&gt;Sub&lt;/b&gt;</subtitle>
  <entry>
    <id>urn:uuid:entry-1</id>
    <title type="text">Post 1</title>
    <updated>2026-05-01T12:00:00Z</updated>
    <author>
      <name>Alice</name>
    </author>
    <content type="html">&lt;p&gt;Body&lt;/p&gt;</content>
    <link href="https://example.org/1" rel="alternate"></link>
    <summary type="text">Excerpt</summary>
    <category term="news"></category>
    <contributor>
      <name>Carol</name>
    </contributor>
    <published>2026-05-01T11:00:00Z</published>
    <rights type="text">CC-BY</rights>
    <source>
      <id>urn:uuid:origin</id>
      <title>Origin</title>
      <updated>2026-05-01T12:00:00Z</updated>
    </source>
  </entry>
  <entry>
    <id>urn:uuid:entry-2</id>
    <title type="text">Post 2</title>
    <updated>2026-05-01T12:00:00Z</updated>
    <link href="https://example.org/2"></link>
  </entry>
</feed>`

func TestToXMLGolden(t *testing.T) {
	got, err := fullFeed().ToXML(XMLOptions{Indent: true})
	if err != nil {
		t.Fatalf("ToXML: %v", err)
	}
	if string(got) != fullFeedGolden {
		t.Errorf("got:\n%s\nwant:\n%s", got, fullFeedGolden)
	}
}

func TestToXMLOptions(t *testing.T) {
	feed := NewFeed("urn:uuid:f", NewText("F"), testTime).SetAuthor(NewPerson("A"))
	const body = `<feed xmlns="http://www.w3.org/2005/Atom"><id>urn:uuid:f</id><title type="text">F</title>` +
		`<updated>2026-05-01T12:00:00Z</updated><author><name>A</name></author></feed>`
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
			got, err := feed.ToXML(tt.opts)
			if err != nil {
				t.Fatalf("ToXML: %v", err)
			}
			if string(got) != tt.want {
				t.Errorf("got:\n%s\nwant:\n%s", got, tt.want)
			}
		})
	}
}

func TestToXMLRoundTrip(t *testing.T) {
	want := fullFeed()
	data, err := want.ToXML(XMLOptions{})
	if err != nil {
		t.Fatalf("ToXML: %v", err)
	}
	var got Feed
	if err := xml.Unmarshal(data, &got); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	want.XMLName = xml.Name{Space: "http://www.w3.org/2005/Atom", Local: "feed"}
	if !reflect.DeepEqual(&got, want) {
		t.Errorf("round trip mismatch:\ngot:  %+v\nwant: %+v", got, *want)
	}
}

func TestToXMLRejectsForeignNamespaceOnUnmarshal(t *testing.T) {
	var f Feed
	err := xml.Unmarshal([]byte(`<feed xmlns="http://example.org/not-atom"><id>x</id></feed>`), &f)
	if err == nil {
		t.Fatal("Unmarshal accepted a <feed> outside the Atom namespace")
	}
}

func TestToXMLEscaping(t *testing.T) {
	feed := NewFeed("urn:uuid:f", NewText(`<script>alert("x")</script> & co`), testTime).
		SetAuthor(NewPerson("A")).
		AddLink(NewLink(`https://example.org/?a=1&b="2"`)).
		AddEntry(NewEntry("urn:uuid:e", NewText("bell\x07"), testTime).SetContent(NewHTML("<img src=x onerror=alert(1)>")))
	data, err := feed.ToXML(XMLOptions{OmitHeader: true})
	if err != nil {
		t.Fatalf("ToXML: %v", err)
	}
	out := string(data)
	for _, want := range []string{
		`<title type="text">&lt;script&gt;alert(&#34;x&#34;)&lt;/script&gt; &amp; co</title>`,
		`href="https://example.org/?a=1&amp;b=&#34;2&#34;"`,
		`<title type="text">bell` + "\uFFFD" + `</title>`,
		`<content type="html">&lt;img src=x onerror=alert(1)&gt;</content>`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "<script>") || strings.Contains(out, "<img") {
		t.Errorf("unescaped markup in output:\n%s", out)
	}
	var back Feed
	if err := xml.Unmarshal(data, &back); err != nil {
		t.Fatalf("escaped output is not well-formed XML: %v", err)
	}
	if back.Title.Body != `<script>alert("x")</script> & co` {
		t.Errorf("title round trip = %q", back.Title.Body)
	}
}

func TestToXMLValidation(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(f *Feed)
		want   string
	}{
		{"feed id missing", func(f *Feed) { f.ID = "" }, "feed.id is required"},
		{"feed id blank", func(f *Feed) { f.ID = " \t" }, "feed.id is required"},
		{"feed title missing", func(f *Feed) { f.Title = nil }, "feed.title is required"},
		{"feed title xhtml", func(f *Feed) { f.Title.Type = "xhtml" }, "feed.title.type must be"},
		{"feed updated zero", func(f *Feed) { f.Updated = time.Time{} }, "feed.updated is required"},
		{"feed author name", func(f *Feed) { f.Author.Name = "" }, "feed.author.name is required"},
		{"feed contributor nil", func(f *Feed) { f.Contributors[0] = nil }, "feed.contributors[0] is nil"},
		{"feed link href", func(f *Feed) { f.Links[0].Href = "" }, "feed.links[0].href is required"},
		{"feed link nil", func(f *Feed) { f.Links[0] = nil }, "feed.links[0] is nil"},
		{"feed link length", func(f *Feed) { f.Links[0].Length = -1 }, "feed.links[0].length must not be negative"},
		{"feed category term", func(f *Feed) { f.Categories[0].Term = "" }, "feed.categories[0].term is required"},
		{"feed category nil", func(f *Feed) { f.Categories[0] = nil }, "feed.categories[0] is nil"},
		{"feed subtitle type", func(f *Feed) { f.Subtitle.Type = "markdown" }, "feed.subtitle.type must be"},
		{"feed rights type", func(f *Feed) { f.Rights.Type = "xhtml" }, "feed.rights.type must be"},
		{"entry nil", func(f *Feed) { f.Entries[1] = nil }, "feed.entries[1] is nil"},
		{"entry id", func(f *Feed) { f.Entries[1].ID = "" }, "feed.entries[1].id is required"},
		{"entry title", func(f *Feed) { f.Entries[0].Title = nil }, "feed.entries[0].title is required"},
		{"entry updated zero", func(f *Feed) { f.Entries[0].Updated = time.Time{} }, "feed.entries[0].updated is required"},
		{"entry published zero", func(f *Feed) { f.Entries[0].Published = new(time.Time) }, "feed.entries[0].published must not be the zero time"},
		{"entry author name", func(f *Feed) { f.Entries[0].Author.Name = "" }, "feed.entries[0].author.name is required"},
		{"entry author required without feed author", func(f *Feed) { f.Author = nil }, "feed.entries[1].author is required when the feed has no author"},
		{"entry contributor", func(f *Feed) { f.Entries[0].Contributors[0].Name = "" }, "feed.entries[0].contributors[0].name is required"},
		{"entry content type", func(f *Feed) { f.Entries[0].Content.Type = "xhtml" }, "feed.entries[0].content.type must be"},
		{"entry without content or alternate", func(f *Feed) { f.Entries[1].Links[0].Rel = RelRelated }, "feed.entries[1] needs content or a link with rel=\"alternate\""},
		{"entry link href", func(f *Feed) { f.Entries[0].Links[0].Href = "" }, "feed.entries[0].links[0].href is required"},
		{"entry summary type", func(f *Feed) { f.Entries[0].Summary.Type = "x" }, "feed.entries[0].summary.type must be"},
		{"entry rights type", func(f *Feed) { f.Entries[0].Rights.Type = "x" }, "feed.entries[0].rights.type must be"},
		{"entry category", func(f *Feed) { f.Entries[0].Categories[0].Term = "" }, "feed.entries[0].categories[0].term is required"},
		{"entry source id", func(f *Feed) { f.Entries[0].Source.ID = "" }, "feed.entries[0].source.id is required"},
		{"entry source updated zero", func(f *Feed) { f.Entries[0].Source.Updated = new(time.Time) }, "feed.entries[0].source.updated must not be the zero time"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := fullFeed()
			tt.mutate(f)
			data, err := f.ToXML(XMLOptions{})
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

func TestToXMLValidOptionalVariants(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(f *Feed)
	}{
		{"no entries without feed author", func(f *Feed) { f.Author = nil; f.Entries = nil }},
		{"every entry has an author", func(f *Feed) { f.Author = nil; f.Entries[1].Author = NewPerson("Dan") }},
		{"empty text type means text", func(f *Feed) { f.Title.Type = "" }},
		{"content without links", func(f *Feed) { f.Entries[0].Links = nil }},
		{"zero optional dates are omitted", func(f *Feed) {
			f.Entries[0].SetPublished(time.Time{})
			f.Entries[0].Source.SetUpdated(time.Time{})
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := fullFeed()
			tt.mutate(f)
			if _, err := f.ToXML(XMLOptions{}); err != nil {
				t.Errorf("ToXML: %v", err)
			}
		})
	}
}

func TestZeroTimeClearsOptionalDates(t *testing.T) {
	e := NewEntry("id", NewText("T"), testTime).SetPublished(testTime).SetPublished(time.Time{})
	if e.Published != nil {
		t.Errorf("Published = %v, want nil", e.Published)
	}
	s := NewSource("s").SetUpdated(testTime).SetUpdated(time.Time{})
	if s.Updated != nil {
		t.Errorf("Source.Updated = %v, want nil", s.Updated)
	}
}

func TestTimestampFormat(t *testing.T) {
	loc := time.FixedZone("", 3600)
	tests := []struct {
		name string
		in   time.Time
		want string
	}{
		{"utc", testTime, "<updated>2026-05-01T12:00:00Z</updated>"},
		{"offset kept", time.Date(2022, 10, 27, 22, 7, 58, 0, loc), "<updated>2022-10-27T22:07:58+01:00</updated>"},
		{"fractional seconds", testTime.Add(1500 * time.Millisecond), "<updated>2026-05-01T12:00:01.5Z</updated>"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data, err := NewFeed("urn:uuid:f", NewText("F"), tt.in).SetAuthor(NewPerson("A")).ToXML(XMLOptions{})
			if err != nil {
				t.Fatalf("ToXML: %v", err)
			}
			if !strings.Contains(string(data), tt.want) {
				t.Errorf("output missing %q:\n%s", tt.want, data)
			}
		})
	}
}

func TestToXMLEncodeError(t *testing.T) {
	// time.Time cannot be written as RFC 3339 outside the years 0-9999.
	f := NewFeed("urn:uuid:f", NewText("F"), time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)).SetAuthor(NewPerson("A"))
	if _, err := f.ToXML(XMLOptions{}); !errors.Is(err, ErrEncode) {
		t.Errorf("err = %v, want ErrEncode", err)
	}
}

func TestToXMLDoesNotModifyFeed(t *testing.T) {
	f := fullFeed()
	before := fullFeed()
	if _, err := f.ToXML(XMLOptions{Indent: true}); err != nil {
		t.Fatalf("ToXML: %v", err)
	}
	if !reflect.DeepEqual(f, before) {
		t.Error("ToXML modified the feed")
	}
}

func TestNilReceiversDoNotPanic(t *testing.T) {
	var f *Feed
	if _, err := f.ToXML(XMLOptions{}); !errors.Is(err, ErrUninitialized) {
		t.Errorf("nil Feed.ToXML err = %v, want ErrUninitialized", err)
	}
	if f.SetAuthor(nil).AddLink(nil).AddCategory(nil).AddContributor(nil).SetGenerator(nil).
		SetIcon("x").SetLogo("x").SetRights(nil).SetSubtitle(nil).AddEntry(nil) != nil {
		t.Error("fluent methods on nil *Feed must return nil")
	}
	var e *Entry
	if e.SetAuthor(nil).SetContent(nil).AddLink(nil).SetSummary(nil).AddCategory(nil).
		AddContributor(nil).SetPublished(time.Now()).SetRights(nil).SetSource(nil) != nil {
		t.Error("fluent methods on nil *Entry must return nil")
	}
	var l *Link
	if l.SetRel("self").SetType("text").SetHrefLang("en").SetTitle("t").SetLength(1) != nil {
		t.Error("fluent methods on nil *Link must return nil")
	}
	var p *Person
	if p.SetEmail("a@b.c").SetURI("https://example.com") != nil {
		t.Error("fluent methods on nil *Person must return nil")
	}
	var c *Category
	if c.SetScheme("s").SetLabel("l") != nil {
		t.Error("fluent methods on nil *Category must return nil")
	}
	var g *Generator
	if g.SetURI("u").SetVersion("1") != nil {
		t.Error("fluent methods on nil *Generator must return nil")
	}
	var s *Source
	if s.SetTitle("t").SetUpdated(time.Now()) != nil {
		t.Error("fluent methods on nil *Source must return nil")
	}
}
