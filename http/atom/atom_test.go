package atom

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func Test_AtomFeed(t *testing.T) {
	pubTime, _ := time.Parse(time.RFC3339, "2022-10-27T22:07:58+01:00")
	feed := NewFeed(
		"https://example.org/feed.atom",
		NewText("Example Feed"),
		pubTime).
		SetAuthor(
			NewPerson("John Doe").
				SetEmail("john.doe@example.org").
				SetURI("https://example.org/john-doe")).
		SetGenerator(
			NewGenerator("Unit Test").
				SetURI("https://example.org/unit-test").
				SetVersion("v1")).
		SetRights(
			NewText("Copyright © 2021 Example.org")).
		AddEntry(
			NewEntry(
				"https://example.org/entry/1",
				NewText("Entry 1"),
				pubTime).
				SetContent(NewText("Entry 1 Content"))).
		AddEntry(
			NewEntry(
				"https://example.org/entry/2",
				NewText("Entry 2"),
				pubTime).
				SetContent(NewText("Entry 2 Content")))

	bytes, err := feed.ToXML(XMLOptions{Indent: true})
	if err != nil {
		t.Fatal(err)
	}

	expected := `<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <id>https://example.org/feed.atom</id>
  <title type="text">Example Feed</title>
  <updated>2022-10-27T22:07:58+01:00</updated>
  <author>
    <name>John Doe</name>
    <email>john.doe@example.org</email>
    <uri>https://example.org/john-doe</uri>
  </author>
  <generator uri="https://example.org/unit-test" version="v1">Unit Test</generator>
  <rights type="text">Copyright © 2021 Example.org</rights>
  <entry>
    <id>https://example.org/entry/1</id>
    <title type="text">Entry 1</title>
    <updated>2022-10-27T22:07:58+01:00</updated>
    <content type="text">Entry 1 Content</content>
  </entry>
  <entry>
    <id>https://example.org/entry/2</id>
    <title type="text">Entry 2</title>
    <updated>2022-10-27T22:07:58+01:00</updated>
    <content type="text">Entry 2 Content</content>
  </entry>
</feed>`

	if string(bytes) != expected {
		t.Errorf("got:\n%s\nwant:\n%s", string(bytes), expected)
	}
}

func Test_AtomFeed_ZeroDefaults(t *testing.T) {
	entry := NewEntry("id1", NewText("Title"), time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)).
		SetPublished(time.Time{})
	if entry.Published != "" {
		t.Errorf("expected empty Published for zero time, got %q", entry.Published)
	}

	data, err := (&Feed{ID: "id", Title: NewText("Feed")}).ToXML(XMLOptions{OmitHeader: true})
	if err != nil {
		t.Fatalf("ToXML failed: %v", err)
	}
	if !strings.Contains(string(data), `xmlns="http://www.w3.org/2005/Atom"`) {
		t.Errorf("expected default xmlns in %q", string(data))
	}

	// Empty Text.Type must be omitted rather than marshaling invalid type="".
	plainData, err := (&Feed{ID: "id", Title: &Text{Body: "Hello"}, Subtitle: NewHTML("<b>Hi</b>")}).ToXML(XMLOptions{OmitHeader: true})
	if err != nil {
		t.Fatalf("ToXML failed: %v", err)
	}
	xmlStr := string(plainData)
	if !strings.Contains(xmlStr, "<title>Hello</title>") {
		t.Errorf("expected omitted empty type attribute in %q", xmlStr)
	}
	if !strings.Contains(xmlStr, `<subtitle type="html">&lt;b&gt;Hi&lt;/b&gt;</subtitle>`) {
		t.Errorf("expected html subtitle in %q", xmlStr)
	}
}

func Test_NilReceiversDoNotPanic(t *testing.T) {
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

func Test_AtomBuildersAndMetadata(t *testing.T) {
	ts := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	feed := NewFeed("https://example.org/feed", NewText("Feed"), ts).
		SetSubtitle(NewText("Sub")).
		SetIcon("https://example.org/icon.png").
		SetLogo("https://example.org/logo.png").
		AddLink(
			NewLink("https://example.org/feed.atom").
				SetRel(RelSelf).
				SetType(ContentType).
				SetHrefLang("en").
				SetTitle("Atom Feed").
				SetLength(1024),
		).
		AddCategory(NewCategory("go").SetScheme("https://example.org/tags").SetLabel("Go")).
		AddContributor(NewPerson("Jane")).
		AddEntry(
			NewEntry("https://example.org/1", NewText("Post 1"), ts).
				SetAuthor(NewPerson("Alice")).
				SetPublished(ts).
				SetSummary(NewText("Excerpt")).
				SetRights(NewText("CC-BY")).
				AddLink(NewLink("https://example.org/1").SetRel(RelAlternate)).
				AddCategory(NewCategory("news")).
				AddContributor(NewPerson("Bob")).
				SetSource(NewSource("https://origin.example.org").SetTitle("Origin").SetUpdated(ts)),
		)

	// Clearing Source.Updated with zero time works cleanly.
	if got := NewSource("s").SetUpdated(ts).SetUpdated(time.Time{}).Updated; got != "" {
		t.Errorf("Source.Updated = %q, want empty", got)
	}

	data, err := feed.ToXML(XMLOptions{})
	if err != nil {
		t.Fatalf("ToXML failed: %v", err)
	}
	xmlStr := string(data)
	for _, want := range []string{
		`<?xml version="1.0" encoding="UTF-8"?>`,
		`<subtitle type="text">Sub</subtitle>`,
		`<icon>https://example.org/icon.png</icon>`,
		`<logo>https://example.org/logo.png</logo>`,
		`rel="self"`,
		`hreflang="en"`,
		`length="1024"`,
		`scheme="https://example.org/tags"`,
		`label="Go"`,
		`<contributor><name>Jane</name></contributor>`,
		`<published>2026-05-01T12:00:00Z</published>`,
		`<summary type="text">Excerpt</summary>`,
		`<source><id>https://origin.example.org</id><title>Origin</title><updated>2026-05-01T12:00:00Z</updated></source>`,
	} {
		if !strings.Contains(xmlStr, want) {
			t.Errorf("Atom XML missing %q:\n%s", want, xmlStr)
		}
	}
}
