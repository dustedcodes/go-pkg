package rss

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func Test_ToXML_WithEmptyFeed(t *testing.T) {
	feed := NewFeed(nil)

	bytes, err := feed.ToXML(XMLOptions{OmitHeader: true})
	if err != nil {
		t.Fatal(err)
	}

	expected := `<rss version="2.0"></rss>`

	if string(bytes) != expected {
		t.Errorf("got:\n%s\nwant:\n%s", string(bytes), expected)
	}
}

func Test_ToXML_WithEmptyFeedAndHeader(t *testing.T) {
	feed := NewFeed(nil)

	bytes, err := feed.ToXML(XMLOptions{})
	if err != nil {
		t.Fatal(err)
	}

	expected := `<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"></rss>`

	if string(bytes) != expected {
		t.Errorf("got:\n%s\nwant:\n%s", string(bytes), expected)
	}
}

func Test_ToXML_WithEmptyChannel(t *testing.T) {
	feed := NewFeed(NewChannel("", "", ""))

	bytes, err := feed.ToXML(XMLOptions{OmitHeader: true})
	if err != nil {
		t.Fatal(err)
	}

	expected := `<rss version="2.0"><channel><title></title><link></link><description></description></channel></rss>`

	if string(bytes) != expected {
		t.Errorf("got:\n%s\nwant:\n%s", string(bytes), expected)
	}
}

func Test_ToXML_WithTwoItemsAndCategories(t *testing.T) {
	feed := NewFeed(
		NewChannel("title", "link", "description").
			SetLanguage("en-us").
			SetManagingEditor("foo@bar.com", "Foo Bar").
			AddCategory("red", "https://example.org/red").
			AddCategory("blue", "https://example.org/blue").
			AddItem(
				NewItem("article A", "").
					SetGUID("https://example.org/article-a", true).
					SetDescription("bla blah")).AddItem(
			NewItem("article B", "").
				SetGUID("https://example.org/article-b", true).
				SetDescription("yada yada")))

	bytes, err := feed.ToXML(XMLOptions{Indent: true})
	if err != nil {
		t.Fatal(err)
	}

	expected := `<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0">
  <channel>
    <title>title</title>
    <link>link</link>
    <description>description</description>
    <language>en-us</language>
    <managingEditor>foo@bar.com (Foo Bar)</managingEditor>
    <category domain="https://example.org/red">red</category>
    <category domain="https://example.org/blue">blue</category>
    <item>
      <title>article A</title>
      <description>bla blah</description>
      <guid isPermaLink="true">https://example.org/article-a</guid>
    </item>
    <item>
      <title>article B</title>
      <description>yada yada</description>
      <guid isPermaLink="true">https://example.org/article-b</guid>
    </item>
  </channel>
</rss>`

	if string(bytes) != expected {
		t.Errorf("got:\n%s\nwant:\n%s", string(bytes), expected)
	}
}

func Test_RSS_DefaultsContactAndZeroTime(t *testing.T) {
	item := NewItem("Title", "Desc").
		SetAuthor("", "Alice").
		SetPubDate(time.Time{}).
		SetEnclosure("https://example.org/file.mp4", 1<<33, "video/mp4")
	if item.Author != "" || item.PubDate != "" {
		t.Fatalf("unexpected item fields: author=%q pubDate=%q", item.Author, item.PubDate)
	}
	if item.Enclosure == nil || item.Enclosure.Length != 1<<33 || item.Enclosure.MIMEType != "video/mp4" {
		t.Fatalf("unexpected enclosure: %+v", item.Enclosure)
	}

	data, err := (&Feed{Channel: NewChannel("T", "L", "D").AddItem(item)}).ToXML(XMLOptions{OmitHeader: true})
	if err != nil {
		t.Fatalf("ToXML failed: %v", err)
	}
	if !strings.Contains(string(data), `<rss version="2.0">`) {
		t.Errorf("expected default version 2.0 in %q", string(data))
	}
}

func Test_NilReceiversDoNotPanic(t *testing.T) {
	var f *Feed
	if _, err := f.ToXML(XMLOptions{}); !errors.Is(err, ErrUninitialized) {
		t.Errorf("nil Feed.ToXML err = %v, want ErrUninitialized", err)
	}
	var c *Channel
	if c.SetLanguage("en").SetCopyright("c").SetManagingEditor("a@b", "n").SetWebMaster("a@b", "n").
		SetPubDate(time.Now()).SetLastBuildDate(time.Now()).SetGenerator("g").SetDocs("d").
		AddCategory("v", "d").SetTTL(10).SetImage(nil).AddItem(nil) != nil {
		t.Error("fluent methods on nil *Channel must return nil")
	}
	var item *Item
	if item.SetTitle("t").SetDescription("d").SetLink("l").SetAuthor("a@b", "n").
		SetComments("c").SetGUID("g", true).SetEnclosure("u", 1, "m").SetPubDate(time.Now()).
		AddCategory("v", "d") != nil {
		t.Error("fluent methods on nil *Item must return nil")
	}
	var img *Image
	if img.SetWidth(10).SetHeight(10).SetDescription("d") != nil {
		t.Error("fluent methods on nil *Image must return nil")
	}
}

func Test_RSSBuildersAndMetadata(t *testing.T) {
	ts := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	ch := NewChannel("Podcast", "https://example.org", "Shows").
		SetCopyright("2026 Example").
		SetWebMaster("ops@example.org", "").
		SetPubDate(ts).
		SetLastBuildDate(ts).
		SetGenerator("go-pkg").
		SetDocs("https://www.rssboard.org/rss-specification").
		SetTTL(60).
		SetImage(NewImage("https://example.org/logo.png", "Logo", "https://example.org").
			SetWidth(144).SetHeight(144).SetDescription("Channel logo")).
		AddItem(
			NewItem("", "Episode 1").
				SetTitle("Ep 1").
				SetLink("https://example.org/ep1").
				SetAuthor("host@example.org", "Host").
				SetComments("https://example.org/ep1#comments").
				SetGUID("ep-1", false).
				SetPubDate(ts).
				AddCategory("tech", ""),
		)

	data, err := NewFeed(ch).ToXML(XMLOptions{OmitHeader: true})
	if err != nil {
		t.Fatalf("ToXML failed: %v", err)
	}
	xmlStr := string(data)
	for _, want := range []string{
		`<copyright>2026 Example</copyright>`,
		`<webMaster>ops@example.org</webMaster>`,
		`<pubDate>Fri, 01 May 2026 12:00:00 +0000</pubDate>`,
		`<lastBuildDate>Fri, 01 May 2026 12:00:00 +0000</lastBuildDate>`,
		`<generator>go-pkg</generator>`,
		`<docs>https://www.rssboard.org/rss-specification</docs>`,
		`<ttl>60</ttl>`,
		`<width>144</width><height>144</height><description>Channel logo</description>`,
		`<title>Ep 1</title>`,
		`<link>https://example.org/ep1</link>`,
		`<author>host@example.org (Host)</author>`,
		`<comments>https://example.org/ep1#comments</comments>`,
		`<guid isPermaLink="false">ep-1</guid>`,
		`<category>tech</category>`,
	} {
		if !strings.Contains(xmlStr, want) {
			t.Errorf("RSS XML missing %q:\n%s", want, xmlStr)
		}
	}
}
