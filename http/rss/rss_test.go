package rss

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
	return NewFeed(NewChannel("Podcast", "https://example.org", "Shows").
		SetLanguage("en-gb").
		SetCopyright("2026 Example").
		SetManagingEditor("editor@example.org", "Jane").
		SetWebMaster("ops@example.org", "").
		SetPubDate(testTime).
		SetLastBuildDate(testTime.Add(time.Hour)).
		SetGenerator("go-pkg").
		SetDocs("https://www.rssboard.org/rss-specification").
		AddCategory("tech", "https://example.org/tags").
		SetTTL(time.Hour).
		SetImage(NewImage("https://example.org/logo.png", "Logo", "https://example.org").
			SetWidth(144).SetHeight(144).SetDescription("Channel logo")).
		AddItem(NewItem("", "").SetTitle("Ep 1").SetDescription("<p>Episode 1</p>").
			SetLink("https://example.org/ep1").
			SetAuthor("host@example.org", "Host").
			SetComments("https://example.org/ep1#comments").
			SetGUID("https://example.org/ep1", true).
			SetEnclosure("https://cdn.example.org/ep1.mp3", 1<<33, "audio/mpeg").
			SetPubDate(testTime).
			AddCategory("news", "")).
		AddItem(NewItem("", "Untitled note").SetGUID("note-2", false)))
}

const fullFeedGolden = `<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0">
  <channel>
    <title>Podcast</title>
    <link>https://example.org</link>
    <description>Shows</description>
    <language>en-gb</language>
    <copyright>2026 Example</copyright>
    <managingEditor>editor@example.org (Jane)</managingEditor>
    <webMaster>ops@example.org</webMaster>
    <pubDate>Fri, 01 May 2026 12:00:00 +0000</pubDate>
    <lastBuildDate>Fri, 01 May 2026 13:00:00 +0000</lastBuildDate>
    <generator>go-pkg</generator>
    <docs>https://www.rssboard.org/rss-specification</docs>
    <category domain="https://example.org/tags">tech</category>
    <ttl>60</ttl>
    <image>
      <url>https://example.org/logo.png</url>
      <title>Logo</title>
      <link>https://example.org</link>
      <width>144</width>
      <height>144</height>
      <description>Channel logo</description>
    </image>
    <item>
      <title>Ep 1</title>
      <description>&lt;p&gt;Episode 1&lt;/p&gt;</description>
      <link>https://example.org/ep1</link>
      <author>host@example.org (Host)</author>
      <comments>https://example.org/ep1#comments</comments>
      <pubDate>Fri, 01 May 2026 12:00:00 +0000</pubDate>
      <guid isPermaLink="true">https://example.org/ep1</guid>
      <enclosure url="https://cdn.example.org/ep1.mp3" length="8589934592" type="audio/mpeg"></enclosure>
      <category>news</category>
    </item>
    <item>
      <description>Untitled note</description>
      <guid isPermaLink="false">note-2</guid>
    </item>
  </channel>
</rss>`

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
	feed := NewFeed(NewChannel("T", "https://example.org", "D"))
	const body = `<rss version="2.0"><channel><title>T</title><link>https://example.org</link>` +
		`<description>D</description></channel></rss>`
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

func TestMarshalAlwaysWritesVersion(t *testing.T) {
	for _, v := range []any{Feed{Channel: NewChannel("T", "L", "D")}, &Feed{}} {
		data, err := xml.Marshal(v)
		if err != nil {
			t.Fatalf("Marshal: %v", err)
		}
		if !strings.HasPrefix(string(data), `<rss version="2.0">`) {
			t.Errorf("xml.Marshal(%T) = %s, want <rss version=\"2.0\">", v, data)
		}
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
	want.XMLName = xml.Name{Local: "rss"}
	// A parsed "+0000" is a fixed zone rather than time.UTC; compare instants.
	for _, f := range []*Feed{&got, want} {
		f.Channel.PubDate.Time = f.Channel.PubDate.UTC()
		f.Channel.LastBuildDate.Time = f.Channel.LastBuildDate.UTC()
		for _, it := range f.Channel.Items {
			if !it.PubDate.IsZero() {
				it.PubDate.Time = it.PubDate.UTC()
			}
		}
	}
	if !reflect.DeepEqual(&got, want) {
		t.Errorf("round trip mismatch:\ngot:  %+v\nwant: %+v", *got.Channel, *want.Channel)
	}
}

func TestDate(t *testing.T) {
	loc := time.FixedZone("", -5*3600)
	tests := []struct {
		name string
		in   time.Time
		want string
	}{
		{"utc", testTime, "<pubDate>Fri, 01 May 2026 12:00:00 +0000</pubDate>"},
		{"location kept", testTime.In(loc), "<pubDate>Fri, 01 May 2026 07:00:00 -0500</pubDate>"},
		{"zero omitted", time.Time{}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data, err := xml.Marshal(NewItem("T", "").SetPubDate(tt.in))
			if err != nil {
				t.Fatalf("Marshal: %v", err)
			}
			if want := "<Item><title>T</title>" + tt.want + "</Item>"; string(data) != want {
				t.Errorf("got %s, want %s", data, want)
			}
		})
	}
}

func TestDateUnmarshal(t *testing.T) {
	tests := []struct {
		in      string
		want    time.Time
		wantErr bool
	}{
		{"Fri, 01 May 2026 12:00:00 +0000", testTime, false},
		{" Fri, 01 May 2026 12:00:00 GMT ", time.Date(2026, 5, 1, 12, 0, 0, 0, time.FixedZone("GMT", 0)), false},
		{"", time.Time{}, false},
		{"2026-05-01T12:00:00Z", time.Time{}, true},
		{"yesterday", time.Time{}, true},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			var it Item
			err := xml.Unmarshal([]byte("<item><pubDate>"+tt.in+"</pubDate></item>"), &it)
			if tt.wantErr {
				if !errors.Is(err, ErrInvalid) {
					t.Errorf("err = %v, want ErrInvalid", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("Unmarshal: %v", err)
			}
			if !it.PubDate.Equal(tt.want) {
				t.Errorf("PubDate = %v, want %v", it.PubDate.Time, tt.want)
			}
		})
	}
}

func TestDateUnmarshalMalformedXML(t *testing.T) {
	var it Item
	if err := xml.Unmarshal([]byte("<item><pubDate>Fri"), &it); err == nil {
		t.Error("Unmarshal accepted malformed XML")
	}
}

func TestToXMLEscaping(t *testing.T) {
	ch := NewChannel(`<script>alert("x")</script> & co`, `https://example.org/?a=1&b=2`, "bell\x07").
		AddCategory("c", `https://example.org/?q="x"`).
		AddItem(NewItem("", "<img src=x onerror=alert(1)>"))
	data, err := NewFeed(ch).ToXML(XMLOptions{OmitHeader: true})
	if err != nil {
		t.Fatalf("ToXML: %v", err)
	}
	out := string(data)
	for _, want := range []string{
		`<title>&lt;script&gt;alert(&#34;x&#34;)&lt;/script&gt; &amp; co</title>`,
		`<link>https://example.org/?a=1&amp;b=2</link>`,
		`<description>bell` + "\uFFFD" + `</description>`,
		`domain="https://example.org/?q=&#34;x&#34;"`,
		`<description>&lt;img src=x onerror=alert(1)&gt;</description>`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
	var back Feed
	if err := xml.Unmarshal(data, &back); err != nil {
		t.Fatalf("escaped output is not well-formed XML: %v", err)
	}
	if back.Channel.Title != `<script>alert("x")</script> & co` {
		t.Errorf("title round trip = %q", back.Channel.Title)
	}
}

func TestToXMLValidation(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(f *Feed)
		want   string
	}{
		{"channel nil", func(f *Feed) { f.Channel = nil }, "channel is required"},
		{"channel title", func(f *Feed) { f.Channel.Title = "" }, "channel.title is required"},
		{"channel title blank", func(f *Feed) { f.Channel.Title = " \n" }, "channel.title is required"},
		{"channel link", func(f *Feed) { f.Channel.Link = "" }, "channel.link is required"},
		{"channel description", func(f *Feed) { f.Channel.Description = "" }, "channel.description is required"},
		{"managing editor", func(f *Feed) { f.Channel.ManagingEditor = "Jane" }, "channel.managingEditor must start with an email address"},
		{"web master", func(f *Feed) { f.Channel.WebMaster = "Ops (ops@example.org)" }, "channel.webMaster must start with an email address"},
		{"ttl", func(f *Feed) { f.Channel.TTL = -1 }, "channel.ttl must not be negative"},
		{"channel category", func(f *Feed) { f.Channel.Categories[0].Value = "" }, "channel.categories[0].value is required"},
		{"image url", func(f *Feed) { f.Channel.Image.URL = "" }, "channel.image.url is required"},
		{"image title", func(f *Feed) { f.Channel.Image.Title = "" }, "channel.image.title is required"},
		{"image link", func(f *Feed) { f.Channel.Image.Link = "" }, "channel.image.link is required"},
		{"image too wide", func(f *Feed) { f.Channel.Image.Width = 145 }, "channel.image.width must be between 0 and 144"},
		{"image negative width", func(f *Feed) { f.Channel.Image.Width = -1 }, "channel.image.width must be between 0 and 144"},
		{"image too tall", func(f *Feed) { f.Channel.Image.Height = 401 }, "channel.image.height must be between 0 and 400"},
		{"item nil", func(f *Feed) { f.Channel.Items[1] = nil }, "channel.items[1] is nil"},
		{"item empty", func(f *Feed) { f.Channel.Items[1].Description = "  " }, "channel.items[1] needs a title or description"},
		{"item author", func(f *Feed) { f.Channel.Items[0].Author = "Host" }, "channel.items[0].author must start with an email address"},
		{"item guid", func(f *Feed) { f.Channel.Items[0].GUID.Value = "" }, "channel.items[0].guid.value is required"},
		{"enclosure url", func(f *Feed) { f.Channel.Items[0].Enclosure.URL = "" }, "channel.items[0].enclosure.url is required"},
		{"enclosure type", func(f *Feed) { f.Channel.Items[0].Enclosure.MIMEType = "" }, "channel.items[0].enclosure.type is required"},
		{"enclosure length", func(f *Feed) { f.Channel.Items[0].Enclosure.Length = -1 }, "channel.items[0].enclosure.length must not be negative"},
		{"item category", func(f *Feed) { f.Channel.Items[0].Categories[0].Value = "" }, "channel.items[0].categories[0].value is required"},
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
		{"no items", func(f *Feed) { f.Channel.Items = nil }},
		{"no image", func(f *Feed) { f.Channel.Image = nil }},
		{"title only item", func(f *Feed) { f.Channel.Items[0].Description = "" }},
		{"zero length enclosure", func(f *Feed) { f.Channel.Items[0].Enclosure.Length = 0 }},
		{"image at size limit", func(f *Feed) { f.Channel.Image.Width, f.Channel.Image.Height = 144, 400 }},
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

func TestSetTTL(t *testing.T) {
	tests := []struct {
		in   time.Duration
		want int
	}{
		{time.Hour, 60},
		{90 * time.Second, 2},
		{time.Nanosecond, 1},
		{0, 0},
		{-time.Minute, 0},
	}
	for _, tt := range tests {
		if got := NewChannel("T", "L", "D").SetTTL(time.Hour).SetTTL(tt.in).TTL; got != tt.want {
			t.Errorf("SetTTL(%v) = %d, want %d", tt.in, got, tt.want)
		}
	}
}

func TestContactFormatting(t *testing.T) {
	tests := []struct {
		email, name, want string
	}{
		{"a@example.org", "Alice", "a@example.org (Alice)"},
		{"a@example.org", "", "a@example.org"},
		{"", "Alice", ""},
	}
	for _, tt := range tests {
		if got := NewItem("T", "").SetAuthor(tt.email, tt.name).Author; got != tt.want {
			t.Errorf("SetAuthor(%q, %q) = %q, want %q", tt.email, tt.name, got, tt.want)
		}
	}
}

func TestZeroTimeClearsDates(t *testing.T) {
	ch := NewChannel("T", "L", "D").SetPubDate(testTime).SetPubDate(time.Time{}).
		SetLastBuildDate(testTime).SetLastBuildDate(time.Time{})
	it := NewItem("T", "").SetPubDate(testTime).SetPubDate(time.Time{})
	if !ch.PubDate.IsZero() || !ch.LastBuildDate.IsZero() || !it.PubDate.IsZero() {
		t.Errorf("dates not cleared: %v %v %v", ch.PubDate, ch.LastBuildDate, it.PubDate)
	}
}

func TestToXMLDoesNotModifyFeed(t *testing.T) {
	f := fullFeed()
	if _, err := f.ToXML(XMLOptions{Indent: true}); err != nil {
		t.Fatalf("ToXML: %v", err)
	}
	if !reflect.DeepEqual(f, fullFeed()) {
		t.Error("ToXML modified the feed")
	}
}

func TestNilReceiversDoNotPanic(t *testing.T) {
	var f *Feed
	if _, err := f.ToXML(XMLOptions{}); !errors.Is(err, ErrUninitialized) {
		t.Errorf("nil Feed.ToXML err = %v, want ErrUninitialized", err)
	}
	var c *Channel
	if c.SetLanguage("en").SetCopyright("c").SetManagingEditor("a@b", "n").SetWebMaster("a@b", "n").
		SetPubDate(time.Now()).SetLastBuildDate(time.Now()).SetGenerator("g").SetDocs("d").
		AddCategory("v", "d").SetTTL(time.Minute).SetImage(nil).AddItem(nil) != nil {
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
