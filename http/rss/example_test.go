package rss_test

import (
	"fmt"
	"time"

	"github.com/dustedcodes/go-pkg/http/rss"
)

func ExampleFeed_ToXML() {
	type episode struct {
		URL, Title, Summary, Audio string
		Size                       int64
		Published                  time.Time
	}
	episodes := []episode{
		{"https://example.org/ep1", "Episode 1", "Intro", "https://cdn.example.org/ep1.mp3", 34_216_300, time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)},
	}

	ch := rss.NewChannel("My Podcast", "https://example.org", "Weekly episodes").
		SetLanguage("en-gb").
		SetTTL(time.Hour)
	for _, e := range episodes {
		ch.AddItem(rss.NewItem(e.Title, e.Summary).
			SetLink(e.URL).
			SetGUID(e.URL, true).
			SetPubDate(e.Published).
			SetEnclosure(e.Audio, e.Size, "audio/mpeg"))
	}

	data, err := rss.NewFeed(ch).ToXML(rss.XMLOptions{Indent: true, OmitHeader: true})
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println(string(data))
	// Output:
	// <rss version="2.0">
	//   <channel>
	//     <title>My Podcast</title>
	//     <link>https://example.org</link>
	//     <description>Weekly episodes</description>
	//     <language>en-gb</language>
	//     <ttl>60</ttl>
	//     <item>
	//       <title>Episode 1</title>
	//       <description>Intro</description>
	//       <link>https://example.org/ep1</link>
	//       <pubDate>Fri, 01 May 2026 12:00:00 +0000</pubDate>
	//       <guid isPermaLink="true">https://example.org/ep1</guid>
	//       <enclosure url="https://cdn.example.org/ep1.mp3" length="34216300" type="audio/mpeg"></enclosure>
	//     </item>
	//   </channel>
	// </rss>
}

func ExampleFeed_ToXML_invalid() {
	ch := rss.NewChannel("My Podcast", "https://example.org", "Weekly episodes").
		AddItem(rss.NewItem("", ""))

	_, err := rss.NewFeed(ch).ToXML(rss.XMLOptions{})
	fmt.Println(err)
	// Output:
	// rss: invalid feed: channel.items[0] needs a title or description
}
