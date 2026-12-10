package atom_test

import (
	"fmt"
	"time"

	"github.com/dustedcodes/go-pkg/http/atom"
)

func ExampleFeed_ToXML() {
	type post struct {
		URL, Title, HTML string
		Updated          time.Time
	}
	posts := []post{
		{"https://example.org/hello", "Hello", "<p>Hi!</p>", time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)},
	}

	feed := atom.NewFeed("https://example.org/", atom.NewText("Example"), posts[0].Updated).
		SetAuthor(atom.NewPerson("Jane Doe")).
		AddLink(atom.NewLink("https://example.org/feed.atom").SetRel(atom.RelSelf))
	for _, p := range posts {
		feed.AddEntry(atom.NewEntry(p.URL, atom.NewText(p.Title), p.Updated).
			SetContent(atom.NewHTML(p.HTML)).
			AddLink(atom.NewLink(p.URL)))
	}

	data, err := feed.ToXML(atom.XMLOptions{Indent: true, OmitHeader: true})
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println(string(data))
	// Output:
	// <feed xmlns="http://www.w3.org/2005/Atom">
	//   <id>https://example.org/</id>
	//   <title type="text">Example</title>
	//   <updated>2026-05-01T12:00:00Z</updated>
	//   <author>
	//     <name>Jane Doe</name>
	//   </author>
	//   <link href="https://example.org/feed.atom" rel="self"></link>
	//   <entry>
	//     <id>https://example.org/hello</id>
	//     <title type="text">Hello</title>
	//     <updated>2026-05-01T12:00:00Z</updated>
	//     <content type="html">&lt;p&gt;Hi!&lt;/p&gt;</content>
	//     <link href="https://example.org/hello"></link>
	//   </entry>
	// </feed>
}

func ExampleFeed_ToXML_invalid() {
	feed := atom.NewFeed("https://example.org/", atom.NewText("Example"), time.Now()).
		AddEntry(atom.NewEntry("https://example.org/hello", atom.NewText("Hello"), time.Now()).
			SetContent(atom.NewText("Hi!")))

	_, err := feed.ToXML(atom.XMLOptions{})
	fmt.Println(err)
	// Output:
	// atom: invalid feed: feed.entries[0].author is required when the feed has no author
}
