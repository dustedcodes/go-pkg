package sitemap_test

import (
	"fmt"
	"slices"
	"time"

	"github.com/dustedcodes/go-pkg/http/sitemap"
)

func ExampleURLSet_ToXML() {
	set := sitemap.NewURLSet()
	set.AddURL(sitemap.NewURL("https://example.org/").
		SetChangeFreq(sitemap.ChangeFreqDaily).
		SetPriority(1.0))
	set.AddURL(sitemap.NewURL("https://example.org/about").
		SetLastMod(time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)))

	data, err := set.ToXML(sitemap.XMLOptions{Indent: true, OmitHeader: true})
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println(string(data))
	// Output:
	// <urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
	//   <url>
	//     <loc>https://example.org/</loc>
	//     <changefreq>daily</changefreq>
	//     <priority>1</priority>
	//   </url>
	//   <url>
	//     <loc>https://example.org/about</loc>
	//     <lastmod>2026-05-01T12:00:00Z</lastmod>
	//   </url>
	// </urlset>
}

// Sites with more than sitemap.MaxURLs pages split them into several
// sitemaps and list those in an index.
func ExampleIndex() {
	pages := make([]string, 120_000)
	for i := range pages {
		pages[i] = fmt.Sprintf("https://example.org/p/%d", i)
	}

	index := sitemap.NewIndex()
	n := 0
	for chunk := range slices.Chunk(pages, sitemap.MaxURLs) {
		n++
		set := sitemap.NewURLSet()
		for _, p := range chunk {
			set.AddURL(sitemap.NewURL(p))
		}
		if _, err := set.ToXML(sitemap.XMLOptions{}); err != nil {
			fmt.Println(err)
			return
		}
		// Serve or store the sitemap here, then list it in the index.
		index.AddSitemap(sitemap.NewSitemap(fmt.Sprintf("https://example.org/sitemap-%d.xml", n)))
	}

	data, err := index.ToXML(sitemap.XMLOptions{Indent: true, OmitHeader: true})
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println(string(data))
	// Output:
	// <sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
	//   <sitemap>
	//     <loc>https://example.org/sitemap-1.xml</loc>
	//   </sitemap>
	//   <sitemap>
	//     <loc>https://example.org/sitemap-2.xml</loc>
	//   </sitemap>
	//   <sitemap>
	//     <loc>https://example.org/sitemap-3.xml</loc>
	//   </sitemap>
	// </sitemapindex>
}
