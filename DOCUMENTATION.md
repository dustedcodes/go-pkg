# go-pkg Documentation

Complete reference for every package in `github.com/dustedcodes/go-pkg`: what each one is for, how it works, how to use it, and the things worth knowing before you put it in production.

- **Module**: `github.com/dustedcodes/go-pkg`
- **Go version**: `1.27.5` or later
- **External dependencies**: `github.com/tdewolff/minify/v2` (asset minification), `go.opentelemetry.io/otel/trace` (trace correlation in logging), and `golang.org/x/crypto` (Argon2id). Everything else is built on the standard library.

```bash
go get github.com/dustedcodes/go-pkg
```

## Contents

- [Design principles that apply everywhere](#design-principles-that-apply-everywhere)
- [config](#config)
  - [config/dotenv](#configdotenv) · [config/env](#configenv)
- [http](#http)
  - [http/atom](#httpatom) · [http/rss](#httprss) · [http/sitemap](#httpsitemap)
  - [http/conditional](#httpconditional) · [http/htmlview](#httphtmlview) · [http/webfile](#httpwebfile)
- [http/middleware](#httpmiddleware)
  - [chain](#httpmiddlewarechain) · [assets](#httpmiddlewareassets) · [firewall](#httpmiddlewarefirewall) · [headers](#httpmiddlewareheaders) · [healthz](#httpmiddlewarehealthz) · [proxy](#httpmiddlewareproxy) · [recoverer](#httpmiddlewarerecoverer) · [redirect](#httpmiddlewareredirect) · [requestlog](#httpmiddlewarerequestlog)
- [logging](#logging)
  - [logging/handler/logfmt](#logginghandlerlogfmt) · [logging/slogctx](#loggingslogctx)
- [security](#security)
  - [aescrypt](#securityaescrypt) · [digest](#securitydigest) · [passwd](#securitypasswd) · [rng](#securityrng) · [sig](#securitysig) · [token](#securitytoken)
- [Putting it together: a production HTTP server](#putting-it-together-a-production-http-server)

---

## Design principles that apply everywhere

A few rules hold across the whole library. Knowing them up front explains most of the API choices you will see below.

1. **Fail closed.** Empty allowlists deny everything (`firewall.AllowPrefixes`, `firewall.AllowHosts`). Empty trusted-proxy lists mean forwarding headers are ignored. Unknown token key IDs, expired tokens and bad signatures are rejected.
2. **Errors, not panics.** Constructors and decoders return errors (`token.NewGenerator`, `htmlview.New`, `redirect.ForceHTTPSFromTrusted`). Methods on nil or zero-value receivers return an `ErrUninitialized` sentinel, `false` or an empty value, or (for middleware) pass the request through, instead of panicking.
3. **No secrets in errors or logs.** Parse errors identify *which* key or line failed but never echo the raw value. The HTTP logger omits query strings and request headers by default and never logs credentials.
4. **Defensive copies.** Keys, allowlists and maps passed into constructors are cloned. Mutating your slice afterwards will not change the middleware's behaviour, and the library never writes into your backing arrays.
5. **Sentinel errors.** Every package that can fail exports sentinel errors. Use `errors.Is` to branch on them.
6. **Goroutine safety.** All middleware, `slog.Handler` implementations, ciphers, signers, hashers and token generators/validators are safe for concurrent use.

---

## config

### `config/dotenv`

**Purpose:** Load `.env` files into the process environment (or parse them into a map) for local development and container configuration.

**How it works:** The file is read line by line. Each `KEY=VALUE` pair is parsed and then set with `os.Setenv`, **unless the variable already exists in the environment**. This means real environment variables (from Kubernetes, Docker, your shell) always beat the `.env` file.

Supported syntax:

| Feature | Behaviour |
|---|---|
| `# comment` and blank lines | Ignored |
| `export KEY=value` | `export ` prefix is stripped |
| `KEY="value"` / `KEY='value'` | Surrounding quotes are stripped; everything between them is literal, including `#` |
| `KEY=value # comment` / `KEY="value" # comment` | A `#` preceded by a space or tab starts a comment after an unquoted value or a closing quote (`KEY=a#b` keeps `a#b`) |
| `KEY="unterminated` / `KEY="a"b` | Rejected with an error |
| Keys | Must match `[-._a-zA-Z][-._a-zA-Z0-9]*` (the Kubernetes environment-variable rule), otherwise rejected |
| UTF-8 BOM at file start | Stripped |
| Windows `\r\n` line endings | Handled |
| Duplicate keys in one file | Last value wins |
| NUL bytes in keys or values | Rejected with an error |

**API**

| Function | Description |
|---|---|
| `Load(filePath string) error` | Loads the file. Returns an error if it doesn't exist. |
| `LoadOptional(filePath string) error` | Like `Load`, but returns `nil` if the file doesn't exist. |
| `Parse(r io.Reader) (map[string]string, error)` | Parses without touching the environment. |

Sentinels: `ErrNilReader`, `ErrRead` (also wraps the underlying `*fs.PathError`, so `errors.Is(err, os.ErrNotExist)` still works), `ErrParse`, `ErrSetEnv`.

**Usage**

```go
import "github.com/dustedcodes/go-pkg/config/dotenv"

func main() {
	// In production the file usually doesn't exist; real env vars are used instead.
	if err := dotenv.LoadOptional(".env"); err != nil {
		log.Fatal(err)
	}
}
```

```go
vars, err := dotenv.Parse(strings.NewReader("PORT=8080\n# comment\nexport NAME='app'\n"))
// vars == map[string]string{"PORT": "8080", "NAME": "app"}
```

**Be aware**

- Pre-existing environment variables are **never overwritten**. If a value from `.env` isn't taking effect, check whether it's already set in your shell.
- Parse errors report the line number but never the line's content, so secrets in a malformed line don't leak into logs.
- `Load` parses the whole file first, so a malformed line sets **no** variables at all.
- There's no variable interpolation (`${OTHER}`), no escape sequences (`\n` stays a backslash and an `n`), and no multi-line values.

---

### `config/env`

**Purpose:** Typed environment-variable getters with fallback defaults that return errors instead of silently swallowing bad values.

**How it works:** Each getter reads the variable and **trims surrounding whitespace**, including the trailing newline that values read from files (Kubernetes secret mounts, `$(cat file)`) often carry. If the variable is unset, empty or whitespace-only, the fallback is returned with a `nil` error. If it's set but can't be parsed, an error wrapping `ErrInvalidValue` is returned. The error names the key but not the raw value.

**API**

| Function | Unset / blank | Notes |
|---|---|---|
| `String(key, fallback) string` | fallback | Trimmed value |
| `Require(key) (string, error)` | `ErrNotSet` | Trimmed value; for mandatory settings |
| `Bool(key, fallback) (bool, error)` | fallback | `strconv.ParseBool` syntax: `1`/`t`/`T`/`TRUE`/`true`/`True` and `0`/`f`/`F`/`FALSE`/`false`/`False` (not `yes`/`on`) |
| `Int`, `Int64` | fallback | Base 10; overflow is an error |
| `Float64(key, fallback)` | fallback | Rejects `NaN`, `±Inf` and out-of-range values |
| `Duration(key, fallback)` | fallback | `time.ParseDuration` syntax, e.g. `30s` |
| `Strings(key, sep, fallback) []string` | copy of fallback | Splits on `sep` (an empty `sep` means `,`), trims, drops empties |
| `Prefixes(key, fallback) ([]netip.Prefix, error)` | copy of fallback | Comma-separated CIDRs and/or bare IPs |

Sentinels: `ErrNotSet`, `ErrInvalidValue`.

**Usage**

```go
import "github.com/dustedcodes/go-pkg/config/env"

dsn, err := env.Require("DATABASE_URL")
if err != nil {
	return err // wraps env.ErrNotSet
}

port, err := env.Int("PORT", 8080)
timeout, err := env.Duration("HTTP_TIMEOUT", 15*time.Second)
hosts := env.Strings("ALLOWED_HOSTS", ",", []string{"localhost"})

// "10.0.0.0/8, 192.168.1.10, ::1" → normalized prefixes (/32 and /128 for bare IPs)
trusted, err := env.Prefixes("TRUSTED_PROXIES", nil)
```

**Be aware**

- Every getter treats an explicitly empty value (`KEY=""`) like an unset one. If you need to tell the two apart, or need the untrimmed value, use `os.LookupEnv`.
- `Prefixes` masks host bits (`10.1.2.3/8` becomes `10.0.0.0/8`) and converts IPv4-mapped IPv6 prefixes to native IPv4, so the result is ready to feed straight into `proxy`, `firewall` or `redirect`.

---

## http

### `http/atom`

**Purpose:** Build Atom 1.0 (RFC 4287) syndication feeds.

**How it works:** Plain structs with `encoding/xml` tags, plus fluent `New*`/`Set*`/`Add*` builders that suit building a feed up in a loop. Timestamps are `time.Time` fields (`Feed.Updated`, `Entry.Updated`) or `*time.Time` for optional ones (`Entry.Published`, `Source.Updated`, omitted when `nil`), written in RFC 3339 format in the time's own location, with fractional seconds when the time has them. The Atom namespace is part of `Feed.XMLName`, so every feed is written as `<feed xmlns="http://www.w3.org/2005/Atom">`. `ToXML` first checks the feed against RFC 4287 and then marshals it, without modifying the feed.

**Key types:** `Feed`, `Entry`, `Text` (`NewText` for plain text, `NewHTML` for escaped HTML), `Person`, `Link`, `Category`, `Generator`, `Source`, `XMLOptions`.
**Constants:** `ContentType` (`application/atom+xml; charset=utf-8`), `RelAlternate`, `RelSelf`, `RelEnclosure`, `RelRelated`, `RelVia`, `TypeText`, `TypeHTML`.
**Sentinels:** `ErrInvalid` (returned by `ToXML` when the feed breaks RFC 4287; the message names the field, e.g. `feed.entries[2].id is required`), `ErrEncode` (XML encoding failed), `ErrUninitialized` (nil `*Feed`).

```go
import "github.com/dustedcodes/go-pkg/http/atom"

feed := atom.NewFeed("https://example.com/", atom.NewText("My Blog"), lastUpdated).
	SetAuthor(atom.NewPerson("Jane Doe").SetURI("https://example.com/about")).
	SetSubtitle(atom.NewText("Notes on Go")).
	AddLink(atom.NewLink("https://example.com/feed.atom").SetRel(atom.RelSelf))

for _, p := range posts {
	feed.AddEntry(
		atom.NewEntry(p.URL, atom.NewText(p.Title), p.UpdatedAt).
			SetPublished(p.PublishedAt).
			SetSummary(atom.NewText(p.Excerpt)).
			SetContent(atom.NewHTML(p.HTML)).
			AddLink(atom.NewLink(p.URL).SetRel(atom.RelAlternate)).
			AddCategory(atom.NewCategory("go")),
	)
}

body, err := feed.ToXML(atom.XMLOptions{}) // compact, with <?xml ...?> header
if err != nil { /* ... */ }
w.Header().Set("Content-Type", atom.ContentType)
w.Write(body)
```

**Be aware**

- `XMLOptions{}` (the zero value) produces compact XML with the XML declaration. Set `Indent: true` for human-readable output or `OmitHeader: true` to drop the declaration.
- `ToXML` rejects (with `ErrInvalid`) feeds that readers would reject: a missing or blank `id`, a missing `title`, a zero `updated` (so don't pass a zero `time.Time` to `NewFeed`/`NewEntry`), a non-nil but zero `published`/`source.updated`, no author on the feed unless every entry has one, an entry with neither content nor an alternate link (a link without `rel` counts as alternate), links without `href` or with a negative length, people without a name, categories without a term, `nil` items in slices, and text types other than `text`/`html` (`xhtml` is not supported).
- Passing a zero `time.Time` to `SetPublished` / `Source.SetUpdated` clears the field so it's omitted.
- `ID` values should be permanent. Changing them makes feed readers show entries as new.
- `NewHTML` content is escaped in the XML and rendered as HTML by the feed reader. Sanitize user-supplied HTML before putting it in a feed.

---

### `http/rss`

**Purpose:** Build RSS 2.0 feeds.

**How it works:** Same struct + fluent builder approach as `atom`. Dates are `rss.Date` values (a `time.Time` wrapper) written in `TimeFormat` (RFC 1123Z) **in the location of the `time.Time` you pass**, so call `.UTC()` if you want UTC output. A zero `Date` is omitted. The feed is always written as `<rss version="2.0">` (also by plain `xml.Marshal`). `ToXML` first checks the feed against the RSS 2.0 specification and then marshals it, without modifying the feed.

**Key types:** `Feed`, `Channel`, `Item`, `Image`, `GUID`, `Enclosure`, `Category`, `Date`, `XMLOptions`.
**Constructors:** `NewFeed`, `NewChannel`, `NewImage`, `NewItem(title, description)`. RSS 2.0 requires an item to have a title or a description; pass `""` for the one you don't need.
**Constants:** `ContentType` (`application/rss+xml; charset=utf-8`), `TimeFormat`.
**Sentinels:** `ErrInvalid` (returned by `ToXML` when the feed breaks RSS 2.0, naming the field, e.g. `channel.items[2] needs a title or description`, and by `Date` when decoding a malformed date), `ErrEncode` (XML encoding failed), `ErrUninitialized` (nil `*Feed`).

```go
import "github.com/dustedcodes/go-pkg/http/rss"

ch := rss.NewChannel("My Podcast", "https://example.com", "Weekly episodes").
	SetLanguage("en-gb").
	SetManagingEditor("editor@example.com", "Jane Doe").
	SetLastBuildDate(time.Now().UTC()).
	SetTTL(time.Hour).
	SetImage(rss.NewImage("https://example.com/logo.png", "My Podcast", "https://example.com"))

ch.AddItem(
	rss.NewItem("Episode 1", "Intro episode").
		SetLink("https://example.com/ep1").
		SetGUID("https://example.com/ep1", true).
		SetPubDate(published.UTC()).
		SetEnclosure("https://cdn.example.com/ep1.mp3", 34_216_300, "audio/mpeg").
		AddCategory("tech", ""),
)

body, err := rss.NewFeed(ch).ToXML(rss.XMLOptions{Indent: true})
```

**Be aware**

- `SetAuthor`, `SetManagingEditor` and `SetWebMaster` clear the field if `email` is empty. RSS requires an email address there, so a name alone would be invalid.
- Enclosure lengths are `int64`, so files over 2 GiB are fine.
- `ToXML` rejects (with `ErrInvalid`): a missing channel or a blank channel `title`/`link`/`description`, items with neither title nor description, `nil` items, GUIDs and categories without a value, enclosures without `url`/`type` or with a negative length, images without `url`/`title`/`link` or larger than 144×400, contact fields (`author`, `managingEditor`, `webMaster`) that don't start with an email address, and a negative `TTL`.
- `SetTTL` takes a `time.Duration` and rounds up to whole minutes, because RSS counts the TTL in minutes.
- HTML in `description` is escaped in the XML and rendered by the feed reader. Sanitize user-supplied HTML before putting it in a feed.

---

### `http/sitemap`

**Purpose:** Build XML sitemaps and sitemap indexes (sitemaps.org protocol 0.9).

**How it works:** Plain structs with `encoding/xml` tags plus fluent builders, like `atom` and `rss`. The sitemap namespace is part of `XMLName`, so it's always written. Fields are typed: `LastMod *time.Time` (RFC 3339, omitted when `nil`), `ChangeFreq` (a defined string type), and `Priority *float64` (omitted when `nil`, so `0.0` is still written). `ToXML` checks the entries and the protocol's size limits, then marshals, without modifying the sitemap.

**API:** `NewURLSet()`, `(*URLSet).AddURL`, `(*URLSet).ToXML(XMLOptions)`, `NewURL(loc)`, `(*URL).SetLastMod(time.Time)`, `(*URL).SetChangeFreq(ChangeFreq)`, `(*URL).SetPriority(float64)`; `NewIndex()`, `(*Index).AddSitemap`, `(*Index).ToXML(XMLOptions)`, `NewSitemap(loc)`, `(*Sitemap).SetLastMod(time.Time)`.
**Constants:** `ContentType`, `ChangeFreqAlways` … `ChangeFreqNever`, `MaxURLs` (50,000), `MaxBytes` (50 MiB).
**Sentinels:** `ErrInvalid` (an entry breaks the protocol; the message names it, e.g. `urls[3].loc must be an absolute http or https URL`), `ErrTooLarge` (more than `MaxURLs` entries or more than `MaxBytes` of XML: split the sitemap), `ErrEncode` (XML encoding failed), `ErrUninitialized` (nil `*URLSet` or `*Index`).

```go
import "github.com/dustedcodes/go-pkg/http/sitemap"

set := sitemap.NewURLSet()
set.AddURL(sitemap.NewURL("https://example.com/").
	SetChangeFreq(sitemap.ChangeFreqDaily).
	SetPriority(1.0))
set.AddURL(sitemap.NewURL("https://example.com/about").
	SetLastMod(aboutUpdatedAt))

body, err := set.ToXML(sitemap.XMLOptions{})
if err != nil { /* ... */ }
w.Header().Set("Content-Type", sitemap.ContentType)
w.Write(body)
```

For more than `MaxURLs` pages, split them (e.g. with `slices.Chunk(pages, sitemap.MaxURLs)`) into several `URLSet`s served at their own URLs, and list those in an `Index`:

```go
index := sitemap.NewIndex().
	AddSitemap(sitemap.NewSitemap("https://example.com/sitemap-1.xml").SetLastMod(updated)).
	AddSitemap(sitemap.NewSitemap("https://example.com/sitemap-2.xml"))
body, err := index.ToXML(sitemap.XMLOptions{})
```

**Be aware**

- `ToXML` rejects (with `ErrInvalid`): `nil` entries, a `loc` that isn't an absolute `http`/`https` URL with a host or is 2,048 characters or longer, a non-nil but zero `LastMod`, an unknown `ChangeFreq`, and a `Priority` outside 0.0–1.0 or with more than one decimal place.
- `SetPriority` clamps to `[0.0, 1.0]` and rounds to one decimal place. `NaN` and `±Inf` clear the priority.
- `LastMod` is written as a full RFC 3339 timestamp (e.g. `2026-05-01T12:00:00Z`), in the time's own location.
- Google ignores `priority` and `changefreq` and only uses `lastmod` when it's accurate. Other search engines may still read them.
- All `loc` URLs should be on the host the sitemap is served from. The library can't check this.

---

### `http/conditional`

**Purpose:** Answer conditional `GET`/`HEAD` requests for rendered responses (HTML pages, feeds, JSON) **before** the handler renders anything, so a revalidating client gets `304 Not Modified` without the server running templates or encoders.

**How it works:** The handler derives a strong entity tag from every input that changes its response (a build ID, a content hash, the year rendered in a footer, …), not from the rendered bytes, and calls `NotModified` first. `NotModified` sets `Cache-Control` from a `Policy` and `ETag` from the tag. If the request is `GET` or `HEAD` and its `If-None-Match` holds the tag, it writes `304` and returns `true`, and the handler returns without writing anything. Otherwise it returns `false` and the handler renders as usual, with the headers already set.

| API | Description |
|---|---|
| `ETagFromFields(fields...) ETag` | Strong tag whose opaque part is `security/digest.Fields(fields...)` (length-prefixed SHA-256, so `("ab","c")` and `("a","bc")` differ) |
| `NewETag(opaque) (ETag, error)` | Strong tag from your own opaque string; rejects empty values and anything other than visible ASCII without `"` (`ErrInvalidETag`, returning the zero `ETag`) |
| `ETag.String()` / `ETag.IsZero()` | The quoted header value (`""` for the zero `ETag`) / whether it is the zero `ETag` |
| `Policy{Scope, MaxAge}` | Caching policy. The zero value is `no-store` |
| `Scope`: `NoStore` (zero), `Public`, `Private` | Which caches may store the response |
| `NotModified(w, r, policy, etag) bool` | Sets the headers and answers `304` when `If-None-Match` matches |

| Policy | `Cache-Control` | `ETag` | `304` possible |
|---|---|---|---|
| `Policy{}` (or an unknown `Scope`) | `no-store` | removed | no |
| `Policy{Scope: Public, MaxAge: time.Hour}` | `public, max-age=3600` | set | yes |
| `Policy{Scope: Private}` | `private, max-age=0` (revalidate every time) | set | yes |

`If-None-Match` follows RFC 9110 section 13.1.2: weak comparison (a `W/` prefix on the client's tag is ignored), `*` as the whole field value matches any tag, lists and repeated header lines are supported, and quoted tags are tokenized properly, so a tag containing a comma still matches. A malformed member stops the scan with no match: garbage never produces a `304`.

```go
import "github.com/dustedcodes/go-pkg/http/conditional"

func (h *Handler) post(w http.ResponseWriter, r *http.Request) {
	post, ok := h.posts[r.PathValue("slug")]
	if !ok {
		http.NotFound(w, r) // decide 404s first, so they never get a validator
		return
	}
	policy := conditional.Policy{} // development: no-store, always render
	if h.production {
		policy = conditional.Policy{Scope: conditional.Public, MaxAge: time.Hour}
	}
	etag := conditional.ETagFromFields(h.buildID, post.Hash)
	if conditional.NotModified(w, r, policy, etag) {
		return // 304 written; nothing rendered
	}
	h.render(w, post)
}
```

**Be aware:**

- **Every input that changes the response must go into the tag.** Leaving one out (a template version, the logged-in user, a rendered date) makes clients keep a stale page until `MaxAge` and then revalidate it successfully. Including a build or deployment ID is the simplest way to invalidate everything on release.
- **Errors after `NotModified` must replace its headers.** If rendering fails, set `Cache-Control: no-store` and delete `ETag` before writing the `500`, or a cache may store the error under a validator of the good response.
- `Private` does not make a response secret; it only keeps shared caches (CDNs, proxies) from storing it. Per-user content needs a per-user tag input as well.
- Only `If-None-Match` is evaluated. `If-Modified-Since`, `If-Match` and `If-Range` are ignored, and methods other than `GET`/`HEAD` get the headers but never a `304`.
- For static files or in-memory documents, `http.ServeContent` already evaluates every conditional header (as `http/middleware/assets` does); use this package for responses that are expensive to produce.

---

### `http/htmlview`

**Purpose:** Render `html/template` views inside a shared layout, safely, from an `embed.FS` or a directory on disk.

**How it works**

- `New` pre-parses every view from `Options.FS` (required). Each view is the list of files in `TemplateFiles[key]`, and `LayoutName` is the `{{define}}` name that gets executed. Invalid templates fail at startup, not on the first request.
- `WriteView` renders **into a memory buffer first**. Only after rendering succeeds does it set `Content-Type: text/html; charset=utf-8` (if not already set), write the status code and write the body. A template error therefore never produces a half-written `200 OK` page.
- With `HotReload: true`, templates are re-parsed on every call. Use this for local development with an on-disk FS.
- Template paths are slash-separated paths inside `FS`. To read from disk, open the directory with `os.OpenRoot` and pass `root.FS()`: reads can't escape the directory, not even through `..` or symlinks.

**API**

| | |
|---|---|
| `New(Options) (*Renderer, error)` | Validate options and pre-parse templates |
| `(*Renderer).Render(key, model) ([]byte, error)` | Render to bytes (e.g. for emails) |
| `(*Renderer).WriteView(w, status, key, model) error` | Render and write an HTTP response |
| `ErrInvalidOptions` | Invalid `Options` passed to `New` (nil `FS`, empty `LayoutName`, a view without files); the message names the problem |
| `ErrParseTemplate` | A view's template files couldn't be read or parsed, or don't define `LayoutName` (in `New`, or on each render with `HotReload`) |
| `ErrTemplateNotFound` | Unknown view key |
| `ErrExecuteTemplate` | Executing the template with the model failed |
| `ErrInvalidStatusCode` | `WriteView` status code outside 200–599; nothing is written |
| `ErrWriteResponse` | Rendering succeeded but writing to the client failed |
| `ErrUninitialized` | `Render`/`WriteView` called on a nil or zero-value `*Renderer`; nothing is written |
| `ErrNilResponseWriter` | `nil` `http.ResponseWriter` passed to `WriteView` |

**Usage**

```go
import (
	"embed"
	"html/template"

	"github.com/dustedcodes/go-pkg/http/htmlview"
)

//go:embed templates
var templatesFS embed.FS

views, err := htmlview.New(htmlview.Options{
	FS:         templatesFS,
	LayoutName: "layout",
	Funcs:      template.FuncMap{"year": func() int { return time.Now().Year() }},
	TemplateFiles: map[string][]string{
		"home":  {"templates/layout.html", "templates/home.html"},
		"error": {"templates/layout.html", "templates/error.html"},
	},
})
if err != nil {
	log.Fatal(err)
}

func homeHandler(w http.ResponseWriter, r *http.Request) {
	err := views.WriteView(w, http.StatusOK, "home", homeModel)
	if errors.Is(err, htmlview.ErrWriteResponse) {
		return // headers already sent; client probably disconnected — just log
	}
	if err != nil {
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
	}
}
```

For local development, read the templates from disk and reload them on every request:

```go
root, err := os.OpenRoot("templates")
if err != nil {
	log.Fatal(err)
}
defer root.Close()

views, err := htmlview.New(htmlview.Options{
	FS:            root.FS(),
	HotReload:     true,
	LayoutName:    "layout",
	TemplateFiles: map[string][]string{"home": {"layout.html", "home.html"}},
})
```

**Be aware**

- When `WriteView` returns `ErrWriteResponse`, **don't write an error response**: headers have already been sent.
- Leave `HotReload` off in production and whenever `FS` is an `embed.FS`, which can't change anyway.
- Keep an `os.Root` open for as long as the `Renderer` uses it.
- Writes to `HEAD`/`204`/`304` responses that return `http.ErrBodyNotAllowed` are not treated as errors.
- Model values are escaped by `html/template`, but template functions in `Funcs` that return `template.HTML` (or other "safe" types) bypass escaping. Only return those for trusted content.

---

### `http/webfile`

**Purpose:** Inspect and hash uploaded files or any other `io.ReadSeeker` (`multipart.File`, `*os.File`, `bytes.Reader`).

**How it works:** Every function seeks to the start, reads, and then **seeks back to the start**, even when reading fails. You can call them one after another and then still save the file.

| Function | Description |
|---|---|
| `DetectContentType(r) (string, error)` | Sniffs the first 512 bytes with `http.DetectContentType` instead of trusting the filename extension |
| `SHA256(r) (string, error)` | Streams the content into a lowercase-hex SHA-256 digest |

Sentinels: `ErrNilReader`, `ErrSeek`, `ErrRead` (the last two also wrap the underlying I/O error; if reading and the final seek both fail, both are returned joined).

```go
import "github.com/dustedcodes/go-pkg/http/webfile"

file, _, err := r.FormFile("avatar")
if err != nil { /* ... */ }
defer file.Close()

ct, err := webfile.DetectContentType(file)
if err != nil || (ct != "image/png" && ct != "image/jpeg") {
	http.Error(w, "unsupported file type", http.StatusUnsupportedMediaType)
	return
}
digest, err := webfile.SHA256(file) // e.g. use as content-addressed storage key
// file is back at offset 0 — safe to io.Copy to storage now
```

**Be aware**

- Content sniffing is a heuristic, not validation. It stops a `.png` that's really HTML, but it isn't an image decoder. Pair it with a request-body limit (`firewall.LimitRequestBody`).
- To sign or verify an upload with a key, use `security/sig`: `signer.SignReader(file)` or `signer.VerifyReader(file, mac)`, then `file.Seek(0, io.SeekStart)` before reusing the file.

---

## http/middleware

Every middleware in this tree uses the standard `func(http.Handler) http.Handler` shape, which `chain.Middleware` aliases, and works with `net/http`, `http.ServeMux` and any router that accepts standard middleware. Four conventions apply throughout:

- **Middleware without configuration is the middleware itself** (`healthz.LivenessProbe`, `redirect.TrailingSlash`): pass it directly to `chain.Compose`.
- **Configurable middleware is built by a constructor that returns `chain.Middleware`** (`headers.Security(...)`, `proxy.ForwardedHeadersFromTrusted(...)`, …). Constructors that validate configuration return `(chain.Middleware, error)`.
- **Options structs are passed by value**, and their zero value means safe defaults.
- To switch a middleware off (e.g. in development), leave it out of the chain. `chain.Compose` skips `nil` entries, so a conditionally-built `var mw chain.Middleware` can be passed as is.

### `http/middleware/chain`

**Purpose:** Compose middleware without deeply nested calls, and apply middleware conditionally by predicate or path exemption.

**How it works:**
- `Compose(a, b, c)` returns a middleware equivalent to `a(b(c(handler)))`, so **the first middleware listed is the outermost** and runs first. `nil` entries are skipped, the input slice is cloned, and a `nil` final handler becomes `http.NotFoundHandler()`.
- `When(match, mw)` applies `mw` only to requests where `match(r)` returns `true`, building the wrapped handler once at construction. A `nil` `match` fails closed by applying `mw` to every request; a `nil` `mw` passes straight through.
- `ExceptPaths(paths, mw)` applies `mw` to every request except those whose cleaned `r.URL.Path` matches one of `paths` — exact match for entries without a trailing slash (and for `"/"` itself, which never matches subpaths), subtree match for other entries ending in `"/"` (e.g. `"/.well-known/"`). Paths are resolved with `path.Clean` so traversal segments (`"/healthz/../admin"`) cannot bypass `mw`, and requests containing backslashes are never exempted.

```go
import "github.com/dustedcodes/go-pkg/http/middleware/chain"

stack := chain.Compose(
	recoverer.HandlePanics(nil), // outermost: catches panics from everything below
	requestlog.Middleware(requestlog.Options{}),
	headers.Security(headers.Options{HSTSMaxAge: headers.HSTSOneDay}),
	chain.ExceptPaths([]string{"/healthz", "/readyz"}, firewall.AllowPrefixes(allowed, nil)),
	maybeAuth, // may be nil — skipped
)
http.ListenAndServe(":8080", stack(mux))
```

---

### `http/middleware/assets`

**Purpose:** Bundle, minify, cache-bust and serve a site's CSS, JS and static files from an `embed.FS` or a directory on disk.

**How it works**

1. At construction the `fs.FS` is walked **in lexical order**:
   - **`.css` files** are concatenated into one bundle and minified with `tdewolff/minify`.
   - **`.js` files** are concatenated (separated by `;`) into one bundle and minified.
   - **Static files** with a known extension are indexed by their path in the FS, e.g. `img/logo.svg` → `/img/logo.svg`, and get a SHA-256 `ETag`. Built-in types are `.svg .png .jpg .jpeg .gif .webp .avif .ico .woff2 .woff .ttf .otf .wasm .txt .xml .json .webmanifest`. Add more with `ExtraMIMETypes`.
   - Other extensions are skipped.
   - **Hidden files and directories** (`.git`, `.env`, …) are skipped, except `.well-known`.
2. Each bundle is served at `/<first 32 hex chars of SHA-256>.css` / `.js`, with a strong `ETag` and **always** `Cache-Control: public, max-age=31536000, immutable`: the file name changes whenever the content changes, so caching it forever is safe.
3. Static files keep their names, so they get `Options.CacheControl` (if set) plus their `ETag`, which lets browsers revalidate cheaply even from an `embed.FS` (which has no modification times).
4. `Handler` serves bundle and static-file requests and passes everything else to `next`. Only `GET` and `HEAD` are allowed (`405` otherwise). Responses go through `http.ServeContent`, so conditional requests and ranges work.
5. To serve from disk, pass `root.FS()` of an `os.OpenRoot(dir)`: reads **can't escape the directory**, through `..` or symlinks. A symlink pointing outside makes `New` fail.

**API**

| | |
|---|---|
| `New(fs.FS, Options) (*Middleware, error)` | `embed.FS`, `os.OpenRoot(dir).FS()`, or any other `fs.FS` |
| `(*Middleware).Handler(next) http.Handler` | The middleware |
| `CSSPath()`, `JSPath()` | Current bundle URLs (`""` if there's no bundle) |
| `CSSBundle()`, `JSBundle()` | Copies of `Bundle{Path, Contents, ETag}` |

`Options`:
- `CacheControl`: sent with static files (not bundles) outside dev mode.
- `DevMode`: see below.
- `Logger`: receives one `Info` summary per build, and per-file details at `Debug`.
- `ExtraMIMETypes`.

Sentinels: `ErrNilFS`, `ErrBuild` (walking, reading or minifying the sources failed; wraps the cause).

A nil or zero-value `*Middleware` doesn't panic: the accessors return empty values and `Handler` passes every request to `next`.

**Usage**

```go
import "github.com/dustedcodes/go-pkg/http/middleware/assets"

//go:embed public
var publicFS embed.FS

sub, _ := fs.Sub(publicFS, "public")
am, err := assets.New(sub, assets.Options{
	CacheControl:   "public, max-age=3600", // static files only; bundles are always immutable
	ExtraMIMETypes: map[string]string{".pdf": "application/pdf"},
})
if err != nil {
	log.Fatal(err)
}

// In your layout template model:
model := map[string]any{"CSS": am.CSSPath(), "JS": am.JSPath()}
// <link rel="stylesheet" href="{{.CSS}}"> <script src="{{.JS}}" defer></script>

http.ListenAndServe(":8080", am.Handler(mux))
```

Local development with live reload from disk:

```go
root, err := os.OpenRoot("public")
if err != nil {
	log.Fatal(err)
}
defer root.Close()

am, err := assets.New(root.FS(), assets.Options{DevMode: true, Logger: slog.Default()})
// bundles are served at /output.dev.css and /output.dev.js with Cache-Control: no-cache
```

**Be aware**

- **Bundle order is alphabetical by path.** If one CSS or JS file depends on another, name them so they sort correctly (e.g. `00-reset.css`, `10-layout.css`).
- **Bundle paths change on every content change.** Always read them through `CSSPath()`/`JSPath()`; never hard-code them.
- **Don't give static files an `immutable` `CacheControl`.** Their URLs don't change when their content does, so browsers would keep stale copies. A short `max-age` (or `no-cache`) plus the `ETag` is the safe choice.
- Without `DevMode`, everything is read once in `New`: changes on disk are only picked up after a restart.
- `DevMode` re-walks and re-minifies everything **on every request for a bundle or static file** (page requests are left alone, so a broken asset only fails asset requests). Never enable it in production, and don't combine it with `embed.FS`, which can't change.
- Every `.css`/`.js` file under the root goes into the bundle. Keep source maps, vendor bundles you don't want merged, and test files elsewhere.
- Only put developer-controlled files in the asset FS. An `.svg` can contain script, so never serve user uploads from it.

---

### `http/middleware/firewall`

**Purpose:** Basic request filtering: body-size limits, IP allowlists and `Host` allowlists.

| Function | Behaviour |
|---|---|
| `LimitRequestBody(maxBytes int64)` | Rejects a declared `Content-Length` over the limit with `413` before calling `next`; otherwise wraps `r.Body` in `http.MaxBytesReader`. Negative values become `0`. |
| `AllowPrefixes(allowed []netip.Prefix, onDeny http.Handler)` | Allows requests only if `r.RemoteAddr` is in a prefix; otherwise `onDeny`, or `403` if `onDeny` is nil |
| `AllowHosts(allowedHosts []string, onDeny http.Handler) (chain.Middleware, error)` | Allows requests only if `Host` matches (case-insensitive; see port matching below); otherwise `onDeny`, or `421 Misdirected Request` if nil. Blank entries are skipped; an invalid entry (scheme, path, whitespace, …) returns an error wrapping `ErrInvalidHost` that names its index |

Sentinel: `ErrInvalidHost`. When `AllowHosts` returns it, the middleware returned alongside **denies every request**, so ignoring the error still fails closed rather than leaving the allowlist out of the chain.

```go
import "github.com/dustedcodes/go-pkg/http/middleware/firewall"

admin, _ := proxy.ParseTrustedProxies("10.0.0.0/8", "192.168.0.0/16")

mux.Handle("/admin/", chain.Compose(
	firewall.AllowPrefixes(admin, nil),
	firewall.LimitRequestBody(1<<20), // 1 MiB
)(adminHandler))

allowHosts, err := firewall.AllowHosts([]string{"example.com", "www.example.com"}, nil)
if err != nil {
	log.Fatal(err) // e.g. "firewall: invalid allowed host at index 1" for "https://www.example.com"
}
root := allowHosts(mux)
```

**Be aware**

- **Both allowlists fail closed.** An empty or all-blank list blocks every request. This is deliberate: a misconfigured env var shouldn't open your admin panel to the internet.
- **Port matching (`AllowHosts` and the `redirect` host lists):** an entry without a port (`example.com`) matches that host on any port (`example.com:8080`), while an entry with a port (`example.com:8443`) only matches that exact port. Use port-less entries unless you deliberately serve different hosts on different ports.
- `AllowPrefixes` checks `r.RemoteAddr`. Behind a load balancer this is the proxy's IP **unless** you run `proxy.RealIPFromTrusted` or `proxy.ForwardedHeadersFromTrusted` earlier in the chain.
- `LimitRequestBody` rejects an oversized declared `Content-Length` up front, but a chunked body (no declared length) only fails when the handler reads past the limit. Handlers must still check the read error (e.g. from `json.Decoder` or `r.ParseForm`); it wraps `*http.MaxBytesError`.
- `AllowHosts` matches `r.Host`. Behind a proxy that rewrites `Host` to the upstream name (nginx's default without `proxy_set_header Host $host;`), every request is rejected with `421`.
- `AllowPrefixes` behind a proxy is only as trustworthy as the proxy middleware's trusted list: a client inside a trusted range can set the forwarded IP that `AllowPrefixes` then checks.

---

### `http/middleware/headers`

**Purpose:** Add security response headers.

**How it works:** `Security(opts Options)` computes the header list once at construction and sets it **before** calling the next handler, so individual routes can still override or remove headers.

- The zero value `Security(headers.Options{})` sets the safe baseline: `X-Content-Type-Options: nosniff`, `X-Frame-Options: SAMEORIGIN` and `Referrer-Policy: strict-origin-when-cross-origin`. Set `DisableFrameOptions: true` or `DisableReferrerPolicy: true` to omit those two.
- `Strict-Transport-Security: max-age=N` (the duration truncated to whole seconds) is only set when `HSTSMaxAge` is at least one second, and `includeSubDomains` is opt-in. All other headers are set only when non-empty.

`Options` fields: `HSTSMaxAge`, `HSTSIncludeSubDomains`, `HSTSPreload`, `FrameOptions`, `DisableFrameOptions`, `ReferrerPolicy`, `DisableReferrerPolicy`, `ContentSecurityPolicy`, `ContentSecurityPolicyReportOnly`, `PermissionsPolicy`, `CrossOriginOpenerPolicy`, `CrossOriginEmbedderPolicy`, `CrossOriginResourcePolicy`.

Headers with a fixed set of values are typed strings with a constant for every standard value: `FrameOptions` (`FrameOptions*`), `ReferrerPolicy` (`ReferrerPolicy*`), `CrossOriginOpenerPolicy` (`COOP*`), `CrossOriginEmbedderPolicy` (`COEP*`) and `CrossOriginResourcePolicy` (`CORP*`). CSP and Permissions-Policy are free-form `string`s. HSTS durations are `time.Duration` constants: `HSTSFiveMinutes`/`HSTSOneDay`/`HSTSOneWeek`/`HSTSOneYear`/`HSTSTwoYears` (any other duration such as `90 * 24 * time.Hour` works too).

```go
import "github.com/dustedcodes/go-pkg/http/middleware/headers"

// Baseline plus HSTS:
h := headers.Security(headers.Options{HSTSMaxAge: headers.HSTSOneDay})

// Custom — zero-value fields keep safe baseline defaults:
h = headers.Security(headers.Options{
	HSTSMaxAge:                      headers.HSTSOneYear,
	ContentSecurityPolicyReportOnly: "default-src 'self'; report-uri /csp-report",
	PermissionsPolicy:               "camera=(), microphone=(), geolocation=()",
	CrossOriginOpenerPolicy:         headers.COOPSameOriginAllowPopups,
})
```

**Be aware**

- **HSTS is sticky in browsers.** Roll it out with `HSTSFiveMinutes` → `HSTSOneDay` → `HSTSOneYear`. Only turn on `HSTSIncludeSubDomains` once *every* subdomain, including staging and internal hosts, serves valid HTTPS.
- `HSTSPreload` is ignored unless `HSTSIncludeSubDomains` is set and `HSTSMaxAge >= HSTSOneYear`, so the library never emits an invalid preload directive. Getting a domain off the preload list takes months.
- Try a new CSP in `ContentSecurityPolicyReportOnly` first.
- `COOPSameOrigin` breaks OAuth/SSO and payment pop-ups. Use `COOPSameOriginAllowPopups` if you rely on them.
- A global `CORPSameOrigin`/`CORPSameSite` blocks cross-origin embedding of your images and scripts, even with CORS headers.
- `COEPRequireCORP` blocks every cross-origin resource that doesn't send CORP or CORS headers. Pair `COOPSameOrigin` with `COEPRequireCORP` or `COEPCredentialless` only if you need cross-origin isolation (e.g. `SharedArrayBuffer`).
- `Strict-Transport-Security` is sent on every response, including plain HTTP ones. RFC 6797 says not to, but browsers ignore HSTS received over HTTP, so it's harmless; suppressing it would require trusted-proxy configuration here.
- Overriding a header per route with a typed constant needs a conversion: `w.Header().Set("X-Frame-Options", string(headers.FrameOptionsDeny))`.

---

### `http/middleware/healthz`

**Purpose:** Kubernetes-style liveness and readiness endpoints.

| Function | Behaviour |
|---|---|
| `LivenessProbe` | `GET`/`HEAD /ping` → `200 pong` |
| `Probe(path, check)` | `GET`/`HEAD path` → `200 ok` if `check` is nil or returns nil, else `503` |

All probe responses use `Cache-Control: no-store`, and `HEAD` responses have no body. Other methods on the probe path get `405 Method Not Allowed` with `Allow: GET, HEAD`; requests to other paths pass through to `next`. `Probe` normalises `path`: it trims whitespace, defaults an empty path to `/ping` and adds a missing leading `/`.

When `check` fails, the error is **logged at Warn** through `slogctx` (the request-scoped logger from `requestlog`, or `slog.Default()`) with `url.path`, and **never** written to the response, which is just `Service Unavailable`.

```go
import "github.com/dustedcodes/go-pkg/http/middleware/healthz"

handler := chain.Compose(
	healthz.LivenessProbe,
	healthz.Probe("/ready", func(ctx context.Context) error {
		return db.PingContext(ctx)
	}),
)(mux)
```

**Be aware**

- Put the probes **before** host allowlists, HTTPS redirects and auth in your chain. Kubernetes probes hit the pod IP over plain HTTP and would otherwise get redirected or rejected. Use `requestlog.Options.Skip` to keep probes out of request logs (failed checks are still logged by `healthz` itself).
- **Every request runs `check`.** If the probe is reachable from the internet, anyone can turn `GET /ready` into database pings. Serve probes on an internal-only port, keep `check` cheap, or cache its result for a few seconds.
- `check` receives `r.Context()`, which is cancelled when the kubelet gives up after its probe timeout. Pass it on (e.g. `db.PingContext(ctx)`); a check that ignores it keeps running after the probe has failed.

---

### `http/middleware/proxy`

**Purpose:** Work out the real client IP and protocol when the service runs behind reverse proxies or load balancers, **without letting clients spoof them**.

**How it works**

- You list which **immediate peers** are trusted proxies as `[]netip.Prefix`. Forwarding headers (`Forwarded`, `X-Forwarded-For`, `X-Forwarded-Host`, `X-Forwarded-Proto`, `X-Real-IP`, …) are only honoured if the TCP peer (`r.RemoteAddr`) is inside one of those prefixes. If the list is empty, the headers are never trusted.
- `Forwarded` (RFC 7239) and `X-Forwarded-For` are read **right to left**, stepping left only through hops whose peer/client IP is itself in `trustedProxies` (bounded by `proxyCount`). Elements left of the first untrusted hop are ignored for client IP, host, and scheme alike. The `Forwarded` parser is strict: a header with malformed quoting is ignored entirely.
- All values of a repeated header are combined before parsing.
- When the middleware rewrites `r.RemoteAddr`, it stores the **original peer** in the request context (`PeerAddrFromContext`). Later trust checks (e.g. in `redirect`) still see the real proxy and don't trust the rewritten client IP by mistake, and `requestlog` logs both the resolved `client.address` and the original `network.peer.address`.

**API**

| | |
|---|---|
| `ParseTrustedProxies(entries...) ([]netip.Prefix, error)` | `"10.0.0.0/8"`, `"::1"`, … → normalised prefixes |
| `StripHeaders(headers...)` | Middleware: removes the named request headers (case-insensitively) on a cloned header map before downstream middleware runs |
| `RealIPFromTrusted(trusted, headers...)` | Middleware: sets `r.RemoteAddr` from the first configured header that has a value |
| `ForwardedHeadersFromTrusted(trusted, proxyCount)` | Middleware: populates `r.URL.Scheme`/`r.URL.Host` and rewrites `r.RemoteAddr` from trusted RFC 7239 `Forwarded` or `X-Forwarded-Proto`/`X-Forwarded-Host`/`X-Forwarded-For` (`r.Host` is left untouched) |
| `IsHTTPS(r, trusted) bool` | TLS, or trusted `Forwarded` `proto=https` / last `X-Forwarded-Proto` token `https` |
| `IsTrustedRequest(r, trusted) bool` | Original peer is trusted (`false` for nil `r` or an empty list) |
| `PeerAddr(r) netip.AddrPort` | The original TCP peer before any rewrite. Port `0` means `RemoteAddr` had none; `.Addr().IsValid()` is `false` for nil `r` or a non-IP `RemoteAddr` (e.g. a Unix socket) |
| `PeerAddrFromContext(ctx) (netip.AddrPort, bool)` | The original peer stored by the middleware; `false` if no rewrite happened |
| `ParseForwarded(header string) []ForwardedElement` | Strict RFC 7239 `Forwarded` header parser. Returned values are untrusted input |

Sentinel: `ErrInvalidPrefix`, returned by `ParseTrustedProxies` for an empty or invalid entry. The error gives the entry's index and the reason but never its raw value (e.g. `proxy: invalid trusted proxy entry at index 1: invalid CIDR prefix`).

**Usage**

```go
import (
	"github.com/dustedcodes/go-pkg/http/middleware/chain"
	"github.com/dustedcodes/go-pkg/http/middleware/proxy"
)

trusted, err := proxy.ParseTrustedProxies("10.0.0.0/8") // your load balancer's subnet
if err != nil {
	log.Fatal(err)
}

// Strip every forwarding header your proxies pass through without overwriting or removing it:
strip := proxy.StripHeaders("Forwarded", "X-Forwarded-Host")

// Option A — single header (e.g. behind Cloudflare or nginx):
realIP := proxy.RealIPFromTrusted(trusted, "CF-Connecting-IP", "X-Forwarded-For")

// Option B — standard X-Forwarded-* with up to 2 proxy hops (CDN → LB → app):
fwd := proxy.ForwardedHeadersFromTrusted(trusted, 2)

handler := chain.Compose(strip, fwd)(mux)
// Inside handlers: r.RemoteAddr is the client IP; r.URL.Scheme is "https" when appropriate.
```

**Be aware**

- **Get the trusted-proxy list right.** Too wide (e.g. `0.0.0.0/0`) and anyone can spoof their IP and scheme. Too narrow and every request looks like it comes from your load balancer. Trust is only as narrow as the list: if it holds a whole cluster or VPC CIDR, *any* workload in that range can set forwarding headers, so list only the proxies' own addresses where you can.
- **Strip forwarding headers your proxies don't overwrite.** A trusted proxy vouches only for the headers it sets itself; anything it passes through comes straight from the client. Proxies differ: many set `X-Forwarded-For` and `X-Forwarded-Proto` but pass client-supplied RFC 7239 `Forwarded` and `X-Forwarded-Host` through untouched, while others set no `X-Forwarded-*` headers at all unless configured to. Check your proxy's documentation, then mount `proxy.StripHeaders(...)` with every forwarding header it does not overwrite or remove, before `ForwardedHeadersFromTrusted`, `RealIPFromTrusted`, `redirect.*`, and `requestlog`. This matters most for `Forwarded`, which `ForwardedHeadersFromTrusted` and `IsHTTPS` prefer when present.
- `StripHeaders` does not validate names, so custom headers work too; blank names are ignored, and with no names left it strips nothing.
- `proxyCount` in `ForwardedHeadersFromTrusted` is the maximum number of trusted hops in front of you, *including* the immediate peer. Values below `1` are treated as `1`; to ignore forwarding headers, pass an empty trusted list or leave the middleware out.
- `X-Forwarded-Proto` and `X-Forwarded-Host` are read from their **last** token regardless of `proxyCount`. If several proxies *append* to these headers instead of overwriting them, the innermost proxy wins. In multi-proxy setups prefer RFC 7239 `Forwarded`, whose `host`/`proto` come from the outermost trusted hop.
- In `RealIPFromTrusted`, header priority is strict: once a configured header has a value, lower-priority headers are ignored even if that value is malformed.

---

### `http/middleware/recoverer`

**Purpose:** Turn panics in handlers into controlled error responses instead of dropped connections.

**How it works:** `HandlePanics(fn)` defers a `recover()`, captures `debug.Stack()`, and calls your `PanicHandler(w, r, recovered, stack)`, which reports the panic and writes the error response.

- With `fn == nil`, the panic value and stack are **logged at Error** through `slogctx` (the request-scoped logger from `requestlog`, or `slog.Default()`) and a plain `500` is written. The panic value never reaches the response.
- **If the response had already started** (a status or body was sent) when the handler panicked, the status can't change any more. `fn` (or the default logging) still runs, but with a writer that discards writes, and the connection is then **aborted** with `http.ErrAbortHandler`. Clients and caches see a failed response instead of a "successful" one with an error message appended.
- **`http.ErrAbortHandler` (or an error wrapping it) is always re-panicked unchanged**, because that's how `net/http` aborts a response on purpose.

```go
import "github.com/dustedcodes/go-pkg/http/middleware/recoverer"

rec := recoverer.HandlePanics(func(w http.ResponseWriter, r *http.Request, v any, stack []byte) {
	slogctx.Error(r.Context(), "panic recovered",
		slog.Any("panic", v), slog.String("stack", string(stack)))
	http.Error(w, "Internal Server Error", http.StatusInternalServerError)
})
```

**Be aware:** Put it as the **outermost** middleware so it covers everything. Panics in goroutines that a handler spawns are not caught. With `requestlog` mounted inside it, a panic produces two log lines: `requestlog`'s request line (`error.type=panic`) and the recoverer's line with the stack.

---

### `http/middleware/redirect`

**Purpose:** HTTPS enforcement, canonical-host redirects and trailing-slash normalisation, without open redirects.

| Function | Behaviour |
|---|---|
| `ForceHTTPSFromTrusted(trusted, hosts...) (chain.Middleware, error)` | Redirects HTTP → HTTPS for the listed hosts (case-insensitive) |
| `HostsFromTrusted(trusted, map[string]string) (chain.Middleware, error)` | Redirects source host → canonical host, e.g. `www.example.com` → `example.com`. Chains are resolved at construction (`a → b → c` sends `a` straight to `c`), so every request takes one redirect |
| `TrailingSlash` | `/about/` → `/about` (relative redirect) |

**How it works**

- Redirect URLs are built with `url.URL` from validated, **configured** host names. The incoming `Host` header is never interpolated, so an attacker can't redirect users to another domain.
- The status code is `301`/`308`: `GET` and `HEAD` get a permanent redirect, and other methods get `308` so the method and body are kept.
- HTTPS detection goes through `proxy.IsHTTPS`, so `X-Forwarded-Proto` only counts when it comes from a trusted proxy.
- `TrailingSlash` issues a **relative** redirect and collapses leading `//`, so `//evil.com/` can't become a protocol-relative open redirect.
- Configuration is checked at startup. You get `ErrNoHosts` (no hosts), `ErrInvalidHost` (host contains a scheme, path, whitespace, an empty port such as `example.com:`, …) or `ErrCycle` (`a → b → a` or `a → a`). Errors identify the culprit: `ForceHTTPSFromTrusted` gives the entry's index (`redirect: invalid host at index 2`), `HostsFromTrusted` the quoted source host. The host map is cloned.

```go
import "github.com/dustedcodes/go-pkg/http/middleware/redirect"

var forceHTTPS, canonical chain.Middleware // nil (skipped by Compose) outside production
if isProd {
	var err error
	forceHTTPS, err = redirect.ForceHTTPSFromTrusted(trusted, "example.com", "www.example.com")
	if err != nil {
		log.Fatal(err)
	}
	canonical, err = redirect.HostsFromTrusted(trusted, map[string]string{
		"www.example.com": "example.com",
	})
	if err != nil {
		log.Fatal(err)
	}
}

handler := chain.Compose(forceHTTPS, canonical, redirect.TrailingSlash)(mux)
```

**Be aware**

- There is no on/off flag. To disable the redirects in development, don't construct them; `chain.Compose` skips the resulting `nil` middleware.
- `ForceHTTPSFromTrusted` only redirects hosts you listed. Requests for other hosts pass through unchanged, so pair it with `firewall.AllowHosts` if you want to reject them.
- Hosts are matched like `firewall.AllowHosts`: a host listed without a port matches any port, a host listed with a port matches only that port. `ForceHTTPSFromTrusted` redirects to the listed host, so `http://example.com:8080/` with `example.com` listed goes to `https://example.com/` on the default HTTPS port. `HostsFromTrusted` cycle detection uses the same matching, so `{"example.com": "example.com:8080"}` is rejected with `ErrCycle`.
- Without a correct trusted-proxy list, a service behind a TLS-terminating proxy will see every request as HTTP and **redirect forever**.
- Hosts are matched against `r.Host`, the `Host` header the service actually received, never the forwarded host. If your proxy rewrites `Host` to the upstream name (nginx does unless you set `proxy_set_header Host $host;`), no configured host matches and the redirects silently never fire. The same applies to `firewall.AllowHosts`, which then rejects everything.
- Unlike `firewall.AllowHosts`, a constructor error here returns a `nil` middleware: a redirect isn't access control, so there is no safe "deny-all" fallback. Don't ignore the error; downgrade protection comes from HSTS (`headers`).

---

### `http/middleware/requestlog`

**Purpose:** HTTP middleware that gives every request its own logger and request ID, and logs each completed request with OpenTelemetry HTTP semantic-convention attributes.

**How it works**

1. **Request ID:** An incoming `X-Request-ID` is honoured only when the request's original TCP peer is in `TrustedProxies` (your ingress) and the value is printable, whitespace-free ASCII of at most 128 characters. Otherwise a UUIDv4 is generated, so clients can't choose or collide IDs. The ID is stored in the context (`RequestIDFromContext(ctx) (string, bool)`) and optionally echoed back (`WriteRequestIDHeader`).
2. **Request logger:** It creates a logger from `BaseHandler` (or the default handler) with `request.id` attached, and stores it in the context, readable via `slogctx`.
3. **Completed-request log:** When the handler returns, it logs `"HTTP request completed"` with `http.request.method`, `url.path`, `url.scheme`, `server.address`/`port`, `client.address`/`port`, `network.peer.*`, `network.protocol.*`, `user_agent.original`, `http.request.body.size`, `http.response.status_code`, `http.response.body.size` and `http.server.request.duration`. The level is `ERROR` for 5xx, `WARN` for 4xx and `INFO` otherwise.
4. **Panics:** If the handler panics, the request is still logged (at `ERROR`, with status `500` unless a status was already written, and `error.type=panic`) and the panic continues to an outer `recoverer`. `http.ErrAbortHandler` is logged with `error.type=aborted` at the level of the status written.
5. **Client address, host, and scheme:** Logged strictly from the already-resolved request (`r.RemoteAddr`, `r.URL.Host`/`r.Host`, `r.URL.Scheme`/`r.TLS`) alongside the original immediate peer (`proxy.PeerAddr(r)`). `requestlog` never parses `Forwarded` or `X-Forwarded-*` headers itself: mount `http/middleware/proxy` (`ForwardedHeadersFromTrusted` or `RealIPFromTrusted`) earlier in the chain when running behind reverse proxies.
6. The response recorder implements `Unwrap()`, so `http.ResponseController` (flush, hijack, deadlines) still works, and `ReadFrom`, so `io.Copy`/`http.ServeContent` keep using sendfile.

**Options** (zero value = safe production defaults)

| Field | Default | Purpose |
|---|---|---|
| `BaseHandler` | `slog.Default().Handler()` | Handler to log through |
| `TrustedProxies` | none | Peers whose `X-Request-ID` is honoured; with none, IDs are always generated |
| `AddTrace` | `false` | Pin `trace_id`/`span_id` at request start (see below) |
| `DisableRequestLogging` | `false` | Keep the context logger but skip the completion log |
| `Skip` | `nil` | Skip the completion log for matching requests |
| `IncludeQuery` | `false` | Log `url.query` |
| `IncludeHeaders` | none | Allowlist of headers to log as `http.request.header.<name>` |
| `ExcludeHeaders` | none | Extra headers that must never be logged |
| `WriteRequestIDHeader` | `false` | Echo `X-Request-ID` in the response |

```go
import (
	"net/http"

	"github.com/dustedcodes/go-pkg/http/middleware/requestlog"
	"github.com/dustedcodes/go-pkg/logging/handler/logfmt"
	"github.com/dustedcodes/go-pkg/logging/slogctx"
)

mw := requestlog.Middleware(requestlog.Options{
	BaseHandler:          logfmt.NewHandler(logfmt.Options{ServiceName: "orders-api"}),
	TrustedProxies:       trusted, // e.g. from env.Prefixes("TRUSTED_PROXIES", nil)
	IncludeHeaders:       []string{"X-Tenant-ID"},
	WriteRequestIDHeader: true,
	Skip:                 func(r *http.Request) bool { return r.URL.Path == "/ping" },
})

handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	slogctx.Info(r.Context(), "loading order") // carries request.id automatically
	if id, ok := requestlog.RequestIDFromContext(r.Context()); ok {
		w.Header().Set("X-Debug-Request-ID", id)
	}
}))
```

**Be aware**

- `Authorization`, `Cookie`, `Set-Cookie`, `Proxy-Authorization`, `X-API-Key` and `X-Auth-Token` are **never** logged, even if you list them in `IncludeHeaders`.
- Query strings often contain tokens and e-mail addresses. Only enable `IncludeQuery` if you know they're clean.
- `url.path` is always logged. If paths carry secrets (e.g. `/reset/<token>`), redact them with a `ReplaceAttr` on the base handler or exclude those routes with `Skip`.
- **Leave `AddTrace` off when using `logfmt.Handler`.** That handler already reads the *current* span from each log call's context. `AddTrace` would freeze the request's first span ID onto every log line and break correlation with child spans.
- **Place `http/middleware/proxy` before `requestlog`** in your middleware chain so `client.address`, `url.scheme`, and `server.address` reflect the resolved client values while `network.peer.address` still logs the proxy's TCP peer IP. `TrustedProxies` is checked against the original peer either way.
- Put `recoverer` **outside** `requestlog`, so panicking requests are logged here and answered there.

---

## logging

### `logging/handler/logfmt`

**Purpose:** A `log/slog` handler that writes clean `logfmt` for Kubernetes pods whose logs are collected by an OpenTelemetry Collector (e.g. into ClickHouse), with a colourised compact mode for local development.

**How it works**

- Wraps the standard library's `slog.TextHandler`. Output goes to `os.Stdout` by default, at `INFO` level, with **UTC `RFC3339Nano`** timestamps.
- **Trace correlation:** If the context passed to `InfoContext`/`ErrorContext`/… has an OpenTelemetry span, `trace_id` and `span_id` are added automatically at the top level, even inside `WithGroup`, and never duplicated. Turn this off with `DisableTrace`.
- `ServiceName`/`ServiceVersion` add static `service.name`/`service.version` attributes.
- `Color: true` switches to compact, ANSI-coloured output. Control characters in values are escaped so log lines can't be forged.
- `ParseLevel` accepts `DEBUG`, `INFO`, `WARN`/`WARNING`, `ERROR`, offsets like `INFO+2`, and integers, all case-insensitive.
- A nil or zero-value `Handler` (e.g. `&logfmt.Handler{}` instead of `NewHandler`) doesn't panic and doesn't log anything: `Enabled` returns `false`, `Handle` returns `ErrUninitialized`, and `WithAttrs`/`WithGroup` return the handler unchanged.
- Sentinels: `ErrEmptyLevel`, `ErrInvalidLevel`, `ErrUninitialized`, `ErrWrite` (formatting or writing a record failed; wraps the writer's error).

```go
import "github.com/dustedcodes/go-pkg/logging/handler/logfmt"

logger := logfmt.NewLogger(logfmt.Options{
	Level:          logfmt.ParseLevelOrDefault(os.Getenv("LOG_LEVEL"), slog.LevelInfo),
	ServiceName:    "orders-api",
	ServiceVersion: version,
	Color:          os.Getenv("ENV") == "dev",
})
slog.SetDefault(logger)

slog.InfoContext(ctx, "order placed", "order.id", id)
// time=2026-12-09T10:15:30.123456789Z level=INFO msg="order placed" service.name=orders-api ... trace_id=4bf9... span_id=00f0... order.id=42
```

**Be aware**

- Always use the `...Context(ctx, ...)` logging methods (or `slogctx`) and pass the request context. Without the context, there's no trace correlation.
- Leave `Color` off in production; collectors expect plain logfmt.
- In `Color` mode, attributes are formatted under a handler-wide lock, so a `ReplaceAttr` function or an attribute's `LogValue` method must not log through the same handler: it would deadlock.
- An explicit top-level `trace_id`/`span_id` (on the record, via `With`, or inside an inline `slog.Group("", …)`) replaces the automatic one. The same keys inside a named group (`req.trace_id`) don't, and the automatic ones are still added at the top level.
- Automatic trace IDs on a logger with active groups cost extra (the group chain is rebuilt per record, ~2× time and ~20 allocations in `BenchmarkHandle/grouped_with_trace`). Prefer adding groups per record (`slog.Group(...)`) over `WithGroup` on hot paths.
- `Options` is passed by value; `NewHandler(logfmt.Options{})` gives the production defaults.

---

### `logging/slogctx`

**Purpose:** Carry a `*slog.Logger` in `context.Context` and log through it.

**How it works:** The logger is stored under a private context key. `FromContext` returns `slog.Default()` if the context is nil, has no logger, or holds a nil logger, so it never returns nil. The `Debug`/`Info`/`Warn`/`Error`/`Log`/`LogAttrs` helpers pass `ctx` on to the handler, which keeps trace correlation working.

| Function | Description |
|---|---|
| `WithLogger(ctx, logger)` | Store a logger (nil `ctx` → `Background`, nil logger → reset to default) |
| `FromContext(ctx)` | Retrieve the logger, never nil |
| `With(ctx, args...)` / `WithAttrs(ctx, attrs...)` | Derive a context whose logger has extra attributes |
| `WithGroup(ctx, name)` | Derive a context whose logger starts a group (empty name = no-op) |
| `Debug`, `Info`, `Warn`, `Error` | Log at that level via the context's logger |
| `Log(ctx, level, msg, args...)` / `LogAttrs(ctx, level, msg, attrs...)` | Log at any level (including custom levels) via the context's logger |

```go
import "github.com/dustedcodes/go-pkg/logging/slogctx"

func (s *Service) PlaceOrder(ctx context.Context, userID string) error {
	ctx = slogctx.With(ctx, "user.id", userID) // every log below includes user.id
	slogctx.Info(ctx, "placing order")
	if err := s.repo.Save(ctx); err != nil {
		slogctx.Error(ctx, "save failed", slog.Any("error", err))
		return err
	}
	return nil
}
```

---

## security

### `security/aescrypt`

**Purpose:** Authenticated **AES-GCM** (AEAD) encryption and decryption.

**How it works**

- Built on the standard library's `cipher.NewGCMWithRandomNonce`: a random 12-byte nonce is generated for each encryption and prepended to the output (`nonce || ciphertext || tag`, so the output is always `len(plain) + 28` bytes). This construction is approved in FIPS 140-only mode (`GODEBUG=fips140=only`). Optional *additional data* (AAD) is authenticated but not encrypted, which lets you bind a ciphertext to a context such as a user ID or purpose. `NewGCM` builds the cipher once; the `*GCM` is safe for concurrent use.
- Keys must be 16, 24 or 32 bytes (AES-128/192/256).

**API**

| | |
|---|---|
| `NewGCM(key) (*GCM, error)` → `Encrypt(plain, ad)`, `Decrypt(ct, ad)` | Reusable cipher (preferred) |
| `EncryptGCM(key, plain, ad)`, `DecryptGCM(key, ct, ad)` | One-shot helpers |

Sentinels: `ErrInvalidKeyLength`, `ErrCiphertextTooShort`, `ErrDecryptionFailed`, `ErrUninitialized`, `ErrCipher` (unexpected internal failure setting up the cipher).

```go
import (
	"github.com/dustedcodes/go-pkg/security/aescrypt"
	"github.com/dustedcodes/go-pkg/security/rng"
)

key, _ := rng.Bytes(32) // store securely, e.g. in a secret manager
gcm, err := aescrypt.NewGCM(key)
if err != nil {
	return err
}

ad := []byte("user:42") // binds the ciphertext to this user
ct, err := gcm.Encrypt([]byte("4111-1111-1111-1111"), ad)
pt, err := gcm.Decrypt(ct, ad) // errors.Is(err, aescrypt.ErrDecryptionFailed) if tampered or wrong ad
```

**Be aware**

- Random 96-bit nonces are safe for about 2³² messages per key. Rotate keys well before that on very high-volume systems.
- Decryption errors are deliberately generic, so they don't reveal anything useful to an attacker.

---

### `security/digest`

**Purpose:** Deterministic SHA-256 fingerprints of an ordered list of strings, for cache keys, content hashes and HTTP entity tags (`http/conditional.ETagFromFields` uses it).

**How it works:** `Fields(fields...)` frames every field as `<byte length>:<bytes>` (a netstring without the trailing comma), hashes the whole encoding with SHA-256 and returns lowercase hex. The framing is prefix-free, so distinct field lists never share an encoding.

| Function | Output |
|---|---|
| `Fields(fields...)` | 64-character lowercase hex SHA-256 of the length-prefixed fields (`Fields()` is the SHA-256 of empty input) |

```go
import "github.com/dustedcodes/go-pkg/security/digest"

cacheKey := digest.Fields(userID, locale, templateVersion)

// The common mistake this prevents: joining before hashing collides.
// sha256(strings.Join([]string{"ab", "c"}, "")) == sha256(strings.Join([]string{"a", "bc"}, ""))
collides := digest.Fields("ab", "c") == digest.Fields("a", "bc") // false
```

**Be aware:**

- A digest is **not a MAC**: anyone who knows the fields can compute it. Use `security/sig` when a fingerprint must prove who produced it, for example in a signed URL or a tamper-evident cookie.
- The encoding is a stable format, pinned by known-answer tests. Digests you store or send (database keys, ETags) stay valid across releases of this library.
- Field order matters: `Fields("a", "b") != Fields("b", "a")`. Sort fields first if their order is not meaningful.

---

### `security/passwd`

**Purpose:** Password hashing, verification and password-policy checks.

**How it works**

- **Hashing:** **Argon2id** with a random 32-byte salt. The default is 64 MiB memory, 3 iterations, 2 threads and a 32-byte key. Hashes are stored in the standard **PHC string format**, the same format the Argon2 reference implementation, libsodium and most other languages' Argon2 libraries produce and accept:

  ```
  $argon2id$v=19$m=65536,t=3,p=2$<base64 salt>$<base64 hash>
  ```

  Because the parameters live inside the hash, you can raise costs later without invalidating existing hashes.
- **Verification:** Parses the stored string, re-derives the hash with *its* parameters and compares in constant time. A stored hash is untrusted input: it is limited to 512 bytes before parsing, must be in canonical form (no leading zeros, padding or line breaks), its salt must be 8–64 bytes, and its Argon2 parameters are bounds-checked (memory 1 MiB–1 GiB, time/threads 1–64, key length 16–256), so a tampered row in your database can't make the server allocate gigabytes or spin for minutes.
- **One `Hasher`, one set of parameters:** A `Hasher` both hashes and verifies with the same `Argon2Params`, so the parameters it hashes with are always the ones `Verify` measures `needsUpgrade` against. A zero-value `Hasher{}`, like the package-level `Hash` and `Verify`, uses `DefaultArgon2Params()`.
- **Result:** `Verify` returns `(needsUpgrade bool, err error)`, following the `bcrypt.CompareHashAndPassword` idiom: a `nil` error means the password matched, anything else is a failed login. The error tells you why: `ErrMismatch` (wrong password), `ErrInvalidHash` (stored hash is malformed or out of bounds), `ErrEmptyPassword`, `ErrPasswordExceedsMaxBytes` or `ErrUninitialized` (nil `*Hasher`). Errors never contain the password or the stored hash.
- **`needsUpgrade`:** `true` only when the password matched but the stored hash uses different Argon2id parameters than the `Hasher`'s. That's your cue to re-hash.
- **Policy:** A `CheckFunc` is `func(password string) error`, returning `nil` when the rule is satisfied. `Policy(checks...)` combines checks into a `CheckFunc` that runs every check and returns `nil` or all violations joined with `errors.Join`; policies can be nested. Each built-in violation wraps a sentinel (`ErrTooShort`, `ErrTooLong`, `ErrTooFewUppercase`, `ErrTooFewLowercase`, `ErrTooFewDigits`, `ErrTooFewSpecialChars`) for `errors.Is`, and its `Error()` text is a message fit to show the user. `Violations(err)` splits the result back into the individual violations. Lengths are counted in **runes**, not bytes.
- **Default policy:** Following NIST SP 800-63B, `DefaultPolicy()` only enforces a length of 8 to 1024 runes. It doesn't require character classes, which push users towards predictable passwords like `Password1!`. The composition checks remain available if you must enforce them.

**API**

| | |
|---|---|
| `Hash(pw) (string, error)`, `Verify(pw, hash) (needsUpgrade bool, err error)` | Package-level defaults |
| `NewHasher(Argon2Params) (*Hasher, error)` → `(*Hasher).Hash`, `(*Hasher).Verify` | Custom cost; `needsUpgrade` measured against the same params |
| `DefaultArgon2Params()`, `Argon2Params.Validate()` | Parameter helpers |
| `DefaultPolicy() CheckFunc` | 8 to 1024 runes |
| `Policy(...) CheckFunc`, `MinLengthCheck`, `MaxLengthCheck`, `UppercaseCheck`, `LowercaseCheck`, `DigitCheck`, `SpecialCharCheck` (each a `CheckFunc`) | Building blocks; any `func(string) error` is a valid custom check. `SpecialCharCheck` counts any Unicode punctuation, symbol or space |
| `Violations(err) []error` | The individual violations inside a policy error |

Sentinels: `ErrEmptyPassword`, `ErrPasswordExceedsMaxBytes` (password longer than `MaxPasswordBytes`, 4096 bytes, in `Hash` or `Verify`), `ErrUninitialized`, `ErrInvalidParams` (from `Argon2Params.Validate` and `NewHasher`), `ErrMismatch` and `ErrInvalidHash` (from `Verify`), and the policy sentinels listed above.

```go
import "github.com/dustedcodes/go-pkg/security/passwd"

// Registration
policy := passwd.Policy(
	passwd.MinLengthCheck(12),
	passwd.MaxLengthCheck(128), // bounds hashing cost on public endpoints
)
if err := policy(pw); err != nil {
	for _, v := range passwd.Violations(err) {
		form.AddError("password", v.Error()) // user-facing message
	}
	return err
}
hash, err := passwd.Hash(pw)

// Login
needsUpgrade, err := passwd.Verify(pw, user.PasswordHash)
if err != nil {
	if errors.Is(err, passwd.ErrInvalidHash) {
		slog.ErrorContext(ctx, "corrupt password hash", "user.id", user.ID)
	}
	return ErrInvalidCredentials // same response for every failure
}
if needsUpgrade {
	if newHash, err := passwd.Hash(pw); err == nil {
		_ = repo.UpdatePasswordHash(ctx, user.ID, newHash)
	}
}
```

With custom parameters, use the same `Hasher` for both:

```go
hasher, err := passwd.NewHasher(passwd.Argon2Params{MemoryKiB: 128 * 1024, Time: 3, Threads: 4, KeyLen: 32})
if err != nil {
	return err
}
hash, err := hasher.Hash(pw)
needsUpgrade, err := hasher.Verify(pw, hash)
```

**Be aware**

- **Each hash costs 64 MiB of RAM and noticeable CPU time.** Rate-limit login and registration endpoints, and set container memory limits with concurrent logins in mind.
- **Don't reveal which usernames exist through timing.** If your login handler returns immediately for an unknown username but runs Argon2id for a known one, the difference in response time tells an attacker which accounts exist. For unknown users, call `Verify` against a fixed dummy hash (create one with `Hash` at startup) and discard the result, so both paths cost the same.
- `Hash` and `Verify` reject passwords longer than `MaxPasswordBytes` (4096 bytes) with `ErrPasswordExceedsMaxBytes` before any hashing, so oversized input can't burn CPU. `DefaultPolicy()` caps length at 1024 runes, which always fits; add your own `MaxLengthCheck` (e.g. 128) to custom policies on public endpoints for friendlier error messages.
- `Hash("")` returns `ErrEmptyPassword`, and `Verify` always rejects empty passwords.
- **Treat every non-nil `Verify` error as a failed login** and return the same response for all of them. Distinguishing `ErrMismatch` from `ErrInvalidHash` is for your logs, not for the user.
- **Always handle `needsUpgrade`.** It's how hashes with older Argon2id parameters get migrated transparently when you raise cost settings, without forcing password resets.
- Passwords are hashed as the exact bytes given, with no Unicode normalization. If users may type the same non-ASCII password on systems that encode accents differently (composed vs decomposed), normalize (e.g. NFC) before calling `Hash` and `Verify`.

---

### `security/rng`

**Purpose:** Convenience helpers over `crypto/rand` for secrets, IDs and nonces.

| Function | Output |
|---|---|
| `Bytes(n)` | `n` random bytes (error if `n < 0`) |
| `Hex(n)` | `n` random bytes as lowercase hex (`2n` characters) |
| `Base64URL(n)` | `n` random bytes as unpadded URL-safe base64 |
| `IntN(n)` | Uniform integer in `[0, n)` (error if `n <= 0`), with no modulo bias |

Sentinels: `ErrInvalidLength` (negative `n` for `Bytes`/`Hex`/`Base64URL`) and `ErrInvalidBound` (`n <= 0` for `IntN`). These are the only errors: the functions never fail for valid arguments.

```go
import "github.com/dustedcodes/go-pkg/security/rng"

sessionID, err := rng.Base64URL(32) // 256 bits, safe in URLs and cookies
csrf, err := rng.Hex(16)
idx, err := rng.IntN(len(choices))
```

**Be aware:**

- Since Go 1.24, `crypto/rand` never returns an error. If the operating system's random source fails, the program **crashes irrecoverably** rather than continuing with weak randomness, so there is no random-source error to handle.
- If you just need an opaque secure token and don't care about its length or alphabet, the standard library's `crypto/rand.Text()` (26 base32 characters, 128 bits) is enough.
- The length argument is in **bytes of entropy**, not output characters. Use at least 16 bytes (128 bits) for anything security-sensitive.

---

### `security/sig`

**Purpose:** Sign and verify messages with HMAC, e.g. webhook signatures, signed cookies or Encrypt-then-MAC.

**How it works:** `New(alg, key)` checks the hash function and key **once at startup** and copies the key. `alg` is a `crypto.Hash` and must be one of `crypto.SHA256`, `SHA384`, `SHA512`, `SHA512_256`, `SHA3_256`, `SHA3_384` or `SHA3_512`; MD5, SHA-1 and anything else are rejected with `ErrUnsupportedHash`. Keys must be at least `MinKeyLength` (16) bytes, which also satisfies the 112-bit minimum FIPS 140-only mode enforces for HMAC keys. A `*Signer` is safe for concurrent use. Verification uses `hmac.Equal` (constant time). On a nil or zero-value `Signer`, signing returns `ErrUninitialized` and `Verify`/`VerifyHex` return `false`; nothing panics.

| | |
|---|---|
| `New(alg crypto.Hash, key) (*Signer, error)` | The only constructor |
| `Sign(msg) ([]byte, error)`, `SignHex(msg) (string, error)` | Compute the MAC |
| `SignReader(r) ([]byte, error)` | Stream a large body into the MAC |
| `Verify(msg, sig) bool`, `VerifyHex(msg, hexSig) bool` | Constant-time check (hex in either case) |
| `VerifyReader(r, sig) (bool, error)` | Constant-time check of a streamed body; the error is only for read failures |

Sentinels: `ErrUnsupportedHash`, `ErrKeyTooShort`, `ErrNilReader`, `ErrRead` (reading in `SignReader`/`VerifyReader` failed), `ErrUninitialized`.

```go
import (
	"crypto"

	"github.com/dustedcodes/go-pkg/security/sig"
)

signer, err := sig.New(crypto.SHA256, webhookSecret)
if err != nil {
	log.Fatal(err)
}

// Verifying an incoming webhook
body, _ := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
if !signer.VerifyHex(body, r.Header.Get("X-Signature")) {
	http.Error(w, "bad signature", http.StatusUnauthorized)
	return
}

// Signing with SHA-512
s512, err := sig.New(crypto.SHA512, key)
```

**Be aware**

- HMAC proves integrity and authenticity, but it doesn't stop **replay**. Include a timestamp or nonce in the signed message and check it.
- Strip any scheme prefix a provider adds (e.g. GitHub's `sha256=`) before calling `VerifyHex`.
- HMAC-SHA1 isn't supported. It is still a secure MAC, but if a provider requires it, use `crypto/hmac` directly for that one integration.
- **Never compare MACs with `bytes.Equal` or `==`**; use `Verify`, `VerifyHex` or `VerifyReader`, which compare in constant time.

---

### `security/token`

**Purpose:** Opaque, encrypted, authenticated, expiring tokens: password-reset links, e-mail verification, magic-login links, short-lived session payloads. Comparable to a JWE, but much simpler and with fewer ways to misconfigure.

**How it works**

- **Wire format:**

  ```
  v1.<keyID>.<base64url( nonce || AES-GCM( expiry || data ) || tag )>
  ```

  `expiry` is 12 bytes: the expiry time's Unix seconds (8 bytes) and nanoseconds (4 bytes), both big-endian. `data` follows as raw bytes, so there is no double encoding.

  The payload and expiry are **encrypted**, so clients can't read them, and **authenticated**, so they can't be changed.
- **Kind binding:** The AAD is `"v1.<keyID>.<kind>"`. A token issued as `"password-reset"` won't validate as `"email-verify"`, even with the same key.
- **Key rotation:** The generator encrypts with one key ID. The validator holds a key ring (`map[keyID]key`) and picks the key using the ID in the token. To rotate, add the new key to every validator, switch the generator to it, and remove the old key once its tokens have expired. No downtime is needed.
- **Strict parsing:** Base64 decoding is strict (`RawURLEncoding.Strict()`), CR/LF is rejected, and `.` isn't allowed in `kind` or key IDs. Key IDs must match `[A-Za-z0-9_-]+`.
- **Length limit:** Tokens are at most `MaxLength` (4096) bytes. `Validate` rejects longer input before decoding anything, and `Generate` returns `ErrTooLong` instead of issuing a token that wouldn't validate (or fit in a URL or cookie). That leaves about 3 KiB for `data` (3027 bytes with a two-character key ID, slightly less with longer ones).

**API**

| | |
|---|---|
| `NewGenerator(keyID, key) (*Generator, error)` | `key` is 16/24/32 bytes |
| `(*Generator).Generate(kind, data, ttl) (string, error)` | `ttl > 0` |
| `NewValidator(keys map[string][]byte) (*Validator, error)` | Key ring keyed by URL-safe key ID |
| `(*Validator).Validate(kind, tok) (*Validated, error)` | Returns `Data`, `ExpiresAt` (UTC), `KeyID` |

Sentinels:
- **Validation:** `ErrExpired` (an authentic token past its expiry; it does **not** wrap `ErrInvalid`, so check it first as in the example below), `ErrInvalid`, `ErrUnknownKeyID`, `ErrInvalidKind`, `ErrUninitialized`, `ErrTooLong` (wrapped together with `ErrInvalid`).
- **Generation:** `ErrInvalidKind`, `ErrInvalidTTL`, `ErrTooLong`, `ErrGenerate`, `ErrUninitialized`.
- **Construction:** `ErrInvalidKeyID`, `ErrInvalidKey` (also wraps the `aescrypt` error), `ErrNoKeys`.

```go
import "github.com/dustedcodes/go-pkg/security/token"

gen, err := token.NewGenerator("2026-12", currentKey)
if err != nil {
	log.Fatal(err)
}
val, err := token.NewValidator(map[string][]byte{
	"2026-06": previousKey, // still accepted until outstanding tokens expire
	"2026-12": currentKey,
})
if err != nil {
	log.Fatal(err)
}

// Issue
tok, err := gen.Generate("password-reset", []byte(user.ID), 30*time.Minute)
link := "https://example.com/reset?t=" + url.QueryEscape(tok)

// Redeem
vt, err := val.Validate("password-reset", r.URL.Query().Get("t"))
switch {
case errors.Is(err, token.ErrExpired):
	http.Error(w, "link expired", http.StatusGone)
	return
case err != nil:
	http.Error(w, "invalid link", http.StatusBadRequest)
	return
}
userID := string(vt.Data)
```

**Be aware**

- A token is valid up to and including its expiry instant and expired from the next nanosecond. There's no clock-skew tolerance, so keep server clocks in sync (NTP) when generating and validating on different machines.
- Tokens are **stateless**: there's no built-in revocation or one-time-use. For password resets and similar flows, record that a token has been used, or bind it to state that changes on use (e.g. include the current password-hash version in `data`).
- Use a **distinct `kind`** per purpose. It's what stops a token issued for one flow from being accepted by another.
- Key IDs are visible in the token. Don't put anything sensitive in them.
- Keep `data` small (an ID, not a document). Store large payloads server-side and put a reference in the token.

---

## Putting it together: a production HTTP server

A realistic wiring of the packages above, with comments on **why** the order matters.

```go
package main

import (
	"context"
	"embed"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"time"

	"github.com/dustedcodes/go-pkg/config/dotenv"
	"github.com/dustedcodes/go-pkg/config/env"
	"github.com/dustedcodes/go-pkg/http/middleware/assets"
	"github.com/dustedcodes/go-pkg/http/middleware/chain"
	"github.com/dustedcodes/go-pkg/http/middleware/firewall"
	"github.com/dustedcodes/go-pkg/http/middleware/headers"
	"github.com/dustedcodes/go-pkg/http/middleware/healthz"
	"github.com/dustedcodes/go-pkg/http/middleware/proxy"
	"github.com/dustedcodes/go-pkg/http/middleware/recoverer"
	"github.com/dustedcodes/go-pkg/http/middleware/redirect"
	"github.com/dustedcodes/go-pkg/http/middleware/requestlog"
	"github.com/dustedcodes/go-pkg/logging/handler/logfmt"
	"github.com/dustedcodes/go-pkg/logging/slogctx"
)

//go:embed public
var publicFS embed.FS

func main() {
	if err := run(); err != nil {
		slog.Error("fatal", slog.Any("error", err))
		os.Exit(1)
	}
}

func run() error {
	if err := dotenv.LoadOptional(".env"); err != nil {
		return err
	}

	isProd := env.String("ENV", "dev") == "prod"
	port := env.String("PORT", "8080")
	trusted, err := env.Prefixes("TRUSTED_PROXIES", nil) // empty ⇒ forwarding headers ignored
	if err != nil {
		return err
	}
	hosts := env.Strings("PUBLIC_HOSTS", ",", []string{"localhost:" + port})

	logHandler := logfmt.NewHandler(logfmt.Options{
		Level:       logfmt.ParseLevelOrDefault(os.Getenv("LOG_LEVEL"), slog.LevelInfo),
		ServiceName: "my-service",
		Color:       !isProd,
	})
	slog.SetDefault(slog.New(logHandler))

	public, err := fs.Sub(publicFS, "public")
	if err != nil {
		return err
	}
	staticAssets, err := assets.New(public, assets.Options{
		CacheControl: "public, max-age=3600", // bundles are always immutable
	})
	if err != nil {
		return err
	}

	allowHosts, err := firewall.AllowHosts(hosts, nil)
	if err != nil {
		return err
	}

	var forceHTTPS chain.Middleware // nil outside production; Compose skips it
	if isProd {
		if forceHTTPS, err = redirect.ForceHTTPSFromTrusted(trusted, hosts...); err != nil {
			return err
		}
	}

	logOpts := requestlog.Options{
		BaseHandler:          logHandler,
		TrustedProxies:       trusted, // honour X-Request-ID from the ingress only
		WriteRequestIDHeader: true,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		slogctx.Info(r.Context(), "rendering home")
		_, _ = w.Write([]byte("hello"))
	})

	handler := chain.Compose(
		recoverer.HandlePanics(nil), // 1. catch everything below
		healthz.LivenessProbe,       // 2. probes before host/HTTPS checks
		healthz.Probe("/ready", func(context.Context) error { return nil }),
		proxy.StripHeaders("Forwarded", "X-Forwarded-Host"),               // 3. drop headers your proxy passes through
		proxy.ForwardedHeadersFromTrusted(trusted, 1),                     // 4. resolve client IP/scheme
		requestlog.Middleware(logOpts),                                    // 5. log with the real client IP
		allowHosts,                                                        // 6. reject unknown Host headers
		forceHTTPS,                                                        // 7. HTTP → HTTPS
		headers.Security(headers.Options{HSTSMaxAge: headers.HSTSOneDay}), // 8. security headers
		firewall.LimitRequestBody(1<<20),                                  // 9. cap request bodies at 1 MiB
		staticAssets.Handler,                                              // 10. serve CSS/JS/static files
	)(mux)

	srv := &http.Server{
		Addr:              ":" + port,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
	}
	return srv.ListenAndServe()
}
```

### Checklist before going to production

- [ ] `TRUSTED_PROXIES` contains **only** your load balancer / ingress CIDRs, and `proxy.StripHeaders` drops every forwarding header your proxies pass through without overwriting (check your proxy's documentation; often `Forwarded` and `X-Forwarded-Host`).
- [ ] `firewall.AllowHosts` and `redirect.*` host lists match your real domains. Remember that both fail closed.
- [ ] HSTS starts short and is increased gradually; `includeSubDomains` only once every subdomain serves HTTPS.
- [ ] `assets.Options.DevMode` and `htmlview.Options.HotReload` are `false`.
- [ ] Login and registration endpoints are rate-limited (Argon2id costs 64 MiB per hash) and use `passwd.MaxLengthCheck`.
- [ ] Only a `nil` error from `passwd.Verify` counts as a successful login, `needsUpgrade` is acted on, and unknown usernames are verified against a dummy hash.
- [ ] Token, encryption and HMAC keys come from a secret store, are 32 bytes from `rng.Bytes`, and you have a rotation plan (token key IDs).
- [ ] `requestlog` `IncludeQuery` / `IncludeHeaders` don't expose secrets or personal data, and `TrustedProxies` lists only your ingress.
- [ ] `logfmt` `Color` is off in production.

---

## Reporting security issues

See [SECURITY.md](SECURITY.md). Please report vulnerabilities privately; don't open a public issue.
