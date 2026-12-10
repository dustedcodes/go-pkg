package sitemap

import (
	"fmt"
	"math"
	"net/url"
	"time"
)

// maxLocLength is the protocol's limit: loc must be under 2048 characters.
const maxLocLength = 2047

// checker records the first protocol violation found while walking a sitemap.
type checker struct {
	err error
}

func (c *checker) failf(format string, args ...any) {
	if c.err == nil {
		c.err = fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, args...))
	}
}

// loc checks that s is an absolute http or https URL with a host.
func (c *checker) loc(path, s string) {
	if len(s) > maxLocLength {
		c.failf("%s must be shorter than 2048 characters", path)
		return
	}
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		c.failf("%s must be an absolute http or https URL", path)
	}
}

func (c *checker) lastMod(path string, t *time.Time) {
	if t != nil && t.IsZero() {
		c.failf("%s must not be the zero time", path)
	}
}

func (c *checker) changeFreq(path string, f ChangeFreq) {
	switch f {
	case "", ChangeFreqAlways, ChangeFreqHourly, ChangeFreqDaily, ChangeFreqWeekly,
		ChangeFreqMonthly, ChangeFreqYearly, ChangeFreqNever:
	default:
		c.failf("%s must be one of the ChangeFreq constants", path)
	}
}

// priority checks a value from 0.0 to 1.0 in steps of 0.1, which also keeps
// encoding/xml from writing it in exponent notation.
func (c *checker) priority(path string, p *float64) {
	if p == nil {
		return
	}
	if !(*p >= 0 && *p <= 1) || math.Round(*p*10)/10 != *p {
		c.failf("%s must be between 0.0 and 1.0 with one decimal place", path)
	}
}

func (u *URLSet) validate() error {
	var c checker
	for i, entry := range u.URLs {
		path := fmt.Sprintf("urls[%d]", i)
		if entry == nil {
			c.failf("%s is nil", path)
			continue
		}
		c.loc(path+".loc", entry.Loc)
		c.lastMod(path+".lastmod", entry.LastMod)
		c.changeFreq(path+".changefreq", entry.ChangeFreq)
		c.priority(path+".priority", entry.Priority)
	}
	return c.err
}

func (i *Index) validate() error {
	var c checker
	for n, entry := range i.Sitemaps {
		path := fmt.Sprintf("sitemaps[%d]", n)
		if entry == nil {
			c.failf("%s is nil", path)
			continue
		}
		c.loc(path+".loc", entry.Loc)
		c.lastMod(path+".lastmod", entry.LastMod)
	}
	return c.err
}
