package rss

import (
	"encoding/xml"
	"fmt"
	"strings"
	"time"
)

// Date is a timestamp written in the RFC 822 date format RSS 2.0 requires
// (TimeFormat, RFC 1123Z), in the time's own location: call UTC or In on the
// time.Time to choose the zone. A zero Date is omitted from the XML.
type Date struct {
	time.Time
}

// MarshalXML implements xml.Marshaler. It writes d in TimeFormat and writes
// nothing at all when d is zero.
func (d Date) MarshalXML(e *xml.Encoder, start xml.StartElement) error {
	if d.IsZero() {
		return nil
	}
	return e.EncodeElement(d.Format(TimeFormat), start)
}

// UnmarshalXML implements xml.Unmarshaler. It accepts TimeFormat and RFC 1123
// dates with a zone name such as "GMT"; an empty element gives a zero Date.
// Other values return an error wrapping ErrInvalid.
func (d *Date) UnmarshalXML(dec *xml.Decoder, start xml.StartElement) error {
	var s string
	if err := dec.DecodeElement(&s, &start); err != nil {
		return err
	}
	s = strings.TrimSpace(s)
	if s == "" {
		d.Time = time.Time{}
		return nil
	}
	for _, layout := range []string{TimeFormat, time.RFC1123} {
		if t, err := time.Parse(layout, s); err == nil {
			d.Time = t
			return nil
		}
	}
	return fmt.Errorf("%w: %s is not an RFC 822 date", ErrInvalid, start.Name.Local)
}
