package xmlenc

import (
	"encoding/xml"
	"testing"
)

type doc struct {
	XMLName xml.Name `xml:"doc"`
	Item    string   `xml:"item"`
}

func TestMarshal(t *testing.T) {
	v := doc{Item: "a<b"}
	tests := []struct {
		name           string
		indent, header bool
		want           string
	}{
		{"compact", false, false, `<doc><item>a&lt;b</item></doc>`},
		{"header", false, true, xml.Header + `<doc><item>a&lt;b</item></doc>`},
		{"indent", true, false, "<doc>\n  <item>a&lt;b</item>\n</doc>"},
		{"indent and header", true, true, xml.Header + "<doc>\n  <item>a&lt;b</item>\n</doc>"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Marshal(v, tt.indent, tt.header)
			if err != nil {
				t.Fatalf("Marshal: %v", err)
			}
			if string(got) != tt.want {
				t.Errorf("got:\n%s\nwant:\n%s", got, tt.want)
			}
		})
	}
}

func TestMarshalMatchesStandardLibrary(t *testing.T) {
	v := doc{Item: "x"}
	compact, err := xml.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	indented, err := xml.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := Marshal(v, false, false); string(got) != string(compact) {
		t.Errorf("compact = %q, want %q", got, compact)
	}
	if got, _ := Marshal(v, true, false); string(got) != string(indented) {
		t.Errorf("indented = %q, want %q", got, indented)
	}
}

func TestMarshalError(t *testing.T) {
	if _, err := Marshal(make(chan int), false, true); err == nil {
		t.Fatal("Marshal(chan) returned nil error")
	}
}
