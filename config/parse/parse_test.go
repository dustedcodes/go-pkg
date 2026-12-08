package parse

import (
	"testing"
	"time"
)

func TestParseHelpers(t *testing.T) {
	if got := Bool(" true ", false); !got {
		t.Error("expected true")
	}
	if got := Bool("not-a-bool", true); !got {
		t.Error("expected default true")
	}

	if got := Int(" 123 ", 0); got != 123 {
		t.Errorf("got %d, want 123", got)
	}
	if got := Int("abc", 7); got != 7 {
		t.Errorf("got %d, want 7", got)
	}

	if got := Int64(" 9876543210 ", 0); got != 9876543210 {
		t.Errorf("got %d, want 9876543210", got)
	}
	if got := Float64(" 2.5 ", 0); got != 2.5 {
		t.Errorf("got %v, want 2.5", got)
	}
	for _, nonFinite := range []string{"NaN", "Inf", "-Inf", "+Inf"} {
		if got := Float64(nonFinite, 1.5); got != 1.5 {
			t.Errorf("Float64(%q) = %v, want fallback 1.5", nonFinite, got)
		}
	}

	if got := Duration(" 15s ", time.Second); got != 15*time.Second {
		t.Errorf("got %v, want 15s", got)
	}
	if got := Duration("bad", time.Minute); got != time.Minute {
		t.Errorf("got %v, want 1m", got)
	}
}
