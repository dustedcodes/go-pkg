package env

import (
	"testing"
	"time"
)

func TestGetters(t *testing.T) {
	if got := GetOrDefault("UNSET_TEST_KEY", "fallback"); got != "fallback" {
		t.Errorf("got %q, want fallback", got)
	}
	t.Setenv("TEST_STR_KEY", "value")
	if got := GetOrDefault("TEST_STR_KEY", "fallback"); got != "value" {
		t.Errorf("got %q, want value", got)
	}

	if got := GetBoolOrDefault("UNSET_BOOL_KEY", true); !got {
		t.Error("expected fallback true")
	}
	t.Setenv("TEST_BOOL_KEY", "false")
	if got := GetBoolOrDefault("TEST_BOOL_KEY", true); got {
		t.Error("expected false")
	}

	if got := GetIntOrDefault("UNSET_INT_KEY", 42); got != 42 {
		t.Errorf("got %d, want 42", got)
	}
	t.Setenv("TEST_INT_KEY", "99")
	if got := GetIntOrDefault("TEST_INT_KEY", 42); got != 99 {
		t.Errorf("got %d, want 99", got)
	}

	if got := GetDurationOrDefault("UNSET_DUR_KEY", 5*time.Second); got != 5*time.Second {
		t.Errorf("got %v, want 5s", got)
	}
	t.Setenv("TEST_DUR_KEY", "2m")
	if got := GetDurationOrDefault("TEST_DUR_KEY", 5*time.Second); got != 2*time.Minute {
		t.Errorf("got %v, want 2m", got)
	}
}
