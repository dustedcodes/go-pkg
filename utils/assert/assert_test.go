package assert

import "testing"

func TestEqual(t *testing.T) {
	Equal(t, 42, 42)
	Equal(t, "abc", "abc")
}
