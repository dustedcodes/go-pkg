package assert

import (
	"errors"
	"fmt"
	"testing"
)

func TestAssertions(t *testing.T) {
	Equal(t, 42, 42)
	Equal(t, "abc", "abc")
	NotEqual(t, 1, 2)
	True(t, true)
	False(t, false)
	NoError(t, nil)
	sentinel := errors.New("boom")
	err := fmt.Errorf("wrapped: %w", sentinel)
	Error(t, err)
	ErrorIs(t, err, sentinel)
	SliceEqual(t, []int{1, 2, 3}, []int{1, 2, 3})
}

func BenchmarkEqualAcceptsTB(b *testing.B) {
	for range b.N {
		Equal(b, 1, 1)
	}
}
