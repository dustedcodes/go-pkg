package assert

import (
	"errors"
	"fmt"
	"testing"
)

type spyTB struct {
	testing.TB
	helpers int
	errors  int
	fatals  int
}

func (s *spyTB) Helper()                   { s.helpers++ }
func (s *spyTB) Errorf(_ string, _ ...any) { s.errors++ }
func (s *spyTB) Fatalf(_ string, _ ...any) { s.fatals++ }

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

func TestAssertionsFailurePaths(t *testing.T) {
	spy := &spyTB{TB: t}

	Equal(spy, 1, 2)
	NotEqual(spy, 1, 1)
	True(spy, false)
	False(spy, true)
	Error(spy, nil)
	ErrorIs(spy, errors.New("other"), errors.New("target"))
	SliceEqual(spy, []int{1, 2}, []int{1, 3})

	if spy.errors != 7 {
		t.Errorf("spy.errors = %d, want 7", spy.errors)
	}
	if spy.fatals != 0 {
		t.Errorf("spy.fatals = %d, want 0", spy.fatals)
	}

	NoError(spy, errors.New("boom"))
	if spy.fatals != 1 {
		t.Errorf("spy.fatals after NoError = %d, want 1", spy.fatals)
	}
	if spy.helpers != 8 {
		t.Errorf("spy.helpers = %d, want 8", spy.helpers)
	}
}

func BenchmarkEqualAcceptsTB(b *testing.B) {
	for b.Loop() {
		Equal(b, 1, 1)
	}
}
