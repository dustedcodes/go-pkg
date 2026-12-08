package slicesx

import (
	"testing"

	"github.com/dustedcodes/go-pkg/testing/assert"
)

func Test_ContainsOtherThan(t *testing.T) {
	testCases := []struct {
		Expected bool
		Array    []int
		MoreThan []int
	}{
		{Expected: true, Array: []int{1, 2, 3, 4}, MoreThan: []int{1, 2}},
		{Expected: true, Array: []int{1, 2, 3, 4}, MoreThan: []int{1, 4}},
		{Expected: true, Array: []int{1, 2, 3, 4}, MoreThan: []int{3}},
		{Expected: true, Array: []int{1, 2, 3, 4}, MoreThan: []int{1}},
		{Expected: false, Array: []int{1}, MoreThan: []int{1}},
		{Expected: false, Array: []int{1, 2, 3}, MoreThan: []int{1, 3, 2}},
	}

	for _, testCase := range testCases {
		actual := ContainsOtherThan(testCase.Array, testCase.MoreThan...)
		assert.Equal(t, testCase.Expected, actual)
	}
}

func Test_Prepend(t *testing.T) {
	orig := []int{3, 4}
	got := Prepend(orig, 1, 2)
	want := []int{1, 2, 3, 4}
	if len(got) != len(want) {
		t.Fatalf("Prepend len = %d, want %d", len(got), len(want))
	}
	for i := range want {
		assert.Equal(t, want[i], got[i])
	}
	assert.Equal(t, 3, orig[0])
}
