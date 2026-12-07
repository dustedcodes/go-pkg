// Package assert provides lightweight test assertion helpers.
package assert

import "testing"

// Equal fails the test if expected and actual are not equal.
func Equal[T comparable](t *testing.T, expected, actual T) {
	t.Helper()
	if expected != actual {
		t.Errorf("Expected: %v, Actual: %v", expected, actual)
	}
}
