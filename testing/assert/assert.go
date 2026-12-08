// Package assert provides lightweight test assertion helpers.
package assert

import (
	"errors"
	"slices"
	"testing"
)

// Equal fails the test if expected and actual are not equal.
func Equal[T comparable](tb testing.TB, expected, actual T) {
	tb.Helper()
	if expected != actual {
		tb.Errorf("Expected: %#v, Actual: %#v", expected, actual)
	}
}

// NotEqual fails the test if unexpected and actual are equal.
func NotEqual[T comparable](tb testing.TB, unexpected, actual T) {
	tb.Helper()
	if unexpected == actual {
		tb.Errorf("Expected value not to equal %#v", actual)
	}
}

// True fails the test if condition is false.
func True(tb testing.TB, condition bool) {
	tb.Helper()
	if !condition {
		tb.Errorf("Expected condition to be true, got false")
	}
}

// False fails the test if condition is true.
func False(tb testing.TB, condition bool) {
	tb.Helper()
	if condition {
		tb.Errorf("Expected condition to be false, got true")
	}
}

// NoError fails the test immediately if err is non-nil.
func NoError(tb testing.TB, err error) {
	tb.Helper()
	if err != nil {
		tb.Fatalf("Unexpected error: %v", err)
	}
}

// Error fails the test if err is nil.
func Error(tb testing.TB, err error) {
	tb.Helper()
	if err == nil {
		tb.Errorf("Expected an error, got nil")
	}
}

// ErrorIs fails the test if err does not match target via errors.Is.
func ErrorIs(tb testing.TB, err, target error) {
	tb.Helper()
	if !errors.Is(err, target) {
		tb.Errorf("Expected error matching %v, got %v", target, err)
	}
}

// SliceEqual fails the test if expected and actual slices differ.
func SliceEqual[T comparable](tb testing.TB, expected, actual []T) {
	tb.Helper()
	if !slices.Equal(expected, actual) {
		tb.Errorf("Expected: %#v, Actual: %#v", expected, actual)
	}
}
