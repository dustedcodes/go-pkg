// Package slicesx provides small generic slice utility helpers.
package slicesx

import "slices"

// Prepend returns a new slice with vals inserted at the beginning of s.
func Prepend[T any](s []T, vals ...T) []T {
	out := make([]T, 0, len(vals)+len(s))
	out = append(out, vals...)
	return append(out, s...)
}

// ContainsOtherThan reports whether s contains at least one element not present in allowed.
func ContainsOtherThan[T comparable](s []T, allowed ...T) bool {
	for _, item := range s {
		if !slices.Contains(allowed, item) {
			return true
		}
	}
	return false
}
