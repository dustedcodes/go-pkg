// Package slicesx provides small generic slice utility helpers.
package slicesx

import "slices"

// Prepend returns a new slice with vals inserted at the beginning of arr.
func Prepend[T any](arr []T, vals ...T) []T {
	out := make([]T, 0, len(vals)+len(arr))
	out = append(out, vals...)
	return append(out, arr...)
}

// ContainsOtherThan reports whether arr contains at least one element not present in allowed.
func ContainsOtherThan[T comparable](arr []T, allowed ...T) bool {
	for _, item := range arr {
		if !slices.Contains(allowed, item) {
			return true
		}
	}
	return false
}
