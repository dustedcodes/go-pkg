// Package array provides small generic slice utility helpers.
package array

import "slices"

// Prepend returns a new slice with val inserted at the beginning of arr.
func Prepend[T any](arr []T, val T) []T {
	out := make([]T, 0, len(arr)+1)
	out = append(out, val)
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
