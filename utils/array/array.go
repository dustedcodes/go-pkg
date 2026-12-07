// Package array provides small generic slice utility helpers.
package array

import "slices"

// Prepend returns a new slice with val inserted at the beginning of arr.
func Prepend[T any](arr []T, val T) []T {
	out := make([]T, 0, len(arr)+1)
	out = append(out, val)
	return append(out, arr...)
}

// Contains reports whether val is present in arr.
func Contains[T comparable](arr []T, val T) bool {
	return slices.Contains(arr, val)
}

// ContainsMoreThan reports whether arr contains at least one element not in values.
func ContainsMoreThan[T comparable](arr []T, values ...T) bool {
	for _, item := range arr {
		if !slices.Contains(values, item) {
			return true
		}
	}
	return false
}
