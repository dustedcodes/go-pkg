// Package mapsort provides generic functions for sorting map keys.
package mapsort

import (
	"cmp"
	"maps"
	"slices"
)

// Sortable constrains types that can be ordered.
type Sortable interface {
	cmp.Ordered
}

// Keys sorts the keys of a given map in ascending order.
func Keys[K Sortable, T any](m map[K]T) []K {
	return slices.Sorted(maps.Keys(m))
}

// KeysDescending sorts the keys of a given map in descending order.
func KeysDescending[K Sortable, T any](m map[K]T) []K {
	keys := slices.Collect(maps.Keys(m))
	slices.SortFunc(keys, func(a, b K) int {
		return cmp.Compare(b, a)
	})
	return keys
}

// KeysByValue sorts the keys of a given map by their sortable value in ascending order.
// The getSortable function extracts a sortable value from each map item.
func KeysByValue[K comparable, V any, S Sortable](m map[K]V, getSortable func(V) S) []K {
	type pair struct {
		key   S
		value K
	}

	inverted := make([]pair, 0, len(m))
	for k, v := range m {
		inverted = append(inverted, pair{
			key:   getSortable(v),
			value: k,
		})
	}

	slices.SortStableFunc(inverted, func(a, b pair) int {
		return cmp.Compare(a.key, b.key)
	})

	keys := make([]K, 0, len(m))
	for _, item := range inverted {
		keys = append(keys, item.value)
	}

	return keys
}
