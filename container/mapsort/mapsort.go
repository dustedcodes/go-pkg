// Package mapsort provides generic functions for sorting map keys.
package mapsort

import (
	"cmp"
	"maps"
	"slices"
)

// Keys sorts the keys of a given map in ascending order.
func Keys[K cmp.Ordered, V any](m map[K]V) []K {
	return slices.Sorted(maps.Keys(m))
}

// KeysDescending sorts the keys of a given map in descending order.
func KeysDescending[K cmp.Ordered, V any](m map[K]V) []K {
	keys := slices.Collect(maps.Keys(m))
	slices.SortFunc(keys, func(a, b K) int {
		return cmp.Compare(b, a)
	})
	return keys
}

// KeysByValue sorts map keys by sortKey(value) in ascending order,
// deterministically breaking ties by ascending key order.
// sortKey must be non-nil when m is non-empty.
func KeysByValue[K cmp.Ordered, V any, S cmp.Ordered](m map[K]V, sortKey func(V) S) []K {
	return keysByValue(m, sortKey, false)
}

// KeysByValueDescending sorts map keys by sortKey(value) in descending order,
// deterministically breaking ties by ascending key order.
// sortKey must be non-nil when m is non-empty.
func KeysByValueDescending[K cmp.Ordered, V any, S cmp.Ordered](m map[K]V, sortKey func(V) S) []K {
	return keysByValue(m, sortKey, true)
}

// keysByValue implements KeysByValue and KeysByValueDescending.
func keysByValue[K cmp.Ordered, V any, S cmp.Ordered](m map[K]V, sortKey func(V) S, desc bool) []K {
	if len(m) == 0 {
		return nil
	}
	type pair struct {
		sortVal S
		key     K
	}

	items := make([]pair, 0, len(m))
	for k, v := range m {
		items = append(items, pair{
			sortVal: sortKey(v),
			key:     k,
		})
	}

	slices.SortFunc(items, func(a, b pair) int {
		var c int
		if desc {
			c = cmp.Compare(b.sortVal, a.sortVal)
		} else {
			c = cmp.Compare(a.sortVal, b.sortVal)
		}
		if c != 0 {
			return c
		}
		return cmp.Compare(a.key, b.key)
	})

	keys := make([]K, 0, len(m))
	for _, item := range items {
		keys = append(keys, item.key)
	}
	return keys
}
