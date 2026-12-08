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
//
// Note: Tie order for equal sortable values is unspecified because Go map iteration
// order is randomized. Use KeysByValueOrdered when K is ordered and deterministic
// tie-breaking is required.
func KeysByValue[K comparable, V any, S Sortable](m map[K]V, getSortable func(V) S) []K {
	if len(m) == 0 {
		return nil
	}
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

	slices.SortFunc(inverted, func(a, b pair) int {
		return cmp.Compare(a.key, b.key)
	})

	keys := make([]K, 0, len(m))
	for _, item := range inverted {
		keys = append(keys, item.value)
	}

	return keys
}

// KeysByValueOrdered sorts map keys by their extracted value in ascending order,
// deterministically breaking ties by ascending key order.
func KeysByValueOrdered[K Sortable, V any, S Sortable](m map[K]V, getSortable func(V) S) []K {
	return keysByValueOrdered(m, getSortable, false)
}

// KeysByValueDescending sorts map keys by their extracted value in descending order,
// deterministically breaking ties by ascending key order.
func KeysByValueDescending[K Sortable, V any, S Sortable](m map[K]V, getSortable func(V) S) []K {
	return keysByValueOrdered(m, getSortable, true)
}

func keysByValueOrdered[K Sortable, V any, S Sortable](m map[K]V, getSortable func(V) S, desc bool) []K {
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
			sortVal: getSortable(v),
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
