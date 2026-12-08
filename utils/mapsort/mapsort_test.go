package mapsort

import (
	"testing"
)

func Test_Keys(t *testing.T) {
	m := map[string]int{"B": 2, "a": 1, "D": 4, "c": 3}
	actual := Keys(m)
	expected := []string{"B", "D", "a", "c"}

	for i, item := range expected {
		if actual[i] != item {
			t.Errorf("Expected: %v, Actual: %v", expected, actual)
			return
		}
	}
}

func Test_KeysDescending(t *testing.T) {
	m := map[string]int{"B": 2, "a": 1, "D": 4, "c": 3}
	actual := KeysDescending(m)
	expected := []string{"c", "a", "D", "B"}

	for i, item := range expected {
		if actual[i] != item {
			t.Errorf("Expected: %v, Actual: %v", expected, actual)
			return
		}
	}
}

type Foo struct {
	Value int
}

func Test_KeysByValue(t *testing.T) {
	m := map[string]Foo{"B": {Value: 2}, "a": {Value: 1}, "D": {Value: 4}, "c": {Value: 3}}
	actual := KeysByValue(m, func(foo Foo) int { return foo.Value })
	expected := []string{"a", "B", "c", "D"}

	for i, item := range expected {
		if actual[i] != item {
			t.Errorf("Expected: %v, Actual: %v", expected, actual)
			return
		}
	}
}

func Test_KeysByValueOrderedAndDescending(t *testing.T) {
	m := map[string]Foo{
		"charlie": {Value: 2},
		"alpha":   {Value: 2},
		"bravo":   {Value: 2},
		"delta":   {Value: 1},
		"echo":    {Value: 3},
	}

	asc := KeysByValueOrdered(m, func(foo Foo) int { return foo.Value })
	wantAsc := []string{"delta", "alpha", "bravo", "charlie", "echo"}
	for i, item := range wantAsc {
		if asc[i] != item {
			t.Fatalf("KeysByValueOrdered = %v, want %v", asc, wantAsc)
		}
	}

	desc := KeysByValueDescending(m, func(foo Foo) int { return foo.Value })
	wantDesc := []string{"echo", "alpha", "bravo", "charlie", "delta"}
	for i, item := range wantDesc {
		if desc[i] != item {
			t.Fatalf("KeysByValueDescending = %v, want %v", desc, wantDesc)
		}
	}

	if got := KeysByValue(map[string]Foo{}, func(foo Foo) int { return foo.Value }); got != nil {
		t.Fatalf("empty KeysByValue = %#v, want nil", got)
	}
}
