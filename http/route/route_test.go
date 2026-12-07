package route

import "testing"

func TestShiftPath(t *testing.T) {
	tests := []struct {
		input    string
		wantHead string
		wantTail string
	}{
		{"", "", "/"},
		{"/", "", "/"},
		{"/users", "users", "/"},
		{"/users/", "users", "/"},
		{"/users/42/profile", "users", "/42/profile"},
		{"/a/../secret/file", "secret", "/file"},
		{"//double//slash/", "double", "/slash"},
	}

	for _, tt := range tests {
		head, tail := ShiftPath(tt.input)
		if head != tt.wantHead || tail != tt.wantTail {
			t.Errorf("ShiftPath(%q) = (%q, %q), want (%q, %q)", tt.input, head, tail, tt.wantHead, tt.wantTail)
		}
	}
}
