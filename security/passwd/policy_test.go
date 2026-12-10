package passwd

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestDefaultPolicy(t *testing.T) {
	policy := DefaultPolicy()
	for _, ok := range []string{
		"password", // NIST SP 800-63B: no composition rules
		"correct horse battery staple",
		"ü1234567",
		strings.Repeat("é", 1024),
	} {
		if err := policy(ok); err != nil {
			t.Errorf("DefaultPolicy(%q) = %v, want nil", ok, err)
		}
	}
	if err := policy("1234567"); !errors.Is(err, ErrTooShort) {
		t.Errorf("DefaultPolicy(7 runes) = %v, want ErrTooShort", err)
	}
	if err := policy(strings.Repeat("a", 1025)); !errors.Is(err, ErrTooLong) {
		t.Errorf("DefaultPolicy(1025 runes) = %v, want ErrTooLong", err)
	}
}

// TestDefaultPolicyFitsMaxPasswordBytes ensures every password DefaultPolicy accepts can be
// hashed, even when made of 4-byte runes.
func TestDefaultPolicyFitsMaxPasswordBytes(t *testing.T) {
	longest := strings.Repeat("🔑", 1024)
	if err := DefaultPolicy()(longest); err != nil {
		t.Fatalf("DefaultPolicy(1024 × 4-byte runes) = %v", err)
	}
	if _, err := mustHasher(t, fastParams).Hash(longest); err != nil {
		t.Fatalf("Hash of the longest DefaultPolicy password failed: %v", err)
	}
}

func TestChecks(t *testing.T) {
	for _, tc := range []struct {
		name     string
		check    CheckFunc
		pass     []string
		fail     []string
		sentinel error
		message  string
	}{
		{"uppercase", UppercaseCheck(2), []string{"ABc", "ÄÖ"}, []string{"Abc", "abc"}, ErrTooFewUppercase, "Password must have at least 2 uppercase letters"},
		{"lowercase", LowercaseCheck(1), []string{"aBC", "ß"}, []string{"ABC", "123"}, ErrTooFewLowercase, "Password must have at least 1 lowercase letter"},
		{"digit", DigitCheck(3), []string{"a123", "١٢٣"}, []string{"a12", ""}, ErrTooFewDigits, "Password must have at least 3 digits"},
		{"special", SpecialCharCheck(1), []string{"a!", "a b", "£", "€", "¿", "«", "§", "±", "`"}, []string{"abc", "é", "é", "123"}, ErrTooFewSpecialChars, "Password must have at least 1 special character"},
		{"min length", MinLengthCheck(3), []string{"abc", "äöü"}, []string{"ab", ""}, ErrTooShort, "Password does not meet the minimum length of 3 characters"},
		{"max length", MaxLengthCheck(1), []string{"a", "🔑", ""}, []string{"ab"}, ErrTooLong, "Password must not exceed 1 character"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, pw := range tc.pass {
				if err := tc.check(pw); err != nil {
					t.Errorf("check(%q) = %v, want nil", pw, err)
				}
			}
			for _, pw := range tc.fail {
				err := tc.check(pw)
				if !errors.Is(err, tc.sentinel) {
					t.Errorf("check(%q) = %v, want %v", pw, err, tc.sentinel)
				} else if err.Error() != tc.message {
					t.Errorf("check(%q) message = %q, want %q", pw, err.Error(), tc.message)
				}
			}
		})
	}
}

func TestLengthChecksCountRunes(t *testing.T) {
	pw := "äöüß" // 4 runes, 8 bytes
	if utf8.RuneCountInString(pw) != 4 || len(pw) != 8 {
		t.Fatal("test input is not 4 runes / 8 bytes")
	}
	if err := MinLengthCheck(5)(pw); !errors.Is(err, ErrTooShort) {
		t.Errorf("MinLengthCheck(5) = %v, want ErrTooShort", err)
	}
	if err := MaxLengthCheck(4)(pw); err != nil {
		t.Errorf("MaxLengthCheck(4) = %v, want nil", err)
	}
}

func TestPolicyReportsAllViolationsInOrder(t *testing.T) {
	custom := errors.New("must not contain the username")
	policy := Policy(
		MinLengthCheck(12),
		nil,
		UppercaseCheck(1),
		func(pw string) error {
			if strings.Contains(pw, "bob") {
				return custom
			}
			return nil
		},
		DigitCheck(1),
	)

	if err := policy("ValidPassword1"); err != nil {
		t.Fatalf("policy(valid) = %v, want nil", err)
	}
	violations := Violations(policy("bob"))
	got := make([]error, 0, len(violations))
	for _, v := range violations {
		for _, sentinel := range []error{ErrTooShort, ErrTooFewUppercase, custom, ErrTooFewDigits} {
			if errors.Is(v, sentinel) {
				got = append(got, sentinel)
			}
		}
	}
	if want := []error{ErrTooShort, ErrTooFewUppercase, custom, ErrTooFewDigits}; !slices.Equal(got, want) {
		t.Fatalf("violations = %v, want %v", violations, want)
	}
}

func TestPoliciesNest(t *testing.T) {
	inner := Policy(UppercaseCheck(1), DigitCheck(1))
	outer := Policy(MinLengthCheck(8), inner, SpecialCharCheck(1))

	violations := Violations(outer("abc"))
	if len(violations) != 4 {
		t.Fatalf("nested policy produced %d flattened violations, want 4: %v", len(violations), violations)
	}
	for i, sentinel := range []error{ErrTooShort, ErrTooFewUppercase, ErrTooFewDigits, ErrTooFewSpecialChars} {
		if !errors.Is(violations[i], sentinel) {
			t.Errorf("violation %d = %v, want %v", i, violations[i], sentinel)
		}
	}
}

func TestPolicyEmpty(t *testing.T) {
	for name, policy := range map[string]CheckFunc{"no checks": Policy(), "only nil": Policy(nil, nil)} {
		if err := policy("anything"); err != nil {
			t.Errorf("%s: policy = %v, want nil", name, err)
		}
	}
}

func TestViolations(t *testing.T) {
	if got := Violations(nil); got != nil {
		t.Errorf("Violations(nil) = %v, want nil", got)
	}
	single := MinLengthCheck(5)("abc")
	if got := Violations(single); len(got) != 1 || !errors.Is(got[0], ErrTooShort) {
		t.Errorf("Violations(single) = %v, want [ErrTooShort violation]", got)
	}
	joined := errors.Join(single, errors.Join(DigitCheck(1)("a"), nil))
	if got := Violations(joined); len(got) != 2 {
		t.Errorf("Violations(nested join) = %v, want 2 violations", got)
	}
}
