package passwd

import (
	"errors"
	"testing"
)

func Test_SpecialCharCheck(t *testing.T) {
	symbols := "!@£$%^&*()_-+={}[]€#:;\"'|\\?/<>,.~`§±"

	policy := SpecialCharCheck(1)

	for _, r := range symbols {
		s := string(r)
		if err := policy(s); err != nil {
			t.Error("Character was expected to pass special character validation:", s, err)
		}
	}
	if err := policy("abc"); !errors.Is(err, ErrTooFewSpecialChars) {
		t.Errorf("SpecialCharCheck(1)(abc) = %v, want ErrTooFewSpecialChars", err)
	}
}

func Test_Happy(t *testing.T) {
	password := "Just4Now"

	policyCheck := Policy(
		MinLengthCheck(8),
		DigitCheck(1),
		LowercaseCheck(1),
		UppercaseCheck(1),
	)

	if err := policyCheck(password); err != nil {
		t.Error("Password was expected to pass the password policy check:", password, err)
	}
	if v := Violations(policyCheck(password)); v != nil {
		t.Errorf("Violations(nil) = %v, want nil", v)
	}
}

func Test_Unhappy(t *testing.T) {
	cases := []struct {
		password string
		want     error
	}{
		{"to0sHo3t", ErrTooShort},
		{"LongButNoDigits", ErrTooFewDigits},
		{"longanddigitsbutnouppercase10", ErrTooFewUppercase},
		{"LONGBUTNOLOWERCASE10", ErrTooFewLowercase},
	}

	policyCheck := Policy(
		MinLengthCheck(10),
		DigitCheck(1),
		LowercaseCheck(1),
		UppercaseCheck(1),
	)

	for _, tc := range cases {
		err := policyCheck(tc.password)
		if !errors.Is(err, tc.want) {
			t.Errorf("policy(%q) = %v, want %v", tc.password, err, tc.want)
		}
	}
}

func Test_Violations_ListsEachFailedRuleInOrder(t *testing.T) {
	err := DefaultPolicy()("abc")
	got := Violations(err)
	want := []error{ErrTooShort, ErrTooFewUppercase, ErrTooFewDigits, ErrTooFewSpecialChars}
	if len(got) != len(want) {
		t.Fatalf("Violations = %v, want %d entries", got, len(want))
	}
	for i := range want {
		if !errors.Is(got[i], want[i]) {
			t.Errorf("violation %d = %v, want %v", i, got[i], want[i])
		}
	}
	if got[0].Error() != "Password does not meet the minimum length of 8 characters" {
		t.Errorf("violation message = %q, want user-facing text", got[0].Error())
	}

	// A single CheckFunc error is returned as a one-element slice.
	single := Violations(DigitCheck(2)("a1"))
	if len(single) != 1 || single[0].Error() != "Password must have at least 2 digits" {
		t.Errorf("Violations(single) = %v", single)
	}

	// Mutating the returned slice must not affect subsequent calls.
	got[0] = errors.New("mutated")
	again := Violations(err)
	if !errors.Is(again[0], ErrTooShort) {
		t.Errorf("mutating Violations result corrupted err: got %v, want ErrTooShort", again[0])
	}

	// Nested policies and manually nested errors.Join are flattened in order.
	composed := Policy(CheckFunc(DefaultPolicy()), MaxLengthCheck(2))
	nestedErr := composed("abc")
	nested := Violations(nestedErr)
	wantNested := []error{ErrTooShort, ErrTooFewUppercase, ErrTooFewDigits, ErrTooFewSpecialChars, ErrTooLong}
	if len(nested) != len(wantNested) {
		t.Fatalf("composed Violations = %v, want %d entries", nested, len(wantNested))
	}
	for i := range wantNested {
		if !errors.Is(nested[i], wantNested[i]) {
			t.Errorf("composed violation %d = %v, want %v", i, nested[i], wantNested[i])
		}
	}

	manualNested := errors.Join(DefaultPolicy()("abc"), MaxLengthCheck(2)("abc"))
	if flat := Violations(manualNested); len(flat) != len(wantNested) {
		t.Fatalf("manual nested Violations = %v, want %d entries", flat, len(wantNested))
	}
}

func Test_MinLengthCheck_CountsRunesNotBytes(t *testing.T) {
	check := MinLengthCheck(8)
	// 3 multi-byte emoji = 12 UTF-8 bytes, but only 3 runes -> must fail minLength 8.
	if err := check("🔐🔑🛡"); !errors.Is(err, ErrTooShort) {
		t.Errorf("expected 3-rune multi-byte password to fail MinLengthCheck(8), got %v", err)
	}
	if err := check("éééééééé"); err != nil {
		t.Errorf("expected 8-rune Unicode password to pass MinLengthCheck(8), got %v", err)
	}
	if err := DefaultPolicy()("ValidPass1!"); err != nil {
		t.Errorf("expected ValidPass1! to satisfy DefaultPolicy(), got %v", err)
	}
}

func Test_MaxLengthCheckAndNilPolicySkip(t *testing.T) {
	p := Policy(nil, MinLengthCheck(4), MaxLengthCheck(8))
	if err := p("12345678"); err != nil {
		t.Errorf("expected 8-rune password to pass, got %v", err)
	}
	if err := p("123456789"); !errors.Is(err, ErrTooLong) {
		t.Errorf("expected 9-rune password to fail MaxLengthCheck(8), got %v", err)
	}
	if err := MinLengthCheck(1)(""); err == nil || err.Error() != "Password does not meet the minimum length of 1 character" {
		t.Errorf("MinLengthCheck(1) message = %v", err)
	}
	if err := MaxLengthCheck(1)("ab"); err == nil || err.Error() != "Password must not exceed 1 character" {
		t.Errorf("MaxLengthCheck(1) message = %v", err)
	}
}

func Test_Policy_AcceptsCustomCheck(t *testing.T) {
	errNoPassword := errors.New("must not contain 'password'")
	custom := func(pw string) error {
		if pw == "password" {
			return errNoPassword
		}
		return nil
	}
	if err := Policy(custom)("password"); !errors.Is(err, errNoPassword) {
		t.Errorf("custom check err = %v, want errNoPassword", err)
	}
}
