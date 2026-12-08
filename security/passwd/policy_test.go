package passwd

import "testing"

func Test_SpecialCharCheck(t *testing.T) {
	symbols := "!@£$%^&*()_-+={}[]€#:;\"'|\\?/<>,.~`§±"

	policy := SpecialCharCheck(1)

	for _, r := range symbols {
		s := string(r)
		if ok, _ := policy(s); !ok {
			t.Error("Character was expected to pass special character validation:", s)
		}
	}
}

func Test_Happy(t *testing.T) {
	password := "Just4Now"

	policyCheck := Policy(
		MinLengthCheck(8),
		DigitsCheck(1),
		LowerCaseCheck(1),
		UpperCaseCheck(1),
	)

	ok, _ := policyCheck(password)

	if !ok {
		t.Error("Password was expected to pass the password policy check:", password)
	}
}

func Test_Unhappy(t *testing.T) {
	invalidPasswords := []string{
		"to0sHo3t",
		"LongButNoDigits",
		"longanddigitsbutnouppercase10",
		"LONGBUTNOLOWERCASE10",
	}

	policyCheck := Policy(
		MinLengthCheck(10),
		DigitsCheck(1),
		LowerCaseCheck(1),
		UpperCaseCheck(1),
	)

	for _, pw := range invalidPasswords {
		ok, _ := policyCheck(pw)
		if ok {
			t.Error("Password was expected to violate the password policy:", pw)
		}
	}
}

func Test_MinLengthCheck_CountsRunesNotBytes(t *testing.T) {
	check := MinLengthCheck(8)
	// 3 multi-byte emoji = 12 UTF-8 bytes, but only 3 runes -> must fail minLength 8.
	if ok, _ := check("🔐🔑🛡"); ok {
		t.Error("expected 3-rune multi-byte password to fail MinLengthCheck(8)")
	}
	if ok, _ := check("éééééééé"); !ok {
		t.Error("expected 8-rune Unicode password to pass MinLengthCheck(8)")
	}
	if ok, _ := DefaultPolicy()("ValidPass1!"); !ok {
		t.Error("expected ValidPass1! to satisfy DefaultPolicy()")
	}
}

func Test_MaxLengthCheckAndNilPolicySkip(t *testing.T) {
	p := Policy(nil, MinLengthCheck(4), MaxLengthCheck(8))
	if ok, _ := p("12345678"); !ok {
		t.Error("expected 8-rune password to pass")
	}
	if ok, _ := p("123456789"); ok {
		t.Error("expected 9-rune password to fail MaxLengthCheck(8)")
	}
}
