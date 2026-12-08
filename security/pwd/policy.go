package pwd

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// PolicyFunc validates a password against a set of rules.
type PolicyFunc = func(password string) (ok bool, violations []string)

// ValidateFunc validates a single password rule and returns a violation message on failure.
type ValidateFunc = func(password string) (ok bool, violation string)

type matchFunc = func(rune) bool

func pluralize(singular string, count int) string {
	if count != 1 {
		return singular + "s"
	}
	return singular
}

func genericValidateFunc(match matchFunc, minCount int, group string) ValidateFunc {
	return func(password string) (ok bool, violation string) {
		count := 0
		for _, r := range password {
			if match(r) {
				count++
			}
		}
		if count < minCount {
			return false, fmt.Sprintf("Password must have at least %d %s", minCount, group)
		}
		return true, ""
	}
}

// UpperCaseCheck validates that a password contains at least minCount uppercase letters.
func UpperCaseCheck(minCount int) ValidateFunc {
	return genericValidateFunc(unicode.IsUpper, minCount, pluralize("uppercase letter", minCount))
}

// LowerCaseCheck validates that a password contains at least minCount lowercase letters.
func LowerCaseCheck(minCount int) ValidateFunc {
	return genericValidateFunc(unicode.IsLower, minCount, pluralize("lowercase letter", minCount))
}

// DigitsCheck validates that a password contains at least minCount digits.
func DigitsCheck(minCount int) ValidateFunc {
	return genericValidateFunc(unicode.IsDigit, minCount, pluralize("digit", minCount))
}

// SpecialCharCheck validates that a password contains at least minCount special characters
// from the set: !@£$%^&*()_-+={}[]€#:;"'|\?/<>,.~`§±
func SpecialCharCheck(minCount int) ValidateFunc {
	const special = "!@£$%^&*()_-+={}[]€#:;\"'|\\?/<>,.~`§±"
	check := func(r rune) bool {
		return strings.ContainsRune(special, r)
	}
	return genericValidateFunc(check, minCount, pluralize("special character", minCount))
}

// LengthCheck validates that a password meets a minimum character (rune) length.
func LengthCheck(minLength int) ValidateFunc {
	return func(password string) (bool, string) {
		if utf8.RuneCountInString(password) < minLength {
			return false, fmt.Sprintf("Password does not meet the minimum length of %d characters", minLength)
		}
		return true, ""
	}
}

// MinLengthCheck is an alias for LengthCheck for clearer pairing with MaxLengthCheck.
func MinLengthCheck(minLength int) ValidateFunc {
	return LengthCheck(minLength)
}

// MaxLengthCheck validates that a password does not exceed maxLength characters (runes),
// helping bound CPU/memory work when hashing untrusted password inputs.
func MaxLengthCheck(maxLength int) ValidateFunc {
	return func(password string) (bool, string) {
		if utf8.RuneCountInString(password) > maxLength {
			return false, fmt.Sprintf("Password must not exceed %d characters", maxLength)
		}
		return true, ""
	}
}

// Policy combines multiple password validation functions into a single PolicyFunc.
// Nil entries in funcs are skipped.
func Policy(funcs ...ValidateFunc) PolicyFunc {
	checks := make([]ValidateFunc, 0, len(funcs))
	for _, f := range funcs {
		if f != nil {
			checks = append(checks, f)
		}
	}
	return func(password string) (bool, []string) {
		var violations []string
		for _, f := range checks {
			if ok, violation := f(password); !ok {
				violations = append(violations, violation)
			}
		}
		return len(violations) == 0, violations
	}
}

// DefaultPolicy is the default password policy. Do not mutate this variable;
// use Policy(...) to construct custom policies.
var DefaultPolicy = Policy(
	LengthCheck(8),
	UpperCaseCheck(1),
	LowerCaseCheck(1),
	DigitsCheck(1),
	SpecialCharCheck(1),
)
