package passwd

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// PolicyFunc validates a password against a set of rules.
type PolicyFunc = func(password string) (ok bool, violations []string)

// CheckFunc checks a single password rule and returns a violation message on failure.
type CheckFunc = func(password string) (ok bool, violation string)

type matchFunc = func(rune) bool

func pluralize(singular string, count int) string {
	if count != 1 {
		return singular + "s"
	}
	return singular
}

// newCheck returns a CheckFunc requiring at least minCount runes that satisfy match.
func newCheck(match matchFunc, minCount int, group string) CheckFunc {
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

// UppercaseCheck returns a CheckFunc that requires at least minCount uppercase letters.
func UppercaseCheck(minCount int) CheckFunc {
	return newCheck(unicode.IsUpper, minCount, pluralize("uppercase letter", minCount))
}

// LowercaseCheck returns a CheckFunc that requires at least minCount lowercase letters.
func LowercaseCheck(minCount int) CheckFunc {
	return newCheck(unicode.IsLower, minCount, pluralize("lowercase letter", minCount))
}

// DigitCheck returns a CheckFunc that requires at least minCount digits.
func DigitCheck(minCount int) CheckFunc {
	return newCheck(unicode.IsDigit, minCount, pluralize("digit", minCount))
}

// SpecialCharCheck returns a CheckFunc that requires at least minCount special characters.
// Any character from the set !@£$%^&*()_-+={}[]€#:;"'|\?/<>,.~`§± counts as special.
func SpecialCharCheck(minCount int) CheckFunc {
	const special = "!@£$%^&*()_-+={}[]€#:;\"'|\\?/<>,.~`§±"
	check := func(r rune) bool {
		return strings.ContainsRune(special, r)
	}
	return newCheck(check, minCount, pluralize("special character", minCount))
}

// MinLengthCheck returns a CheckFunc that requires at least minLength characters (runes).
func MinLengthCheck(minLength int) CheckFunc {
	return func(password string) (bool, string) {
		if utf8.RuneCountInString(password) < minLength {
			return false, fmt.Sprintf("Password does not meet the minimum length of %d characters", minLength)
		}
		return true, ""
	}
}

// MaxLengthCheck returns a CheckFunc that enforces a maximum length of maxLength characters (runes),
// helping bound CPU/memory work when hashing untrusted password inputs.
func MaxLengthCheck(maxLength int) CheckFunc {
	return func(password string) (bool, string) {
		if utf8.RuneCountInString(password) > maxLength {
			return false, fmt.Sprintf("Password must not exceed %d characters", maxLength)
		}
		return true, ""
	}
}

// Policy combines multiple password checks into a single PolicyFunc.
// Nil entries in checks are skipped.
func Policy(checks ...CheckFunc) PolicyFunc {
	nonNil := make([]CheckFunc, 0, len(checks))
	for _, f := range checks {
		if f != nil {
			nonNil = append(nonNil, f)
		}
	}
	return func(password string) (bool, []string) {
		var violations []string
		for _, f := range nonNil {
			if ok, violation := f(password); !ok {
				violations = append(violations, violation)
			}
		}
		return len(violations) == 0, violations
	}
}

var defaultPolicy = Policy(
	MinLengthCheck(8),
	UppercaseCheck(1),
	LowercaseCheck(1),
	DigitCheck(1),
	SpecialCharCheck(1),
)

// DefaultPolicy returns the default password policy (8+ runes, upper, lower, digit, special).
func DefaultPolicy() PolicyFunc {
	return defaultPolicy
}
