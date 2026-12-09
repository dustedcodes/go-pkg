package passwd

import (
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Sentinel errors wrapped by the built-in password checks. Branch on them with errors.Is.
var (
	// ErrTooShort is wrapped by the violation returned from MinLengthCheck.
	ErrTooShort = errors.New("passwd: password too short")
	// ErrTooLong is wrapped by the violation returned from MaxLengthCheck.
	ErrTooLong = errors.New("passwd: password too long")
	// ErrTooFewUppercase is wrapped by the violation returned from UppercaseCheck.
	ErrTooFewUppercase = errors.New("passwd: too few uppercase letters")
	// ErrTooFewLowercase is wrapped by the violation returned from LowercaseCheck.
	ErrTooFewLowercase = errors.New("passwd: too few lowercase letters")
	// ErrTooFewDigits is wrapped by the violation returned from DigitCheck.
	ErrTooFewDigits = errors.New("passwd: too few digits")
	// ErrTooFewSpecialChars is wrapped by the violation returned from SpecialCharCheck.
	ErrTooFewSpecialChars = errors.New("passwd: too few special characters")
)

// CheckFunc checks a single password rule. It returns nil if password satisfies the
// rule, or an error describing the violation.
type CheckFunc func(password string) error

// PolicyFunc validates a password against a set of rules. It returns nil if password
// satisfies every rule, or an error joining all violations (see Violations).
type PolicyFunc func(password string) error

// violation is a rule failure whose Error method returns a message suitable for end
// users, while Unwrap exposes the rule's sentinel error for errors.Is.
type violation struct {
	rule error
	msg  string
}

func (v *violation) Error() string { return v.msg }
func (v *violation) Unwrap() error { return v.rule }

// Violations returns the individual rule violations contained in an error returned by
// a PolicyFunc or CheckFunc, in check order, flattening any nested joined errors.
// Each violation's Error method returns a message suitable for showing to end users.
// It returns nil if err is nil, and always returns a fresh slice.
func Violations(err error) []error {
	if err == nil {
		return nil
	}
	var out []error
	collectViolations(err, &out)
	return out
}

func collectViolations(err error, out *[]error) {
	if err == nil {
		return
	}
	var joined interface{ Unwrap() []error }
	if errors.As(err, &joined) {
		for _, sub := range joined.Unwrap() {
			collectViolations(sub, out)
		}
		return
	}
	*out = append(*out, err)
}

type matchFunc = func(rune) bool

func pluralize(singular string, count int) string {
	if count != 1 {
		return singular + "s"
	}
	return singular
}

// newCheck returns a CheckFunc requiring at least minCount runes that satisfy match.
func newCheck(match matchFunc, minCount int, group string, rule error) CheckFunc {
	return func(password string) error {
		count := 0
		for _, r := range password {
			if match(r) {
				count++
			}
		}
		if count < minCount {
			return &violation{rule: rule, msg: fmt.Sprintf("Password must have at least %d %s", minCount, group)}
		}
		return nil
	}
}

// UppercaseCheck returns a CheckFunc that requires at least minCount uppercase letters.
// Violations wrap ErrTooFewUppercase.
func UppercaseCheck(minCount int) CheckFunc {
	return newCheck(unicode.IsUpper, minCount, pluralize("uppercase letter", minCount), ErrTooFewUppercase)
}

// LowercaseCheck returns a CheckFunc that requires at least minCount lowercase letters.
// Violations wrap ErrTooFewLowercase.
func LowercaseCheck(minCount int) CheckFunc {
	return newCheck(unicode.IsLower, minCount, pluralize("lowercase letter", minCount), ErrTooFewLowercase)
}

// DigitCheck returns a CheckFunc that requires at least minCount digits.
// Violations wrap ErrTooFewDigits.
func DigitCheck(minCount int) CheckFunc {
	return newCheck(unicode.IsDigit, minCount, pluralize("digit", minCount), ErrTooFewDigits)
}

// SpecialCharCheck returns a CheckFunc that requires at least minCount special characters.
// Any character from the set !@£$%^&*()_-+={}[]€#:;"'|\?/<>,.~`§± counts as special.
// Violations wrap ErrTooFewSpecialChars.
func SpecialCharCheck(minCount int) CheckFunc {
	const special = "!@£$%^&*()_-+={}[]€#:;\"'|\\?/<>,.~`§±"
	check := func(r rune) bool {
		return strings.ContainsRune(special, r)
	}
	return newCheck(check, minCount, pluralize("special character", minCount), ErrTooFewSpecialChars)
}

// MinLengthCheck returns a CheckFunc that requires at least minLength characters (runes).
// Violations wrap ErrTooShort.
func MinLengthCheck(minLength int) CheckFunc {
	return func(password string) error {
		if utf8.RuneCountInString(password) < minLength {
			return &violation{
				rule: ErrTooShort,
				msg:  fmt.Sprintf("Password does not meet the minimum length of %d %s", minLength, pluralize("character", minLength)),
			}
		}
		return nil
	}
}

// MaxLengthCheck returns a CheckFunc that enforces a maximum length of maxLength characters (runes),
// helping bound CPU/memory work when hashing untrusted password inputs.
// Violations wrap ErrTooLong.
func MaxLengthCheck(maxLength int) CheckFunc {
	return func(password string) error {
		if utf8.RuneCountInString(password) > maxLength {
			return &violation{
				rule: ErrTooLong,
				msg:  fmt.Sprintf("Password must not exceed %d %s", maxLength, pluralize("character", maxLength)),
			}
		}
		return nil
	}
}

// Policy combines multiple password checks into a single PolicyFunc that runs every
// check and joins all violations with errors.Join. Nil entries in checks are skipped.
func Policy(checks ...CheckFunc) PolicyFunc {
	nonNil := make([]CheckFunc, 0, len(checks))
	for _, f := range checks {
		if f != nil {
			nonNil = append(nonNil, f)
		}
	}
	return func(password string) error {
		var violations []error
		for _, f := range nonNil {
			if err := f(password); err != nil {
				violations = append(violations, Violations(err)...)
			}
		}
		return errors.Join(violations...)
	}
}

var defaultPolicy = Policy(
	MinLengthCheck(8),
	MaxLengthCheck(MaxPasswordBytes/utf8.UTFMax),
	UppercaseCheck(1),
	LowercaseCheck(1),
	DigitCheck(1),
	SpecialCharCheck(1),
)

// DefaultPolicy returns the default password policy: 8 to 1024 runes (MaxPasswordBytes/4, so
// every compliant password is accepted by Hash), at least one uppercase letter, lowercase
// letter, digit, and special character.
func DefaultPolicy() PolicyFunc {
	return defaultPolicy
}
