package token_test

import (
	"bytes"
	"errors"
	"fmt"
	"time"

	"github.com/dustedcodes/go-pkg/security/token"
)

func Example() {
	key := bytes.Repeat([]byte{0x42}, 32) // in production: 32 random bytes from a secret store

	gen, err := token.NewGenerator("2026-12", key)
	if err != nil {
		panic(err)
	}
	val, err := token.NewValidator(map[string][]byte{"2026-12": key})
	if err != nil {
		panic(err)
	}

	tok, err := gen.Generate("password-reset", []byte("user-42"), 30*time.Minute)
	if err != nil {
		panic(err)
	}

	vt, err := val.Validate("password-reset", tok)
	if err != nil {
		panic(err)
	}
	fmt.Println(string(vt.Data), vt.KeyID)

	_, err = val.Validate("email-verify", tok) // a token is only valid for its own kind
	fmt.Println(errors.Is(err, token.ErrInvalid))
	// Output:
	// user-42 2026-12
	// true
}
