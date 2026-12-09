package aescrypt

import (
	"bytes"
	"crypto/aes"
	"errors"
	"testing"

	"github.com/dustedcodes/go-pkg/security/pkcs7"
)

func TestDecryptCBCInvalidPaddingWrapsErrDecryptionFailed(t *testing.T) {
	key := bytes.Repeat([]byte{1}, 32)
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}

	// Build IV || AES(plain XOR IV) where the plaintext block ends in 0x00 (invalid PKCS#7).
	iv := make([]byte, BlockSize)
	plain := make([]byte, BlockSize)
	ct := make([]byte, BlockSize)
	block.Encrypt(ct, plain)

	_, err = DecryptCBC(key, append(iv, ct...))
	if !errors.Is(err, ErrDecryptionFailed) {
		t.Errorf("DecryptCBC() error = %v, want ErrDecryptionFailed", err)
	}
	if !errors.Is(err, pkcs7.ErrInvalidPadding) {
		t.Errorf("DecryptCBC() error = %v, want wrapped pkcs7.ErrInvalidPadding", err)
	}
}
