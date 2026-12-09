package sig

import (
	"bytes"
	"errors"
	"strings"
	"sync"
	"testing"
)

func Test_Signer_KnownVectorsAndSafety(t *testing.T) {
	if _, err := NewSHA256(nil); !errors.Is(err, ErrEmptyKey) {
		t.Fatalf("NewSHA256(nil) err = %v, want ErrEmptyKey", err)
	}
	if _, err := New(nil, []byte("secret")); !errors.Is(err, ErrNilHasher) {
		t.Fatalf("New(nil, key) err = %v, want ErrNilHasher", err)
	}

	// Known HMAC-SHA256 vector.
	vecKey := []byte{1, 2, 3, 4, 5, 6, 7, 8, 9}
	vecMsg := []byte{250, 240, 230, 100, 80, 1, 50, 40, 140}
	wantVec := []byte{
		164, 14, 30, 171, 241, 190, 154, 199,
		107, 30, 17, 197, 251, 73, 100, 112,
		96, 206, 79, 246, 40, 65, 123, 115,
		45, 237, 94, 213, 90, 50, 92, 55,
	}
	vs, err := NewSHA256(vecKey)
	if err != nil {
		t.Fatalf("NewSHA256 failed: %v", err)
	}
	gotVec, err := vs.Sign(vecMsg)
	if err != nil || !bytes.Equal(gotVec, wantVec) {
		t.Fatalf("Sign vector = (%x, %v), want %x", gotVec, err, wantVec)
	}

	// Key cloning, SignHex, VerifyHex, and SignReader.
	key := []byte("super-secret-key")
	s, err := NewSHA256(key)
	if err != nil {
		t.Fatalf("NewSHA256 failed: %v", err)
	}
	key[0] = 'X'

	msg := []byte("webhook payload")
	mac, err := s.Sign(msg)
	if err != nil {
		t.Fatalf("Sign failed: %v", err)
	}
	hexMAC, err := s.SignHex(msg)
	if err != nil {
		t.Fatalf("SignHex failed: %v", err)
	}
	if !s.Verify(msg, mac) || !s.VerifyHex(msg, hexMAC) || s.VerifyHex(msg, "not-hex") {
		t.Fatal("Verify / VerifyHex failed")
	}

	if _, nilReaderErr := s.SignReader(nil); !errors.Is(nilReaderErr, ErrNilReader) {
		t.Errorf("SignReader(nil) err = %v, want ErrNilReader", nilReaderErr)
	}
	streamMac, err := s.SignReader(strings.NewReader(string(msg)))
	if err != nil || !bytes.Equal(streamMac, mac) {
		t.Fatalf("SignReader = (%x, %v), want %x", streamMac, err, mac)
	}

	// Zero-value Signer returns ErrUninitialized / false without panicking.
	var zero Signer
	if _, err := zero.Sign(msg); !errors.Is(err, ErrUninitialized) {
		t.Errorf("zero Signer.Sign err = %v, want ErrUninitialized", err)
	}
	if _, err := zero.SignHex(msg); !errors.Is(err, ErrUninitialized) {
		t.Errorf("zero Signer.SignHex err = %v, want ErrUninitialized", err)
	}
	if _, err := zero.SignReader(strings.NewReader("hi")); !errors.Is(err, ErrUninitialized) {
		t.Errorf("zero Signer.SignReader err = %v, want ErrUninitialized", err)
	}
	if zero.Verify(msg, mac) || zero.VerifyHex(msg, hexMAC) {
		t.Error("zero Signer.Verify must return false")
	}
}

func Test_Signer_Concurrent(t *testing.T) {
	s, err := NewSHA256([]byte("concurrent-key"))
	if err != nil {
		t.Fatalf("NewSHA256: %v", err)
	}
	msg := []byte("hello world")
	mac, err := s.Sign(msg)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			for range 10 {
				got, signErr := s.Sign(msg)
				if signErr != nil || !bytes.Equal(got, mac) {
					t.Errorf("Sign = (%x, %v)", got, signErr)
				}
				if !s.Verify(msg, mac) {
					t.Error("Verify returned false")
				}
			}
		})
	}
	wg.Wait()
}
