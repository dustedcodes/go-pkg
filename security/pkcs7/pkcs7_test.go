package pkcs7

import (
	"bytes"
	"errors"
	"testing"
)

func TestPadAndUnpad_RoundTrip(t *testing.T) {
	cases := [][]byte{
		{},
		{1},
		[]byte("hello"),
		bytes.Repeat([]byte("a"), 15),
		bytes.Repeat([]byte("a"), 16),
		bytes.Repeat([]byte("a"), 17),
		bytes.Repeat([]byte("b"), 32),
	}

	for _, tc := range cases {
		origCopy := bytes.Clone(tc)
		padded, err := Pad(tc, 16)
		if err != nil {
			t.Fatalf("Pad(%d bytes) failed: %v", len(tc), err)
		}
		if len(padded)%16 != 0 {
			t.Fatalf("expected multiple of 16, got %d", len(padded))
		}
		if !bytes.Equal(tc, origCopy) {
			t.Fatal("Pad mutated caller input slice")
		}

		unpadded, err := Unpad(padded, 16)
		if err != nil {
			t.Fatalf("Unpad(%d bytes) failed: %v", len(tc), err)
		}
		if !bytes.Equal(unpadded, tc) {
			t.Fatalf("round-trip mismatch: got %x, want %x", unpadded, tc)
		}
	}
}

func TestPad_DoesNotMutateBackingArray(t *testing.T) {
	buf := make([]byte, 5, 32)
	copy(buf, "hello")
	sentinel := buf[:10]
	sentinel[5] = 0xAA

	_, err := Pad(buf, 16)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if sentinel[5] != 0xAA {
		t.Fatal("Pad overwrote caller's spare slice capacity")
	}
}

func TestPad_InvalidBlockSize(t *testing.T) {
	for _, bs := range []int{-1, 0, 256, 1024} {
		if _, err := Pad([]byte("abc"), bs); err == nil {
			t.Errorf("expected error for blockSize=%d", bs)
		}
		if _, err := Unpad(make([]byte, 16), bs); err == nil {
			t.Errorf("expected error for Unpad blockSize=%d", bs)
		}
	}
}

func TestUnpad_MalformedPaddingDoesNotPanic(t *testing.T) {
	malformed := [][]byte{
		{},
		{1, 2, 3},
		bytes.Repeat([]byte{0}, 16),   // padLen == 0 (invalid)
		bytes.Repeat([]byte{17}, 16),  // padLen > blockSize (previously panicked!)
		bytes.Repeat([]byte{255}, 16), // padLen >> len(data) (previously panicked!)
		{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 99, 2}, // mismatched pad bytes
	}

	for i, data := range malformed {
		_, err := Unpad(data, 16)
		if err == nil {
			t.Errorf("case %d: expected error for malformed input %x", i, data)
		}
	}

	_, err := Unpad(bytes.Repeat([]byte{0}, 16), 16)
	if !errors.Is(err, ErrInvalidPadding) {
		t.Errorf("expected ErrInvalidPadding, got %v", err)
	}

	// Unpad must clone returned slice so mutating it does not alias padded input.
	padded, err := Pad([]byte("hello"), 16)
	if err != nil {
		t.Fatalf("Pad failed: %v", err)
	}
	orig := bytes.Clone(padded)
	unpadded, err := Unpad(padded, 16)
	if err != nil {
		t.Fatalf("Unpad failed: %v", err)
	}
	unpadded[0] = 'X'
	if !bytes.Equal(padded, orig) {
		t.Error("mutating Unpad output mutated original padded input")
	}
}

func FuzzUnpad(f *testing.F) {
	f.Add([]byte("hello world"), 16)
	f.Add(bytes.Repeat([]byte{0}, 16), 16)
	f.Add(bytes.Repeat([]byte{255}, 16), 16)
	f.Add([]byte{}, 16)

	f.Fuzz(func(t *testing.T, data []byte, blockSize int) {
		// Unpad must never panic on arbitrary input.
		_, _ = Unpad(data, blockSize)

		// Valid block sizes must satisfy Pad -> Unpad round-trip.
		if blockSize >= 1 && blockSize <= 255 {
			padded, err := Pad(data, blockSize)
			if err != nil {
				t.Fatalf("Pad failed for valid blockSize %d: %v", blockSize, err)
			}
			unpadded, err := Unpad(padded, blockSize)
			if err != nil {
				t.Fatalf("Unpad failed on Pad output (blockSize %d): %v", blockSize, err)
			}
			if !bytes.Equal(unpadded, data) {
				t.Fatalf("round-trip mismatch for blockSize %d", blockSize)
			}
		}
	})
}
