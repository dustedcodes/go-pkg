package webfile

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"strings"
	"testing"
)

type failingReadSeeker struct {
	pos int64
}

func (f *failingReadSeeker) Read(_ []byte) (int, error) {
	f.pos += 10
	return 0, errors.New("disk read failed")
}

func (f *failingReadSeeker) Seek(offset int64, whence int) (int64, error) {
	if whence == io.SeekStart {
		f.pos = offset
	}
	return f.pos, nil
}

func TestDetectContentType_SniffsContentAndResetsCursor(t *testing.T) {
	// Attacker uploads HTML disguised with a .png filename.
	payload := []byte("<!DOCTYPE html><html><script>alert(1)</script></html>")
	r := bytes.NewReader(payload)

	got, err := DetectContentType(r)
	if err != nil {
		t.Fatalf("DetectContentType failed: %v", err)
	}
	if !strings.HasPrefix(got, "text/html") {
		t.Fatalf("expected text/html from content sniffing, got %q", got)
	}

	// Verify cursor was reset to start.
	rest, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("ReadAll failed: %v", err)
	}
	if !bytes.Equal(rest, payload) {
		t.Fatal("file cursor was not reset to beginning")
	}

	// Empty file should not fail with io.EOF.
	if _, err := DetectContentType(bytes.NewReader(nil)); err != nil {
		t.Fatalf("DetectContentType failed on empty file: %v", err)
	}

	// Read error still resets cursor back to 0.
	fr := &failingReadSeeker{}
	if _, err := DetectContentType(fr); err == nil {
		t.Fatal("expected read error")
	}
	if fr.pos != 0 {
		t.Errorf("expected cursor reset to 0 on read error, got %d", fr.pos)
	}
}

func TestSHA256AndHMACSHA256_SeekToStartAndReset(t *testing.T) {
	payload := bytes.Repeat([]byte("hello world!"), 1024)
	r := bytes.NewReader(payload)

	// Advance cursor partway before calling SHA256.
	if _, seekErr := r.Seek(15, io.SeekStart); seekErr != nil {
		t.Fatalf("Seek failed: %v", seekErr)
	}
	gotHash, err := SHA256(r)
	sum := sha256.Sum256(payload)
	if err != nil || gotHash != hex.EncodeToString(sum[:]) {
		t.Fatalf("SHA256 = (%q, %v)", gotHash, err)
	}

	pos, err := r.Seek(0, io.SeekCurrent)
	if err != nil || pos != 0 {
		t.Fatalf("expected cursor at 0, got %d (err=%v)", pos, err)
	}

	if _, hmacErr := HMACSHA256(r, nil); hmacErr == nil {
		t.Fatal("expected error for empty HMAC key")
	}
	key := []byte("secret-key")
	gotMAC, err := HMACSHA256(r, key)
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(payload)
	if err != nil || gotMAC != hex.EncodeToString(mac.Sum(nil)) {
		t.Fatalf("HMACSHA256 = (%q, %v)", gotMAC, err)
	}

	// Read error resets cursor back to 0.
	fr := &failingReadSeeker{}
	if _, err := SHA256(fr); err == nil {
		t.Fatal("expected read error from SHA256")
	}
	if fr.pos != 0 {
		t.Errorf("expected SHA256 cursor reset to 0 on read error, got %d", fr.pos)
	}
}
