package webfile

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"mime/multipart"
	"strings"
	"testing"
)

type memMultipartFile struct {
	*bytes.Reader
}

func (m *memMultipartFile) Close() error { return nil }

func TestMimeType_SniffsContentNotExtension(t *testing.T) {
	// Attacker uploads HTML disguised with a .png filename.
	payload := []byte("<!DOCTYPE html><html><script>alert(1)</script></html>")
	f := &memMultipartFile{Reader: bytes.NewReader(payload)}
	h := &multipart.FileHeader{Filename: "evil.png", Size: int64(len(payload))}

	got, err := MimeType(f, h)
	if err != nil {
		t.Fatalf("MimeType failed: %v", err)
	}
	if !strings.HasPrefix(got, "text/html") {
		t.Fatalf("expected text/html from content sniffing, got %q", got)
	}

	// Verify cursor was reset to start.
	rest, err := io.ReadAll(f)
	if err != nil {
		t.Fatalf("ReadAll failed: %v", err)
	}
	if !bytes.Equal(rest, payload) {
		t.Fatal("file cursor was not reset to beginning")
	}

	// Empty file should not fail with io.EOF.
	empty := &memMultipartFile{Reader: bytes.NewReader(nil)}
	if _, err := MimeType(empty, &multipart.FileHeader{Filename: "empty.txt"}); err != nil {
		t.Fatalf("MimeType failed on empty file: %v", err)
	}
}

func TestHash_StreamsAndResetsCursor(t *testing.T) {
	payload := bytes.Repeat([]byte("hello world!"), 1024)
	salt := []byte("my-salt")
	f := &memMultipartFile{Reader: bytes.NewReader(payload)}
	h := &multipart.FileHeader{Filename: "doc.txt", Size: int64(len(payload))}

	got, err := Hash(f, h, salt)
	if err != nil {
		t.Fatalf("Hash failed: %v", err)
	}

	expectedSum := sha256.Sum256(append(bytes.Clone(payload), salt...))
	want := hex.EncodeToString(expectedSum[:])
	if got != want {
		t.Fatalf("Hash = %q, want %q", got, want)
	}

	// Verify cursor reset.
	pos, err := f.Seek(0, io.SeekCurrent)
	if err != nil || pos != 0 {
		t.Fatalf("expected file cursor at 0, got %d (err=%v)", pos, err)
	}
}

func TestReadSeekerHelpersSeekToStartBeforeReading(t *testing.T) {
	payload := []byte("<!DOCTYPE html><html><body>hi</body></html>")
	r := bytes.NewReader(payload)
	// Advance cursor partway before calling DetectMimeType / SHA256 / HMACSHA256.
	if _, err := r.Seek(10, io.SeekStart); err != nil {
		t.Fatalf("Seek failed: %v", err)
	}

	ct, err := DetectMimeType(r)
	if err != nil || !strings.HasPrefix(ct, "text/html") {
		t.Fatalf("DetectMimeType = (%q, %v)", ct, err)
	}

	if _, seekErr := r.Seek(15, io.SeekStart); seekErr != nil {
		t.Fatalf("Seek failed: %v", seekErr)
	}
	gotHash, err := SHA256(r)
	sum := sha256.Sum256(payload)
	if err != nil || gotHash != hex.EncodeToString(sum[:]) {
		t.Fatalf("SHA256 = (%q, %v)", gotHash, err)
	}

	if _, hmacErr := HMACSHA256(r, nil); hmacErr == nil {
		t.Fatal("expected error for empty HMAC key")
	}
	mac, err := HMACSHA256(r, []byte("secret-key"))
	if err != nil || len(mac) != 64 {
		t.Fatalf("HMACSHA256 = (%q, %v)", mac, err)
	}
}
