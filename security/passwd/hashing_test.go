package passwd

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/argon2"
)

// fastParams are the cheapest allowed parameters, keeping tests fast.
var fastParams = Argon2Params{MemoryKiB: minArgon2MemKiB, Time: 1, Threads: 1, KeyLen: 16}

// knownAnswer is "password" hashed with salt "somesalt", m=1024, t=2, p=2, and a 32-byte
// key, computed independently with OpenSSL 4.1's ARGON2ID KDF:
//
//	openssl kdf -keylen 32 -kdfopt pass:password -kdfopt salt:somesalt \
//	  -kdfopt iter:2 -kdfopt memcost:1024 -kdfopt lanes:2 ARGON2ID
const knownAnswer = "$argon2id$v=19$m=1024,t=2,p=2$c29tZXNhbHQ$kEfNQbPvk6Q7hokW6Jrvn1Mjb9kdT/I7OXVDKsviazk"

func mustHasher(tb testing.TB, p Argon2Params) *Hasher {
	tb.Helper()
	h, err := NewHasher(p)
	if err != nil {
		tb.Fatalf("NewHasher(%+v) failed: %v", p, err)
	}
	return h
}

func mustHash(tb testing.TB, h *Hasher, password string) string {
	tb.Helper()
	encoded, err := h.Hash(password)
	if err != nil {
		tb.Fatalf("Hash failed: %v", err)
	}
	return encoded
}

func b64(b []byte) string { return base64.RawStdEncoding.EncodeToString(b) }

func TestKnownAnswer(t *testing.T) {
	h := mustHasher(t, Argon2Params{MemoryKiB: 1024, Time: 2, Threads: 2, KeyLen: 32})

	needsUpgrade, err := h.Verify("password", knownAnswer)
	if err != nil || needsUpgrade {
		t.Fatalf("Verify(known answer) = (%v, %v), want (false, nil)", needsUpgrade, err)
	}
	if _, err := h.Verify("Password", knownAnswer); !errors.Is(err, ErrMismatch) {
		t.Fatalf("Verify(wrong password) err = %v, want ErrMismatch", err)
	}
	// The default hasher accepts it but asks for an upgrade to the default parameters.
	if needsUpgrade, err := Verify("password", knownAnswer); err != nil || !needsUpgrade {
		t.Fatalf("package Verify(known answer) = (%v, %v), want (true, nil)", needsUpgrade, err)
	}
}

func TestHashFormat(t *testing.T) {
	h := mustHasher(t, Argon2Params{MemoryKiB: 2048, Time: 2, Threads: 3, KeyLen: 24})
	encoded := mustHash(t, h, "correct horse")

	fields := strings.Split(encoded, "$")
	if len(fields) != 6 || fields[0] != "" || fields[1] != "argon2id" || fields[2] != "v=19" || fields[3] != "m=2048,t=2,p=3" {
		t.Fatalf("Hash = %q, want $argon2id$v=19$m=2048,t=2,p=3$<salt>$<hash>", encoded)
	}
	salt, err := base64.RawStdEncoding.Strict().DecodeString(fields[4])
	if err != nil || len(salt) != saltLen {
		t.Fatalf("salt %q: %d bytes, err %v; want %d bytes", fields[4], len(salt), err, saltLen)
	}
	// Recompute with the argon2 API's own argument order, so a swapped parameter is caught.
	want := argon2.IDKey([]byte("correct horse"), salt, 2, 2048, 3, 24)
	if fields[5] != b64(want) {
		t.Fatalf("hash %q, want %q", fields[5], b64(want))
	}
	if other := mustHash(t, h, "correct horse"); other == encoded {
		t.Fatal("two hashes of the same password are identical; salt is not random")
	}
}

func TestRoundTripAtBounds(t *testing.T) {
	for _, p := range []Argon2Params{
		fastParams,
		{MemoryKiB: minArgon2MemKiB, Time: 1, Threads: maxArgon2Threads, KeyLen: maxArgon2KeyLen},
		{MemoryKiB: minArgon2MemKiB, Time: maxArgon2Time, Threads: 1, KeyLen: minArgon2KeyLen},
	} {
		t.Run(fmt.Sprintf("%+v", p), func(t *testing.T) {
			h := mustHasher(t, p)
			encoded := mustHash(t, h, "pässwörd 🔑")
			if len(encoded) > maxEncodedHashLen {
				t.Fatalf("encoded hash is %d bytes, over maxEncodedHashLen %d", len(encoded), maxEncodedHashLen)
			}
			if needsUpgrade, err := h.Verify("pässwörd 🔑", encoded); err != nil || needsUpgrade {
				t.Fatalf("Verify = (%v, %v), want (false, nil)", needsUpgrade, err)
			}
		})
	}
}

func TestDefaultHasher(t *testing.T) {
	encoded, err := Hash("correct horse")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(encoded, "$argon2id$v=19$m=65536,t=3,p=2$") {
		t.Fatalf("Hash = %q, want default parameters m=65536,t=3,p=2", encoded)
	}
	for name, verify := range map[string]func(string, string) (bool, error){
		"package":    Verify,
		"zero value": (&Hasher{}).Verify,
		"explicit":   mustHasher(t, DefaultArgon2Params()).Verify,
	} {
		if needsUpgrade, err := verify("correct horse", encoded); err != nil || needsUpgrade {
			t.Errorf("%s Verify = (%v, %v), want (false, nil)", name, needsUpgrade, err)
		}
	}
}

func TestNeedsUpgrade(t *testing.T) {
	old := mustHasher(t, fastParams)
	encoded := mustHash(t, old, "pw")

	for name, tc := range map[string]struct {
		params Argon2Params
		want   bool
	}{
		"same params":   {fastParams, false},
		"more memory":   {Argon2Params{MemoryKiB: 2048, Time: 1, Threads: 1, KeyLen: 16}, true},
		"more time":     {Argon2Params{MemoryKiB: 1024, Time: 2, Threads: 1, KeyLen: 16}, true},
		"more threads":  {Argon2Params{MemoryKiB: 1024, Time: 1, Threads: 2, KeyLen: 16}, true},
		"longer key":    {Argon2Params{MemoryKiB: 1024, Time: 1, Threads: 1, KeyLen: 32}, true},
		"lower targets": {Argon2Params{MemoryKiB: 1024, Time: 1, Threads: 1, KeyLen: 16}, false},
	} {
		t.Run(name, func(t *testing.T) {
			needsUpgrade, err := mustHasher(t, tc.params).Verify("pw", encoded)
			if err != nil || needsUpgrade != tc.want {
				t.Fatalf("Verify = (%v, %v), want (%v, nil)", needsUpgrade, err, tc.want)
			}
		})
	}
	// A mismatch never reports needsUpgrade.
	if needsUpgrade, err := mustHasher(t, DefaultArgon2Params()).Verify("wrong", encoded); !errors.Is(err, ErrMismatch) || needsUpgrade {
		t.Fatalf("Verify(wrong) = (%v, %v), want (false, ErrMismatch)", needsUpgrade, err)
	}
}

func TestArgon2ParamsValidate(t *testing.T) {
	valid := []Argon2Params{
		DefaultArgon2Params(),
		{MemoryKiB: minArgon2MemKiB, Time: minArgon2Time, Threads: minArgon2Threads, KeyLen: minArgon2KeyLen},
		{MemoryKiB: maxArgon2MemKiB, Time: maxArgon2Time, Threads: maxArgon2Threads, KeyLen: maxArgon2KeyLen},
	}
	for _, p := range valid {
		if err := p.Validate(); err != nil {
			t.Errorf("Validate(%+v) = %v, want nil", p, err)
		}
	}
	d := DefaultArgon2Params()
	for name, p := range map[string]Argon2Params{
		"zero":         {},
		"memory low":   {MemoryKiB: minArgon2MemKiB - 1, Time: d.Time, Threads: d.Threads, KeyLen: d.KeyLen},
		"memory high":  {MemoryKiB: maxArgon2MemKiB + 1, Time: d.Time, Threads: d.Threads, KeyLen: d.KeyLen},
		"time zero":    {MemoryKiB: d.MemoryKiB, Time: 0, Threads: d.Threads, KeyLen: d.KeyLen},
		"time high":    {MemoryKiB: d.MemoryKiB, Time: maxArgon2Time + 1, Threads: d.Threads, KeyLen: d.KeyLen},
		"threads zero": {MemoryKiB: d.MemoryKiB, Time: d.Time, Threads: 0, KeyLen: d.KeyLen},
		"threads high": {MemoryKiB: d.MemoryKiB, Time: d.Time, Threads: maxArgon2Threads + 1, KeyLen: d.KeyLen},
		"key short":    {MemoryKiB: d.MemoryKiB, Time: d.Time, Threads: d.Threads, KeyLen: minArgon2KeyLen - 1},
		"key long":     {MemoryKiB: d.MemoryKiB, Time: d.Time, Threads: d.Threads, KeyLen: maxArgon2KeyLen + 1},
	} {
		t.Run(name, func(t *testing.T) {
			if err := p.Validate(); !errors.Is(err, ErrInvalidParams) {
				t.Errorf("Validate = %v, want ErrInvalidParams", err)
			}
			if h, err := NewHasher(p); !errors.Is(err, ErrInvalidParams) || h != nil {
				t.Errorf("NewHasher = (%v, %v), want (nil, ErrInvalidParams)", h, err)
			}
		})
	}
}

func TestPasswordLimits(t *testing.T) {
	h := mustHasher(t, fastParams)
	encoded := mustHash(t, h, "pw")

	if _, err := h.Hash(""); !errors.Is(err, ErrEmptyPassword) {
		t.Errorf("Hash(\"\") err = %v, want ErrEmptyPassword", err)
	}
	if _, err := h.Verify("", encoded); !errors.Is(err, ErrEmptyPassword) {
		t.Errorf("Verify(\"\") err = %v, want ErrEmptyPassword", err)
	}

	longest := strings.Repeat("a", MaxPasswordBytes)
	if _, err := h.Verify(longest, mustHash(t, h, longest)); err != nil {
		t.Errorf("Hash/Verify at MaxPasswordBytes failed: %v", err)
	}
	tooLong := longest + "a"
	if _, err := h.Hash(tooLong); !errors.Is(err, ErrPasswordExceedsMaxBytes) {
		t.Errorf("Hash(MaxPasswordBytes+1) err = %v, want ErrPasswordExceedsMaxBytes", err)
	}
	// Checked before the stored hash is even parsed.
	if _, err := h.Verify(tooLong, "garbage"); !errors.Is(err, ErrPasswordExceedsMaxBytes) {
		t.Errorf("Verify(MaxPasswordBytes+1) err = %v, want ErrPasswordExceedsMaxBytes", err)
	}
}

func TestNilHasher(t *testing.T) {
	var h *Hasher
	if _, err := h.Hash("pw"); !errors.Is(err, ErrUninitialized) {
		t.Errorf("nil Hash err = %v, want ErrUninitialized", err)
	}
	if _, err := h.Verify("pw", knownAnswer); !errors.Is(err, ErrUninitialized) {
		t.Errorf("nil Verify err = %v, want ErrUninitialized", err)
	}
}

func TestVerifyRejectsInvalidHashes(t *testing.T) {
	salt16, key16 := bytes.Repeat([]byte{1}, 16), bytes.Repeat([]byte{2}, 16)
	valid := encodeHash(fastParams, salt16, key16)
	prefix := "$argon2id$v=19$"
	tail := "$" + b64(salt16) + "$" + b64(key16)

	for name, encoded := range map[string]string{
		"empty":              "",
		"too long":           valid + strings.Repeat("A", maxEncodedHashLen),
		"argon2i":            strings.Replace(valid, "argon2id", "argon2i", 1),
		"version 16":         strings.Replace(valid, "v=19", "v=16", 1),
		"no version":         "$argon2id$m=1024,t=1,p=1" + tail,
		"missing hash":       prefix + "m=1024,t=1,p=1$" + b64(salt16),
		"extra field":        valid + "$AAAA",
		"trailing dollar":    valid + "$",
		"param order":        prefix + "t=1,m=1024,p=1" + tail,
		"missing param":      prefix + "m=1024,t=1" + tail,
		"extra param":        prefix + "m=1024,t=1,p=1,k=1" + tail,
		"leading zero":       prefix + "m=01024,t=1,p=1" + tail,
		"plus sign":          prefix + "m=+1024,t=1,p=1" + tail,
		"space":              prefix + "m=1024, t=1,p=1" + tail,
		"memory low":         prefix + "m=1023,t=1,p=1" + tail,
		"memory high":        prefix + "m=1048577,t=1,p=1" + tail,
		"memory overflow":    prefix + "m=4294967296,t=1,p=1" + tail,
		"time zero":          prefix + "m=1024,t=0,p=1" + tail,
		"time high":          prefix + "m=1024,t=65,p=1" + tail,
		"threads zero":       prefix + "m=1024,t=1,p=0" + tail,
		"threads high":       prefix + "m=1024,t=1,p=65" + tail,
		"threads overflow":   prefix + "m=1024,t=1,p=256" + tail,
		"salt too short":     encodeHash(fastParams, make([]byte, minSaltLen-1), key16),
		"salt too long":      encodeHash(fastParams, make([]byte, maxSaltLen+1), key16),
		"key too short":      encodeHash(fastParams, salt16, make([]byte, minArgon2KeyLen-1)),
		"key too long":       encodeHash(fastParams, salt16, make([]byte, maxArgon2KeyLen+1)),
		"padded base64":      valid + "==",
		"url-safe base64":    prefix + "m=1024,t=1,p=1$" + b64(salt16) + "$" + strings.Repeat("_", 22),
		"non-canonical bits": valid[:len(valid)-1] + "B",
		"CR in salt":         prefix + "m=1024,t=1,p=1$" + b64(salt16)[:4] + "\r" + b64(salt16)[4:] + "$" + b64(key16),
		"LF in hash":         valid[:len(valid)-4] + "\n" + valid[len(valid)-4:],
		"trailing newline":   valid + "\n",
		"leading space":      " " + valid,
		"no leading dollar":  valid[1:],
		"legacy format":      "argon2id/65536/3/2/32." + base64.StdEncoding.EncodeToString(salt16) + "." + base64.StdEncoding.EncodeToString(key16),
	} {
		t.Run(name, func(t *testing.T) {
			needsUpgrade, err := Verify("pw", encoded)
			if !errors.Is(err, ErrInvalidHash) || needsUpgrade {
				t.Fatalf("Verify(%q) = (%v, %v), want (false, ErrInvalidHash)", encoded, needsUpgrade, err)
			}
		})
	}
	// The unmodified string is well-formed: a wrong password is a mismatch, not invalid.
	if _, err := Verify("pw", valid); !errors.Is(err, ErrMismatch) {
		t.Fatalf("Verify(valid) err = %v, want ErrMismatch", err)
	}
}

func TestErrorsDoNotLeakSecrets(t *testing.T) {
	h := mustHasher(t, fastParams)
	encoded := mustHash(t, h, "hunter2-secret")
	for _, err := range []error{
		func() error { _, err := h.Verify("wrong-secret", encoded); return err }(),
		func() error { _, err := h.Verify("hunter2-secret", encoded+"x"); return err }(),
	} {
		if msg := err.Error(); strings.Contains(msg, "secret") || strings.Contains(msg, "argon2id$") {
			t.Errorf("error %q leaks the password or stored hash", msg)
		}
	}
}

func TestConcurrent(t *testing.T) {
	h := mustHasher(t, fastParams)
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			for j := range 5 {
				pw := fmt.Sprintf("pw-%d-%d", i, j)
				encoded, err := h.Hash(pw)
				if err != nil {
					t.Errorf("Hash: %v", err)
					return
				}
				if _, err := h.Verify(pw, encoded); err != nil {
					t.Errorf("Verify: %v", err)
					return
				}
			}
		})
	}
	wg.Wait()
}

func FuzzVerify(f *testing.F) {
	const password = "correct horse"
	h := mustHasher(f, fastParams)
	// A fixed salt keeps the seed identical in every fuzz worker process.
	salt := bytes.Repeat([]byte{7}, saltLen)
	valid := encodeHash(fastParams, salt, deriveKey(password, salt, fastParams))
	f.Add(password, valid)
	f.Add(password, knownAnswer)
	f.Add("x", "$argon2id$v=19$m=1024,t=1,p=1$AAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAA")
	f.Add("", "")

	f.Fuzz(func(t *testing.T, pw, encoded string) {
		if p, salt, hash, err := decodeHash(encoded); err == nil {
			if p.Validate() != nil || encodeHash(p, salt, hash) != encoded {
				t.Fatalf("decodeHash accepted non-canonical or out-of-bounds %q", encoded)
			}
		}
		needsUpgrade, err := h.Verify(pw, encoded)
		if err != nil {
			if needsUpgrade {
				t.Fatalf("Verify(%q, %q) reported needsUpgrade with error %v", pw, encoded, err)
			}
			for _, sentinel := range []error{ErrMismatch, ErrInvalidHash, ErrEmptyPassword, ErrPasswordExceedsMaxBytes} {
				if errors.Is(err, sentinel) {
					return
				}
			}
			t.Fatalf("Verify(%q, %q) error %v wraps no expected sentinel", pw, encoded, err)
		}
		// Finding another password or hash that verifies would mean a broken comparison.
		genuine := (pw == password && encoded == valid) || (pw == "password" && encoded == knownAnswer)
		if !genuine {
			t.Fatalf("Verify accepted password %q for hash %q", pw, encoded)
		}
	})
}
