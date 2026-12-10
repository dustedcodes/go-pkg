package sig

import (
	"bytes"
	"crypto"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestKnownAnswers uses RFC 4231 test cases 1 (20-byte key) and 6 (131-byte key, longer
// than the hash block size, so the key is hashed first) for SHA-2. The SHA-512/256 and
// SHA-3 values were computed independently with OpenSSL 4.1 (`openssl mac -digest <alg>`);
// its SHA-2 output matches RFC 4231.
func TestKnownAnswers(t *testing.T) {
	tc1Key, tc1Msg := bytes.Repeat([]byte{0x0b}, 20), []byte("Hi There")
	tc6Key, tc6Msg := bytes.Repeat([]byte{0xaa}, 131), []byte("Test Using Larger Than Block-Size Key - Hash Key First")
	for _, tc := range []struct {
		alg      crypto.Hash
		tc1, tc6 string
	}{
		{
			crypto.SHA256,
			"b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
			"60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
		},
		{
			crypto.SHA384,
			"afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59cfaea9ea9076ede7f4af152e8b2fa9cb6",
			"4ece084485813e9088d2c63a041bc5b44f9ef1012a2b588f3cd11f05033ac4c60c2ef6ab4030fe8296248df163f44952",
		},
		{
			crypto.SHA512,
			"87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854",
			"80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f3526b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598",
		},
		{
			crypto.SHA512_256,
			"9f9126c3d9c3c330d760425ca8a217e31feae31bfe70196ff81642b868402eab",
			"87123c45f7c537a404f8f47cdbedda1fc9bec60eeb971982ce7ef10e774e6539",
		},
		{
			crypto.SHA3_256,
			"ba85192310dffa96e2a3a40e69774351140bb7185e1202cdcc917589f95e16bb",
			"ed73a374b96c005235f948032f09674a58c0ce555cfc1f223b02356560312c3b",
		},
		{
			crypto.SHA3_384,
			"68d2dcf7fd4ddd0a2240c8a437305f61fb7334cfb5d0226e1bc27dc10a2e723a20d370b47743130e26ac7e3d532886bd",
			"0fc19513bf6bd878037016706a0e57bc528139836b9a42c3d419e498e0e1fb9616fd669138d33a1105e07c72b6953bcc",
		},
		{
			crypto.SHA3_512,
			"eb3fbd4b2eaab8f5c504bd3a41465aacec15770a7cabac531e482f860b5ec7ba47ccb2c6f2afce8f88d22b6dc61380f23a668fd3888bb80537c0a0b86407689e",
			"00f751a9e50695b090ed6911a4b65524951cdc15a73a5d58bb55215ea2cd839ac79d2b44a39bafab27e83fde9e11f6340b11d991b1b91bf2eee7fc872426c3a4",
		},
	} {
		t.Run(tc.alg.String(), func(t *testing.T) {
			for _, v := range []struct {
				key, msg []byte
				want     string
			}{{tc1Key, tc1Msg, tc.tc1}, {tc6Key, tc6Msg, tc.tc6}} {
				s := mustSigner(t, tc.alg, v.key)
				got, err := s.SignHex(v.msg)
				if err != nil || got != v.want {
					t.Fatalf("SignHex = (%s, %v), want %s", got, err, v.want)
				}
				if rgot, err := s.SignReader(bytes.NewReader(v.msg)); err != nil || hex.EncodeToString(rgot) != v.want {
					t.Fatalf("SignReader = (%x, %v), want %s", rgot, err, v.want)
				}
				want := mustHex(t, v.want)
				if !s.Verify(v.msg, want) || !s.VerifyHex(v.msg, v.want) || !s.VerifyHex(v.msg, strings.ToUpper(v.want)) {
					t.Fatal("Verify/VerifyHex rejected the known answer")
				}
				if ok, err := s.VerifyReader(bytes.NewReader(v.msg), want); !ok || err != nil {
					t.Fatalf("VerifyReader = (%v, %v), want (true, nil)", ok, err)
				}
			}
		})
	}
}

func TestNewRejectsUnsupportedHash(t *testing.T) {
	key := bytes.Repeat([]byte{1}, 32)
	for _, alg := range []crypto.Hash{0, crypto.MD5, crypto.SHA1, crypto.SHA224, crypto.SHA512_224, crypto.BLAKE2b_256, crypto.Hash(999)} {
		if s, err := New(alg, key); !errors.Is(err, ErrUnsupportedHash) || s != nil {
			t.Errorf("New(%v) = (%v, %v), want (nil, ErrUnsupportedHash)", alg, s, err)
		}
	}
}

func TestNewKeyLength(t *testing.T) {
	for _, n := range []int{0, 1, MinKeyLength - 1} {
		if s, err := New(crypto.SHA256, make([]byte, n)); !errors.Is(err, ErrKeyTooShort) || s != nil {
			t.Errorf("New(%d-byte key) = (%v, %v), want (nil, ErrKeyTooShort)", n, s, err)
		}
	}
	if _, err := New(crypto.SHA256, nil); !errors.Is(err, ErrKeyTooShort) {
		t.Errorf("New(nil key) err = %v, want ErrKeyTooShort", err)
	}
	for _, n := range []int{MinKeyLength, 64, 1000} {
		if _, err := New(crypto.SHA256, make([]byte, n)); err != nil {
			t.Errorf("New(%d-byte key) failed: %v", n, err)
		}
	}
}

func TestKeyIsCopied(t *testing.T) {
	key := bytes.Repeat([]byte{0x42}, 32)
	s := mustSigner(t, crypto.SHA256, key)
	before, err := s.Sign([]byte("msg"))
	if err != nil {
		t.Fatal(err)
	}
	clear(key)
	if after, err := s.Sign([]byte("msg")); err != nil || !bytes.Equal(before, after) {
		t.Fatal("changing the caller's key slice changed the Signer's signatures")
	}
}

func TestVerifyRejects(t *testing.T) {
	s := mustSigner(t, crypto.SHA256, bytes.Repeat([]byte{0x42}, 32))
	other := mustSigner(t, crypto.SHA256, bytes.Repeat([]byte{0x43}, 32))
	msg := []byte("webhook payload")
	mac, err := s.Sign(msg)
	if err != nil {
		t.Fatal(err)
	}

	for i := range len(mac) * 8 {
		flipped := bytes.Clone(mac)
		flipped[i/8] ^= 1 << (i % 8)
		if s.Verify(msg, flipped) {
			t.Fatalf("Verify accepted a signature with bit %d flipped", i)
		}
	}
	for name, sig := range map[string][]byte{
		"nil":       nil,
		"empty":     {},
		"truncated": mac[:len(mac)-1],
		"extended":  append(bytes.Clone(mac), 0),
	} {
		if s.Verify(msg, sig) {
			t.Errorf("Verify accepted %s signature", name)
		}
	}
	if s.Verify([]byte("webhook payloae"), mac) || s.Verify(nil, mac) {
		t.Error("Verify accepted a signature for a different message")
	}
	if other.Verify(msg, mac) {
		t.Error("Verify accepted a signature made with another key")
	}
	if alg384 := mustSigner(t, crypto.SHA384, bytes.Repeat([]byte{0x42}, 32)); alg384.Verify(msg, mac) {
		t.Error("Verify accepted a signature made with another hash function")
	}

	hexMAC := hex.EncodeToString(mac)
	for name, hexSig := range map[string]string{
		"empty":     "",
		"not hex":   "not-hex",
		"odd":       hexMAC[1:],
		"prefixed":  "sha256=" + hexMAC,
		"spaces":    " " + hexMAC,
		"truncated": hexMAC[:len(hexMAC)-2],
	} {
		if s.VerifyHex(msg, hexSig) {
			t.Errorf("VerifyHex accepted %s signature %q", name, hexSig)
		}
	}
	if ok, err := s.VerifyReader(bytes.NewReader(msg), mac[1:]); ok || err != nil {
		t.Errorf("VerifyReader(truncated) = (%v, %v), want (false, nil)", ok, err)
	}
}

func TestEmptyMessage(t *testing.T) {
	s := mustSigner(t, crypto.SHA256, bytes.Repeat([]byte{0x42}, 32))
	mac, err := s.Sign(nil)
	if err != nil || len(mac) != 32 {
		t.Fatalf("Sign(nil) = (%x, %v), want a 32-byte MAC", mac, err)
	}
	if empty, err := s.Sign([]byte{}); err != nil || !bytes.Equal(empty, mac) || !s.Verify(nil, mac) {
		t.Fatal("nil and empty messages must sign and verify identically")
	}
}

func TestReaderErrors(t *testing.T) {
	s := mustSigner(t, crypto.SHA256, bytes.Repeat([]byte{0x42}, 32))
	readErr := errors.New("boom")

	if _, err := s.SignReader(nil); !errors.Is(err, ErrNilReader) {
		t.Errorf("SignReader(nil) err = %v, want ErrNilReader", err)
	}
	if ok, err := s.VerifyReader(nil, []byte("x")); ok || !errors.Is(err, ErrNilReader) {
		t.Errorf("VerifyReader(nil) = (%v, %v), want (false, ErrNilReader)", ok, err)
	}
	failing := io.MultiReader(strings.NewReader("partial"), iotest.ErrReader(readErr))
	if _, err := s.SignReader(failing); !errors.Is(err, ErrRead) || !errors.Is(err, readErr) {
		t.Errorf("SignReader(failing) err = %v, want ErrRead wrapping the read error", err)
	}
	mac, err := s.Sign([]byte("partial"))
	if err != nil {
		t.Fatal(err)
	}
	failing = io.MultiReader(strings.NewReader("partial"), iotest.ErrReader(readErr))
	if ok, err := s.VerifyReader(failing, mac); ok || !errors.Is(err, ErrRead) {
		t.Errorf("VerifyReader(failing) = (%v, %v), want (false, ErrRead): a partial read must not verify", ok, err)
	}
}

func TestSignReaderStreams(t *testing.T) {
	s := mustSigner(t, crypto.SHA256, bytes.Repeat([]byte{0x42}, 32))

	// Byte-at-a-time reads must produce the same MAC as one Write.
	msg := []byte("streamed one byte at a time")
	want, err := s.Sign(msg)
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.SignReader(iotest.OneByteReader(bytes.NewReader(msg)))
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("SignReader(one-byte reads) = (%x, %v), want %x", got, err, want)
	}

	// A large stream is consumed without being buffered first.
	const size = 8 << 20
	want, err = s.Sign(bytes.Repeat([]byte{'z'}, size))
	if err != nil {
		t.Fatal(err)
	}
	got, err = s.SignReader(io.LimitReader(repeatReader('z'), size))
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("SignReader(8 MiB stream) = (%x, %v), want %x", got, err, want)
	}
}

// repeatReader is an endless reader of one byte value.
type repeatReader byte

func (r repeatReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = byte(r)
	}
	return len(p), nil
}

func TestUninitialized(t *testing.T) {
	var nilSigner *Signer
	for name, s := range map[string]*Signer{"nil": nilSigner, "zero": {}} {
		t.Run(name, func(t *testing.T) {
			if _, err := s.Sign([]byte("m")); !errors.Is(err, ErrUninitialized) {
				t.Errorf("Sign err = %v, want ErrUninitialized", err)
			}
			if _, err := s.SignHex([]byte("m")); !errors.Is(err, ErrUninitialized) {
				t.Errorf("SignHex err = %v, want ErrUninitialized", err)
			}
			if _, err := s.SignReader(strings.NewReader("m")); !errors.Is(err, ErrUninitialized) {
				t.Errorf("SignReader err = %v, want ErrUninitialized", err)
			}
			if s.Verify([]byte("m"), make([]byte, 32)) || s.VerifyHex([]byte("m"), strings.Repeat("00", 32)) {
				t.Error("Verify/VerifyHex returned true")
			}
			if ok, err := s.VerifyReader(strings.NewReader("m"), nil); ok || !errors.Is(err, ErrUninitialized) {
				t.Errorf("VerifyReader = (%v, %v), want (false, ErrUninitialized)", ok, err)
			}
		})
	}
}

func TestConcurrent(t *testing.T) {
	s := mustSigner(t, crypto.SHA256, bytes.Repeat([]byte{0x42}, 32))
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Go(func() {
			for j := range 50 {
				msg := fmt.Appendf(nil, "%d-%d", i, j)
				mac, err := s.Sign(msg)
				if err != nil || !s.Verify(msg, mac) {
					t.Errorf("Sign/Verify(%q) failed: %v", msg, err)
					return
				}
			}
		})
	}
	wg.Wait()
}

func FuzzVerifyHex(f *testing.F) {
	s := mustSigner(f, crypto.SHA256, bytes.Repeat([]byte{0x42}, 32))
	valid, err := s.SignHex([]byte("payload"))
	if err != nil {
		f.Fatal(err)
	}
	f.Add([]byte("payload"), valid)
	f.Add([]byte("payload"), strings.ToUpper(valid))
	f.Add([]byte{}, "")
	f.Add([]byte("x"), "zz")

	f.Fuzz(func(t *testing.T, msg []byte, hexSig string) {
		if !s.VerifyHex(msg, hexSig) {
			return
		}
		// Accepted signatures must be exactly the MAC of msg, in either hex case.
		want, err := s.SignHex(msg)
		if err != nil || !strings.EqualFold(hexSig, want) || len(hexSig) != len(want) {
			t.Fatalf("VerifyHex(%q, %q) accepted a signature other than %q", msg, hexSig, want)
		}
	})
}

// mustSigner returns a Signer or fails the test.
func mustSigner(tb testing.TB, alg crypto.Hash, key []byte) *Signer {
	tb.Helper()
	s, err := New(alg, key)
	if err != nil {
		tb.Fatalf("New(%v) failed: %v", alg, err)
	}
	return s
}
