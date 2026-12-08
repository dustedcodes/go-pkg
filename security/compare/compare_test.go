package compare

import "testing"

func Test_Compare_BytesStringsAndNonEmpty(t *testing.T) {
	b1 := []byte{1, 2, 3, 4, 5, 6, 22, 66, 128}
	b2 := []byte{1, 2, 3, 4, 5, 6, 22, 66, 128}
	b3 := []byte{9, 9, 9, 9, 3, 6, 22, 66, 128}

	if !Bytes(b1, b2) || Bytes(b1, b3) {
		t.Error("Bytes comparison failed")
	}
	if !Strings("secret", "secret") || Strings("secret", "other") {
		t.Error("Strings comparison failed")
	}
	if NonEmptyBytes(nil, nil) || NonEmptyBytes([]byte{}, []byte{}) || !NonEmptyBytes(b1, b2) || NonEmptyBytes(b1, b3) {
		t.Error("NonEmptyBytes failed")
	}
	if NonEmptyStrings("", "") || !NonEmptyStrings("a", "a") || NonEmptyStrings("a", "b") {
		t.Error("NonEmptyStrings failed")
	}
}
