package vault

import (
	"bytes"
	"crypto/rand"
	"errors"
	"testing"
)

var testParams = Params{Iterations: MinIterations, ChunkSize: MinChunkSize}

var pw = []byte("correct horse battery staple")

func encrypt(t *testing.T, plain []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := Encrypt(&buf, bytes.NewReader(plain), pw, testParams); err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	return buf.Bytes()
}

func decrypt(ct []byte, password []byte) ([]byte, error) {
	var out bytes.Buffer
	_, err := Decrypt(&out, bytes.NewReader(ct), password)
	return out.Bytes(), err
}

func randBytes(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

func TestRoundTripSizes(t *testing.T) {
	cs := testParams.ChunkSize
	for _, n := range []int{0, 1, 100, cs - 1, cs, cs + 1, 3 * cs, 3*cs + 17, 10*cs + 5} {
		plain := randBytes(n)
		ct := encrypt(t, plain)
		chunks := (n + cs - 1) / cs // a full final chunk is flagged final; no empty trailer
		if chunks == 0 {
			chunks = 1 // empty input still gets one authenticated (empty) chunk
		}
		if want := HeaderSize + n + chunks*TagSize; len(ct) != want {
			t.Errorf("size %d: ciphertext %d bytes, want %d", n, len(ct), want)
		}
		got, err := decrypt(ct, pw)
		if err != nil {
			t.Fatalf("size %d: decrypt: %v", n, err)
		}
		if !bytes.Equal(got, plain) {
			t.Fatalf("size %d: roundtrip mismatch", n)
		}
	}
}

func TestRandomSaltAndNonce(t *testing.T) {
	plain := []byte("same input")
	a, b := encrypt(t, plain), encrypt(t, plain)
	if bytes.Equal(a[14:37], b[14:37]) || bytes.Equal(a[HeaderSize:], b[HeaderSize:]) {
		t.Fatal("two encryptions of the same input must differ")
	}
}

func TestWrongPassword(t *testing.T) {
	ct := encrypt(t, []byte("secret"))
	if _, err := decrypt(ct, []byte("wrong")); !errors.Is(err, ErrWrongPassword) {
		t.Fatalf("got %v, want ErrWrongPassword", err)
	}
}

func TestTamperEveryRegion(t *testing.T) {
	plain := randBytes(2*testParams.ChunkSize + 300)
	ct := encrypt(t, plain)
	// Flip one bit at a selection of offsets covering header, chunk bodies and tags.
	// (Offset 9 is the low byte of the iteration count; flipping a high byte
	// is also detected but costs millions of PBKDF2 rounds first.)
	offsets := []int{5, 9, 12, 20, 33, 40, HeaderSize, HeaderSize + 500, HeaderSize + testParams.ChunkSize + 3,
		HeaderSize + testParams.ChunkSize + TagSize + 10, len(ct) - 1, len(ct) - TagSize - 1}
	for _, off := range offsets {
		bad := append([]byte(nil), ct...)
		bad[off] ^= 0x01
		out, err := decrypt(bad, pw)
		if err == nil {
			t.Fatalf("offset %d: tampering not detected", off)
		}
		if off >= HeaderSize && len(out) >= len(plain) {
			t.Fatalf("offset %d: full plaintext released despite tampering", off)
		}
	}
}

func TestMagicAndVersion(t *testing.T) {
	ct := encrypt(t, []byte("x"))
	bad := append([]byte(nil), ct...)
	bad[0] = 'X'
	if _, err := decrypt(bad, pw); !errors.Is(err, ErrNotVault) {
		t.Fatalf("bad magic: %v", err)
	}
	bad = append([]byte(nil), ct...)
	bad[4] = 9
	if _, err := decrypt(bad, pw); err == nil {
		t.Fatal("unknown version accepted")
	}
	if _, err := decrypt([]byte("CRG"), pw); !errors.Is(err, ErrNotVault) {
		t.Fatalf("short input: %v", err)
	}
}

func TestTruncation(t *testing.T) {
	cs := testParams.ChunkSize
	plain := randBytes(3 * cs)
	ct := encrypt(t, plain)
	seg := cs + TagSize
	cuts := map[string]int{
		"header only":           HeaderSize,
		"on chunk boundary":     HeaderSize + seg,
		"two chunks":            HeaderSize + 2*seg,
		"mid chunk":             HeaderSize + seg + 100,
		"missing last tag byte": len(ct) - 1,
	}
	for name, n := range cuts {
		if _, err := decrypt(ct[:n], pw); !errors.Is(err, ErrTampered) {
			t.Errorf("%s: got %v, want ErrTampered", name, err)
		}
	}
}

func TestAppendedDataAndReorder(t *testing.T) {
	cs := testParams.ChunkSize
	ct := encrypt(t, randBytes(2*cs+10))
	if _, err := decrypt(append(append([]byte(nil), ct...), 0x00), pw); !errors.Is(err, ErrTampered) {
		t.Errorf("appended byte: %v", err)
	}
	seg := cs + TagSize
	swapped := append([]byte(nil), ct...)
	copy(swapped[HeaderSize:], ct[HeaderSize+seg:HeaderSize+2*seg])
	copy(swapped[HeaderSize+seg:], ct[HeaderSize:HeaderSize+seg])
	if _, err := decrypt(swapped, pw); !errors.Is(err, ErrTampered) {
		t.Errorf("reordered chunks: %v", err)
	}
	// Exactly-full final chunk: dropping it must not look like a clean end.
	full := encrypt(t, randBytes(2*cs))
	if _, err := decrypt(full[:HeaderSize+seg], pw); !errors.Is(err, ErrTampered) {
		t.Errorf("dropped full final chunk: %v", err)
	}
}

func TestHeaderSpliceDetected(t *testing.T) {
	// Same password, different file: swapping headers must fail (header is AAD).
	a := encrypt(t, []byte("file a contents"))
	b := encrypt(t, []byte("file b contents"))
	spliced := append(append([]byte(nil), a[:HeaderSize]...), b[HeaderSize:]...)
	if _, err := decrypt(spliced, pw); !errors.Is(err, ErrTampered) {
		t.Fatalf("spliced header: %v", err)
	}
}

func TestVerifyAndParams(t *testing.T) {
	plain := randBytes(5000)
	h, n, err := Verify(bytes.NewReader(encrypt(t, plain)), pw)
	if err != nil || n != int64(len(plain)) || h.Iterations != MinIterations || h.ChunkSize != MinChunkSize {
		t.Fatalf("verify: %v n=%d h=%+v", err, n, h)
	}
	var buf bytes.Buffer
	if err := Encrypt(&buf, bytes.NewReader(nil), pw, Params{Iterations: 5, ChunkSize: MinChunkSize}); err == nil {
		t.Error("too few iterations accepted")
	}
	if err := Encrypt(&buf, bytes.NewReader(nil), nil, testParams); err == nil {
		t.Error("empty password accepted")
	}
}

func TestPBKDF2KnownAnswer(t *testing.T) {
	// RFC 7914 section 11 test vector for PBKDF2-HMAC-SHA256, c=1, dkLen=64.
	enc, chk, err := deriveKeys([]byte("passwd"), []byte("salt"), 1)
	if err != nil {
		t.Fatal(err)
	}
	got := append(enc, chk...)
	want := []byte{
		0x55, 0xac, 0x04, 0x6e, 0x56, 0xe3, 0x08, 0x9f, 0xec, 0x16, 0x91, 0xc2, 0x25, 0x44, 0xb6, 0x05,
		0xf9, 0x41, 0x85, 0x21, 0x6d, 0xde, 0x04, 0x65, 0xe6, 0x8b, 0x9d, 0x57, 0xc2, 0x0d, 0xac, 0xbc,
		0x49, 0xca, 0x9c, 0xcc, 0xf1, 0x79, 0xb6, 0x45, 0x99, 0x16, 0x64, 0xb3, 0x9d, 0x77, 0xef, 0x31,
		0x7c, 0x71, 0xb8, 0x45, 0xb1, 0xe3, 0x0b, 0xd5, 0x09, 0x11, 0x20, 0x41, 0xd3, 0xa1, 0x97, 0x83,
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("PBKDF2 mismatch:\n got %x\nwant %x", got, want)
	}
}
