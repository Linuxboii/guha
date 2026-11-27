// Package vault implements the guha file format: AES-256-GCM in
// independently authenticated chunks, keyed with PBKDF2-HMAC-SHA256.
//
// File layout (all integers big-endian):
//
//	offset  size  field
//	0       4     magic "CRGH"
//	4       1     format version (1)
//	5       1     KDF id (1 = PBKDF2-HMAC-SHA256)
//	6       4     PBKDF2 iterations
//	10      4     plaintext chunk size in bytes
//	14      16    random salt
//	30      7     random nonce prefix
//	37      16    key check: HMAC-SHA256(check key, bytes 0..36), truncated
//	53      ...   chunks: AES-256-GCM(chunk) || 16-byte tag
//
// PBKDF2 output is 64 bytes: the first 32 are the AES key, the last 32 the
// key-check HMAC key. Chunk i uses the 12-byte nonce
// prefix(7) || uint32(i) || final(1), where final is 1 only on the last
// chunk, and the whole 53-byte header as additional data. This detects
// tampering of any byte, reordering, truncation at any point (including on a
// chunk boundary) and appended data. Every chunk except the last carries
// exactly chunk-size bytes of plaintext; the last may be shorter or empty.
package vault

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
)

const (
	Magic          = "CRGH"
	Version        = 1
	KDFPBKDF2      = 1
	HeaderSize     = 53
	SaltSize       = 16
	NoncePrefixLen = 7
	TagSize        = 16
	checkSize      = 16
	preCheckSize   = HeaderSize - checkSize

	DefaultIterations = 600_000 // OWASP 2023 guidance for PBKDF2-HMAC-SHA256
	MinIterations     = 10_000
	MaxIterations     = 50_000_000
	DefaultChunkSize  = 64 * 1024
	MinChunkSize      = 1024
	MaxChunkSize      = 16 * 1024 * 1024
)

var (
	// ErrNotVault means the input does not start with a guha header.
	ErrNotVault = errors.New("not a guha file (bad magic)")
	// ErrWrongPassword means the key check in the header did not match.
	ErrWrongPassword = errors.New("wrong password, or the header has been modified")
	// ErrTampered means a chunk failed authentication.
	ErrTampered = errors.New("authentication failed: file is corrupted, tampered with, or truncated")
)

// Params controls encryption.
type Params struct {
	Iterations int
	ChunkSize  int
}

// DefaultParams returns the recommended parameters.
func DefaultParams() Params {
	return Params{Iterations: DefaultIterations, ChunkSize: DefaultChunkSize}
}

func (p Params) validate() error {
	if p.Iterations < MinIterations || p.Iterations > MaxIterations {
		return fmt.Errorf("iterations must be between %d and %d", MinIterations, MaxIterations)
	}
	if p.ChunkSize < MinChunkSize || p.ChunkSize > MaxChunkSize {
		return fmt.Errorf("chunk size must be between %d and %d bytes", MinChunkSize, MaxChunkSize)
	}
	return nil
}

// Header is the decoded fixed-size file header.
type Header struct {
	Version     int
	KDF         int
	Iterations  int
	ChunkSize   int
	Salt        [SaltSize]byte
	NoncePrefix [NoncePrefixLen]byte
	Check       [checkSize]byte
	raw         [HeaderSize]byte
}

func (h *Header) encodePre() []byte {
	b := make([]byte, preCheckSize)
	copy(b[0:4], Magic)
	b[4] = byte(h.Version)
	b[5] = byte(h.KDF)
	binary.BigEndian.PutUint32(b[6:10], uint32(h.Iterations))
	binary.BigEndian.PutUint32(b[10:14], uint32(h.ChunkSize))
	copy(b[14:30], h.Salt[:])
	copy(b[30:37], h.NoncePrefix[:])
	return b
}

// ReadHeader parses and sanity-checks a header without needing the password.
func ReadHeader(r io.Reader) (*Header, error) {
	var raw [HeaderSize]byte
	if _, err := io.ReadFull(r, raw[:]); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, ErrNotVault
		}
		return nil, err
	}
	if string(raw[0:4]) != Magic {
		return nil, ErrNotVault
	}
	h := &Header{
		Version:    int(raw[4]),
		KDF:        int(raw[5]),
		Iterations: int(binary.BigEndian.Uint32(raw[6:10])),
		ChunkSize:  int(binary.BigEndian.Uint32(raw[10:14])),
		raw:        raw,
	}
	copy(h.Salt[:], raw[14:30])
	copy(h.NoncePrefix[:], raw[30:37])
	copy(h.Check[:], raw[37:53])
	if h.Version != Version {
		return nil, fmt.Errorf("unsupported format version %d (this build reads version %d)", h.Version, Version)
	}
	if h.KDF != KDFPBKDF2 {
		return nil, fmt.Errorf("unsupported key derivation id %d", h.KDF)
	}
	if err := (Params{h.Iterations, h.ChunkSize}).validate(); err != nil {
		return nil, fmt.Errorf("header out of range: %w", err)
	}
	return h, nil
}

func deriveKeys(password []byte, salt []byte, iterations int) (encKey, checkKey []byte, err error) {
	dk, err := pbkdf2.Key(sha256.New, string(password), salt, iterations, 64)
	if err != nil {
		return nil, nil, err
	}
	return dk[:32], dk[32:], nil
}

func keyCheck(checkKey, pre []byte) []byte {
	m := hmac.New(sha256.New, checkKey)
	m.Write(pre)
	return m.Sum(nil)[:checkSize]
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func nonceFor(prefix [NoncePrefixLen]byte, counter uint32, final bool) []byte {
	n := make([]byte, 12)
	copy(n, prefix[:])
	binary.BigEndian.PutUint32(n[7:11], counter)
	if final {
		n[11] = 1
	}
	return n
}

// Encrypt reads plaintext from r and writes the encrypted file to w.
func Encrypt(w io.Writer, r io.Reader, password []byte, p Params) error {
	if len(password) == 0 {
		return errors.New("empty password")
	}
	if err := p.validate(); err != nil {
		return err
	}
	h := &Header{Version: Version, KDF: KDFPBKDF2, Iterations: p.Iterations, ChunkSize: p.ChunkSize}
	if _, err := rand.Read(h.Salt[:]); err != nil {
		return fmt.Errorf("random salt: %w", err)
	}
	if _, err := rand.Read(h.NoncePrefix[:]); err != nil {
		return fmt.Errorf("random nonce: %w", err)
	}
	encKey, checkKey, err := deriveKeys(password, h.Salt[:], h.Iterations)
	if err != nil {
		return err
	}
	pre := h.encodePre()
	header := append(pre, keyCheck(checkKey, pre)...)
	aead, err := newGCM(encKey)
	if err != nil {
		return err
	}
	if _, err := w.Write(header); err != nil {
		return err
	}

	br := bufio.NewReaderSize(r, p.ChunkSize+1)
	buf := make([]byte, p.ChunkSize)
	out := make([]byte, 0, p.ChunkSize+TagSize)
	for counter := uint64(0); ; counter++ {
		if counter > math.MaxUint32 {
			return errors.New("input too large for this chunk size")
		}
		n, rerr := io.ReadFull(br, buf)
		final := false
		switch {
		case rerr == io.EOF || rerr == io.ErrUnexpectedEOF:
			final = true
		case rerr != nil:
			return rerr
		default:
			if _, perr := br.Peek(1); perr == io.EOF {
				final = true
			} else if perr != nil {
				return perr
			}
		}
		out = aead.Seal(out[:0], nonceFor(h.NoncePrefix, uint32(counter), final), buf[:n], header)
		if _, err := w.Write(out); err != nil {
			return err
		}
		if final {
			return nil
		}
	}
}

// Decrypt reads an encrypted file from r and writes plaintext to w.
//
// Plaintext is written chunk by chunk as each one authenticates, so on error
// w may already hold a prefix of the data; callers writing to files should
// write to a temporary file and discard it on error.
func Decrypt(w io.Writer, r io.Reader, password []byte) (*Header, error) {
	h, err := ReadHeader(r)
	if err != nil {
		return nil, err
	}
	encKey, checkKey, err := deriveKeys(password, h.Salt[:], h.Iterations)
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare(keyCheck(checkKey, h.raw[:preCheckSize]), h.Check[:]) != 1 {
		return nil, ErrWrongPassword
	}
	aead, err := newGCM(encKey)
	if err != nil {
		return nil, err
	}
	header := h.raw[:]
	segSize := h.ChunkSize + TagSize
	br := bufio.NewReaderSize(r, segSize+1)
	seg := make([]byte, segSize)
	plain := make([]byte, 0, h.ChunkSize)
	for counter := uint64(0); ; counter++ {
		if counter > math.MaxUint32 {
			return nil, ErrTampered
		}
		n, rerr := io.ReadFull(br, seg)
		final := false
		switch {
		case rerr == io.EOF || rerr == io.ErrUnexpectedEOF:
			final = true
		case rerr != nil:
			return nil, rerr
		default:
			if _, perr := br.Peek(1); perr == io.EOF {
				final = true
			} else if perr != nil {
				return nil, perr
			}
		}
		if n < TagSize {
			return nil, ErrTampered
		}
		plain, err = aead.Open(plain[:0], nonceFor(h.NoncePrefix, uint32(counter), final), seg[:n], header)
		if err != nil {
			return nil, ErrTampered
		}
		if _, err := w.Write(plain); err != nil {
			return nil, err
		}
		if final {
			return h, nil
		}
	}
}

// Verify authenticates the whole file without writing plaintext anywhere.
// It returns the header and the plaintext size.
func Verify(r io.Reader, password []byte) (*Header, int64, error) {
	var cw countingWriter
	h, err := Decrypt(&cw, r, password)
	return h, cw.n, err
}

type countingWriter struct{ n int64 }

func (c *countingWriter) Write(p []byte) (int, error) {
	c.n += int64(len(p))
	return len(p), nil
}

// IsVault reports whether b starts with the guha magic.
func IsVault(b []byte) bool { return bytes.HasPrefix(b, []byte(Magic)) }
