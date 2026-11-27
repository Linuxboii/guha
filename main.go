// Command guha encrypts and decrypts files with AES-256-GCM and a
// password-derived key (PBKDF2-HMAC-SHA256).
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Linuxboii/guha/internal/vault"
)

const version = "0.1.0"

const (
	exitOK       = 0
	exitAuthFail = 1 // wrong password or failed authentication
	exitError    = 2
)

const usage = `guha - password-based file encryption (AES-256-GCM, PBKDF2-SHA256)

Usage:
  guha encrypt [-o OUT] [-iterations N] [-chunk KiB] [-pass-file F] [-force] FILE
  guha decrypt [-o OUT] [-pass-file F] [-force] FILE
  guha verify  [-pass-file F] FILE
  guha info    FILE

FILE may be "-" for stdin, and -o - writes to stdout.
Defaults: encrypt writes FILE.cgh; decrypt strips .cgh (or appends .dec).

Password sources, first match wins:
  -pass-file F               first line of F
  GUHA_PASSWORD       environment variable
  interactive prompt         echo disabled when stdin is a terminal
  piped stdin                first line, when stdin is not a terminal
`

type options struct {
	out        string
	passFile   string
	force      bool
	iterations int
	chunkKiB   int
	quiet      bool
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Fprint(stdout, usage)
		return exitOK
	}
	if args[0] == "version" || args[0] == "--version" || args[0] == "-version" {
		fmt.Fprintln(stdout, "guha", version)
		return exitOK
	}
	cmd := args[0]
	var o options
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, usage) }
	fs.StringVar(&o.out, "o", "", "output path (- for stdout)")
	fs.StringVar(&o.passFile, "pass-file", "", "read the password from the first line of this file")
	fs.BoolVar(&o.force, "force", false, "overwrite an existing output file")
	fs.IntVar(&o.iterations, "iterations", vault.DefaultIterations, "PBKDF2 iterations (encrypt)")
	fs.IntVar(&o.chunkKiB, "chunk", vault.DefaultChunkSize/1024, "chunk size in KiB (encrypt)")
	fs.BoolVar(&o.quiet, "q", false, "no status messages")

	var pos []string
	rest := args[1:]
	for {
		if err := fs.Parse(rest); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return exitOK
			}
			return exitError
		}
		rest = fs.Args()
		if len(rest) == 0 {
			break
		}
		pos = append(pos, rest[0])
		rest = rest[1:]
	}
	if len(pos) != 1 {
		fmt.Fprintf(stderr, "error: %s needs exactly one FILE\n", cmd)
		return exitError
	}
	in := pos[0]

	var err error
	switch cmd {
	case "encrypt", "enc", "e":
		err = doEncrypt(in, o, stdin, stdout, stderr)
	case "decrypt", "dec", "d":
		err = doDecrypt(in, o, stdin, stdout, stderr)
	case "verify":
		err = doVerify(in, o, stdin, stdout, stderr)
	case "info":
		err = doInfo(in, stdin, stdout)
	default:
		fmt.Fprintf(stderr, "unknown command %q\n\n%s", cmd, usage)
		return exitError
	}
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		if errors.Is(err, vault.ErrWrongPassword) || errors.Is(err, vault.ErrTampered) {
			return exitAuthFail
		}
		return exitError
	}
	return exitOK
}

func openInput(path string, stdin io.Reader) (io.Reader, func(), error) {
	if path == "-" {
		return stdin, func() {}, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	st, err := f.Stat()
	if err == nil && st.IsDir() {
		f.Close()
		return nil, nil, fmt.Errorf("%s is a directory", path)
	}
	return f, func() { f.Close() }, nil
}

// writeAtomically runs fn against a temp file next to dst and renames it into
// place only if fn succeeds, so a failed decrypt never leaves partial output.
func writeAtomically(dst string, force bool, stdout io.Writer, fn func(io.Writer) error) error {
	if dst == "-" {
		return fn(stdout)
	}
	if _, err := os.Stat(dst); err == nil && !force {
		return fmt.Errorf("%s already exists (use -force to overwrite)", dst)
	}
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".guha-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			tmp.Close()
			os.Remove(tmpName)
		}
	}()
	if err := fn(tmp); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, dst); err != nil {
		return err
	}
	ok = true
	return nil
}

func doEncrypt(in string, o options, stdin io.Reader, stdout, stderr io.Writer) error {
	params := vault.Params{Iterations: o.iterations, ChunkSize: o.chunkKiB * 1024}
	out := o.out
	if out == "" {
		if in == "-" {
			out = "-"
		} else {
			out = in + ".cgh"
		}
	}
	if out != "-" && sameFile(in, out) {
		return errors.New("input and output are the same file")
	}
	pw, err := passwordSource{file: o.passFile, stdinInUse: in == "-"}.get(true, stderr)
	if err != nil {
		return err
	}
	if len(pw) < 8 && !o.quiet {
		fmt.Fprintln(stderr, "warning: password is shorter than 8 characters")
	}
	r, closeIn, err := openInput(in, stdin)
	if err != nil {
		return err
	}
	defer closeIn()
	start := time.Now()
	err = writeAtomically(out, o.force, stdout, func(w io.Writer) error {
		return vault.Encrypt(w, r, pw, params)
	})
	if err != nil {
		return err
	}
	status(o, stderr, "encrypted %s -> %s (%s)", in, out, time.Since(start).Round(time.Millisecond))
	return nil
}

func doDecrypt(in string, o options, stdin io.Reader, stdout, stderr io.Writer) error {
	out := o.out
	if out == "" {
		switch {
		case in == "-":
			out = "-"
		case strings.HasSuffix(strings.ToLower(in), ".cgh") && len(in) > 4:
			out = in[:len(in)-4]
		default:
			out = in + ".dec"
		}
	}
	if out != "-" && sameFile(in, out) {
		return errors.New("input and output are the same file")
	}
	pw, err := passwordSource{file: o.passFile, stdinInUse: in == "-"}.get(false, stderr)
	if err != nil {
		return err
	}
	r, closeIn, err := openInput(in, stdin)
	if err != nil {
		return err
	}
	defer closeIn()
	start := time.Now()
	err = writeAtomically(out, o.force, stdout, func(w io.Writer) error {
		_, err := vault.Decrypt(w, r, pw)
		return err
	})
	if err != nil {
		return err
	}
	status(o, stderr, "decrypted %s -> %s (%s)", in, out, time.Since(start).Round(time.Millisecond))
	return nil
}

func doVerify(in string, o options, stdin io.Reader, stdout, stderr io.Writer) error {
	pw, err := passwordSource{file: o.passFile, stdinInUse: in == "-"}.get(false, stderr)
	if err != nil {
		return err
	}
	r, closeIn, err := openInput(in, stdin)
	if err != nil {
		return err
	}
	defer closeIn()
	h, n, err := vault.Verify(r, pw)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "OK  %s: authentic, %d plaintext bytes in %d chunk(s)\n", in, n, chunks(n, h.ChunkSize))
	return nil
}

func doInfo(in string, stdin io.Reader, stdout io.Writer) error {
	r, closeIn, err := openInput(in, stdin)
	if err != nil {
		return err
	}
	defer closeIn()
	h, err := vault.ReadHeader(r)
	if err != nil {
		return err
	}
	var size int64 = -1
	if in != "-" {
		if st, err := os.Stat(in); err == nil {
			size = st.Size()
		}
	}
	rows := [][2]string{
		{"Format", fmt.Sprintf("guha v%d", h.Version)},
		{"Cipher", "AES-256-GCM, chunked (STREAM-style nonces)"},
		{"KDF", fmt.Sprintf("PBKDF2-HMAC-SHA256, %d iterations", h.Iterations)},
		{"Chunk size", fmt.Sprintf("%d bytes", h.ChunkSize)},
		{"Salt", fmt.Sprintf("%x", h.Salt)},
	}
	if size >= 0 {
		body := size - vault.HeaderSize
		seg := int64(h.ChunkSize + vault.TagSize)
		nChunks := (body + seg - 1) / seg
		plain := body - nChunks*vault.TagSize
		rows = append(rows, [2]string{"File size", fmt.Sprintf("%d bytes", size)},
			[2]string{"Plaintext", fmt.Sprintf("%d bytes in %d chunk(s) (unverified; run verify)", plain, nChunks)})
	}
	for _, r := range rows {
		fmt.Fprintf(stdout, "%-11s %s\n", r[0], r[1])
	}
	return nil
}

func chunks(n int64, size int) int64 {
	if n == 0 {
		return 1
	}
	return (n + int64(size) - 1) / int64(size)
}

func sameFile(a, b string) bool {
	if a == "-" {
		return false
	}
	sa, err1 := os.Stat(a)
	sb, err2 := os.Stat(b)
	return err1 == nil && err2 == nil && os.SameFile(sa, sb)
}

func status(o options, stderr io.Writer, format string, args ...any) {
	if o.quiet {
		return
	}
	fmt.Fprintf(stderr, format+"\n", args...)
}
