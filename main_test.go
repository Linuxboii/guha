package main

import (
	"bytes"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func cli(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(args, bytes.NewReader(nil), &out, &errb)
	return code, out.String(), errb.String()
}

func TestCLIRoundTripAndTamper(t *testing.T) {
	t.Setenv(passEnv, "")
	os.Unsetenv(passEnv)
	dir := t.TempDir()
	plainPath := filepath.Join(dir, "report.pdf")
	passPath := filepath.Join(dir, "pass.txt")
	data := make([]byte, 200_000)
	rand.Read(data)
	os.WriteFile(plainPath, data, 0o600)
	os.WriteFile(passPath, []byte("s3cret-passphrase\r\n"), 0o600)

	common := []string{"-pass-file", passPath, "-iterations", "10000", "-chunk", "4", "-q"}
	if code, _, e := cli(t, append([]string{"encrypt", plainPath}, common...)...); code != 0 {
		t.Fatalf("encrypt exit %d: %s", code, e)
	}
	enc := plainPath + ".cgh"
	if code, _, _ := cli(t, append([]string{"encrypt", plainPath}, common...)...); code != 2 {
		t.Errorf("re-encrypt without -force should refuse to overwrite, got %d", code)
	}
	if code, out, e := cli(t, "verify", enc, "-pass-file", passPath); code != 0 || !strings.Contains(out, "OK") {
		t.Fatalf("verify exit %d: %s %s", code, out, e)
	}
	if code, out, _ := cli(t, "info", enc); code != 0 || !strings.Contains(out, "10000 iterations") || !strings.Contains(out, "200000 bytes in 49 chunk") {
		t.Fatalf("info: %d %s", code, out)
	}

	os.Remove(plainPath)
	if code, _, e := cli(t, "decrypt", enc, "-pass-file", passPath, "-q"); code != 0 {
		t.Fatalf("decrypt exit %d: %s", code, e)
	}
	got, _ := os.ReadFile(plainPath)
	if !bytes.Equal(got, data) {
		t.Fatal("decrypted output differs")
	}

	// Tamper with the ciphertext: decrypt must fail with exit 1 and leave no output.
	ct, _ := os.ReadFile(enc)
	ct[len(ct)/2] ^= 0x80
	bad := filepath.Join(dir, "bad.cgh")
	os.WriteFile(bad, ct, 0o600)
	code, _, e := cli(t, "decrypt", bad, "-pass-file", passPath)
	if code != 1 || !strings.Contains(e, "authentication failed") {
		t.Fatalf("tampered decrypt: exit %d, %s", code, e)
	}
	if _, err := os.Stat(filepath.Join(dir, "bad")); !os.IsNotExist(err) {
		t.Fatal("partial plaintext left on disk after failed decrypt")
	}
	matches, _ := filepath.Glob(filepath.Join(dir, ".guha-*"))
	if len(matches) != 0 {
		t.Fatalf("temp files left behind: %v", matches)
	}

	// Wrong password via environment variable.
	t.Setenv(passEnv, "nope")
	if code, _, e := cli(t, "verify", enc); code != 1 || !strings.Contains(e, "wrong password") {
		t.Fatalf("wrong password: exit %d %s", code, e)
	}
}

func TestCLIUsageErrors(t *testing.T) {
	if code, _, _ := cli(t, "frobnicate", "x"); code != 2 {
		t.Errorf("unknown command: %d", code)
	}
	if code, _, _ := cli(t, "decrypt"); code != 2 {
		t.Errorf("missing file: %d", code)
	}
	if code, _, _ := cli(t, "info", filepath.Join(t.TempDir(), "missing")); code != 2 {
		t.Errorf("missing input: %d", code)
	}
}
