package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
)

const passEnv = "GUHA_PASSWORD"

// passwordSource describes where the password comes from, in priority order:
// --pass-file, the GUHA_PASSWORD environment variable, an interactive
// prompt with echo disabled, or the first line of piped stdin.
type passwordSource struct {
	file       string
	stdinInUse bool // stdin carries the data stream, so it cannot carry the password
}

func trimNewline(b []byte) []byte {
	b = bytes.TrimSuffix(b, []byte("\n"))
	return bytes.TrimSuffix(b, []byte("\r"))
}

func (s passwordSource) get(confirm bool, stderr io.Writer) ([]byte, error) {
	if s.file != "" {
		data, err := os.ReadFile(s.file)
		if err != nil {
			return nil, fmt.Errorf("reading pass file: %w", err)
		}
		line, _, _ := bytes.Cut(data, []byte("\n"))
		pw := trimNewline(line)
		if len(pw) == 0 {
			return nil, errors.New("pass file is empty")
		}
		return pw, nil
	}
	if v, ok := os.LookupEnv(passEnv); ok {
		if v == "" {
			return nil, fmt.Errorf("%s is set but empty", passEnv)
		}
		return []byte(v), nil
	}
	if s.stdinInUse {
		return nil, fmt.Errorf("input is read from stdin, so give the password with --pass-file or %s", passEnv)
	}
	if !stdinIsTerminal() {
		line, err := stdinReader.ReadBytes('\n')
		if err != nil && !(errors.Is(err, io.EOF) && len(line) > 0) {
			return nil, errors.New("no password: stdin is not a terminal and is empty (use --pass-file or " + passEnv + ")")
		}
		pw := trimNewline(line)
		if len(pw) == 0 {
			return nil, errors.New("empty password")
		}
		return pw, nil
	}
	pw, err := prompt("Password: ", stderr)
	if err != nil {
		return nil, err
	}
	if len(pw) == 0 {
		return nil, errors.New("empty password")
	}
	if confirm {
		again, err := prompt("Confirm password: ", stderr)
		if err != nil {
			return nil, err
		}
		if !bytes.Equal(pw, again) {
			return nil, errors.New("passwords do not match")
		}
	}
	return pw, nil
}

var stdinReader = bufio.NewReader(os.Stdin)

func prompt(label string, stderr io.Writer) ([]byte, error) {
	fmt.Fprint(stderr, label)
	restore, hidden := disableEcho()
	if !hidden {
		fmt.Fprint(stderr, "(warning: input will be visible) ")
	}
	// Restore echo if the user hits Ctrl-C mid-prompt.
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt)
	done := make(chan struct{})
	go func() {
		select {
		case <-sig:
			restore()
			fmt.Fprintln(stderr)
			os.Exit(130)
		case <-done:
		}
	}()
	line, err := stdinReader.ReadBytes('\n')
	close(done)
	signal.Stop(sig)
	restore()
	if hidden {
		fmt.Fprintln(stderr)
	}
	if err != nil && !(errors.Is(err, io.EOF) && len(line) > 0) {
		return nil, errors.New("could not read password")
	}
	return trimNewline(line), nil
}
