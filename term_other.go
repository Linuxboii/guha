//go:build !windows

package main

import (
	"os"
	"os/exec"
)

// disableEcho uses stty(1) to turn off terminal echo, since the standard
// library has no portable termios API. ok is false if that is not possible.
func disableEcho() (restore func(), ok bool) {
	if !stdinIsTerminal() {
		return func() {}, false
	}
	cmd := exec.Command("stty", "-echo")
	cmd.Stdin = os.Stdin
	if err := cmd.Run(); err != nil {
		return func() {}, false
	}
	return func() {
		c := exec.Command("stty", "echo")
		c.Stdin = os.Stdin
		_ = c.Run()
	}, true
}

func stdinIsTerminal() bool {
	st, err := os.Stdin.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}
