//go:build windows

package main

import (
	"os"
	"syscall"
	"unsafe"
)

var (
	kernel32           = syscall.NewLazyDLL("kernel32.dll")
	procGetConsoleMode = kernel32.NewProc("GetConsoleMode")
	procSetConsoleMode = kernel32.NewProc("SetConsoleMode")
)

const enableEchoInput = 0x0004

// disableEcho turns off console echo on stdin and returns a function that
// restores the previous mode. ok is false when stdin is not a console.
func disableEcho() (restore func(), ok bool) {
	h := syscall.Handle(os.Stdin.Fd())
	var mode uint32
	if r, _, _ := procGetConsoleMode.Call(uintptr(h), uintptr(unsafe.Pointer(&mode))); r == 0 {
		return func() {}, false
	}
	if r, _, _ := procSetConsoleMode.Call(uintptr(h), uintptr(mode&^enableEchoInput)); r == 0 {
		return func() {}, false
	}
	return func() { procSetConsoleMode.Call(uintptr(h), uintptr(mode)) }, true
}

func stdinIsTerminal() bool {
	var mode uint32
	r, _, _ := procGetConsoleMode.Call(uintptr(syscall.Handle(os.Stdin.Fd())), uintptr(unsafe.Pointer(&mode)))
	return r != 0
}
