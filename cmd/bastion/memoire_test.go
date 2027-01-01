package main

import (
	"syscall"
	"testing"
)

func TestProtegerMemoire(t *testing.T) {
	const prGetDumpable = 3
	var avant syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_CORE, &avant); err != nil {
		t.Fatal(err)
	}
	protegerMemoire()
	var l syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_CORE, &l); err != nil || l.Cur != 0 || l.Max != 0 {
		t.Errorf("vidage encore permis : %+v %v", l, err)
	}
	if v, _, e := syscall.RawSyscall(syscall.SYS_PRCTL, prGetDumpable, 0, 0); e != 0 || v != 0 {
		t.Errorf("mémoire lisible par un autre processus : %d %v", v, e)
	}
	syscall.RawSyscall(syscall.SYS_PRCTL, prSetDumpable, 1, 0) // les tests suivants lisent /proc/self
}
