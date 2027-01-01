package main

import (
	"log/slog"
	"syscall"
)

const prSetDumpable = 4 // PR_SET_DUMPABLE, linux/prctl.h

// protegerMemoire empêche la mémoire du service de sortir de lui-même : aucun fichier de vidage après une
// panne, et aucun autre processus du même compte ne peut la lire (ptrace, /proc/PID/mem). La passerelle y a la
// clé du coffre et des mots de passe ; le portail, des jetons de session. Fait par le programme et non par
// l'unité systemd, que la mise à jour ne réécrit jamais : un serveur déjà installé en profite aussi.
func protegerMemoire() {
	if err := syscall.Setrlimit(syscall.RLIMIT_CORE, &syscall.Rlimit{}); err != nil {
		slog.Warn("vidages mémoire non interdits", "err", err)
	}
	if _, _, e := syscall.RawSyscall(syscall.SYS_PRCTL, prSetDumpable, 0, 0); e != 0 {
		slog.Warn("mémoire du service non fermée aux autres processus", "err", e)
	}
}
