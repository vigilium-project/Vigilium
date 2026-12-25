package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/vigilium-project/vigilium/internal/audit"
)

// faults provoque des pannes et vérifie que le bastion se coupe proprement, puis repart.
func faults(ctx context.Context, b *bench) {
	ok := true
	check := func(what string, good bool, extra any) {
		if !good {
			ok = false
			fmt.Printf("ÉCHEC  %s : %v\n", what, extra)
			return
		}
		fmt.Println("ok     " + what)
	}
	open := func() *viewer {
		v := must(b.open(ctx, 0, 900))
		v.ask(0)
		must(v.frame())
		return v
	}
	// broken attend la fin de la session et rend le délai et l'erreur vue par le navigateur.
	broken := func(v *viewer) (time.Duration, error) {
		t := time.Now()
		for {
			v.ask(1)
			if _, err := v.frame(); err != nil {
				return time.Since(t), err
			}
		}
	}
	last := func() (ended bool, why string) {
		b.d.QueryRow(`SELECT ended IS NOT NULL,end_reason FROM vnc_sessions ORDER BY id DESC LIMIT 1`).Scan(&ended, &why)
		return
	}
	pid := func(n string) int {
		p, _ := strconv.Atoi(strings.TrimSpace(string(must(os.ReadFile(filepath.Join(*dir, n+".pid"))))))
		return p
	}
	start := func(n string) *os.Process {
		c := exec.Command("bash", "-c", ". ./vars; exec ./bastion "+n+" 2>> "+n+".log")
		c.Dir = *dir
		if err := c.Start(); err != nil {
			log.Fatal(err)
		}
		os.WriteFile(filepath.Join(*dir, n+".pid"), []byte(strconv.Itoa(c.Process.Pid)), 0o600)
		go c.Wait()
		time.Sleep(time.Second)
		return c.Process
	}

	v := open()
	syscall.Kill(pid("gateway"), syscall.SIGKILL)
	d, err := broken(v)
	check("passerelle tuée : le navigateur le sait en moins de 2 s", d < 2*time.Second, fmt.Sprint(d, err))
	_, err = b.open(ctx, 0, 900)
	check("passerelle arrêtée : aucune session possible", err != nil, err)
	gw := start("gateway")
	ended, why := last()
	check("au redémarrage, la session interrompue est close", ended && strings.Contains(why, "arrêt"), why)
	open().c.Close()
	check("reconnexion après redémarrage", true, nil)

	v = open()
	gw.Signal(syscall.SIGTERM)
	broken(v)
	time.Sleep(500 * time.Millisecond)
	ended, why = last()
	check("arrêt normal : session close et motif inscrit", ended && why != "", why)
	start("gateway")

	v = open()
	syscall.Kill(pid("portal"), syscall.SIGKILL)
	d, err = broken(v)
	check("portail tué : session coupée", d < 2*time.Second, fmt.Sprint(d, err))
	start("portal")
	time.Sleep(4 * time.Second)
	ended, _ = last()
	check("portail tué : la passerelle ferme aussi côté poste", ended, "session restée ouverte")
	open().c.Close()
	check("reconnexion après redémarrage du portail", true, nil)

	// Enregistrement impossible : la session ne doit pas s'ouvrir sans trace.
	rec := filepath.Join(*dir, "data", "recordings")
	os.Rename(rec, rec+".ailleurs")
	_, err = b.open(ctx, 0, 900)
	check("dossier d'enregistrement absent : session refusée", err != nil, "session ouverte sans enregistrement")
	os.Rename(rec+".ailleurs", rec)
	open().c.Close()
	check("reprise quand le dossier revient", true, nil)

	// Écriture bloquée sur la base pendant une seconde : la session en cours doit tenir.
	v = open()
	tx := must(b.d.Begin())
	tx.Exec(`UPDATE throttle SET fails=fails`)
	time.Sleep(1500 * time.Millisecond)
	v.ask(0)
	_, err = v.frame()
	tx.Rollback()
	check("base occupée : la session en cours tient", err == nil, err)
	v.c.Close()

	time.Sleep(time.Second)
	n, err := audit.Verify(ctx, b.d)
	check(fmt.Sprintf("journal intact après les pannes (%d lignes)", n), err == nil, err)
	var bad string
	b.d.QueryRow(`PRAGMA integrity_check`).Scan(&bad)
	check("base saine après les pannes", bad == "ok", bad)
	if !ok {
		os.Exit(1)
	}
}
