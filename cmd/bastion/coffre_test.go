package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vigilium-project/vigilium/internal/db"
	"github.com/vigilium-project/vigilium/internal/vault"
)

// La commande dit si la clé ouvre la sauvegarde, sans jamais afficher un secret ni toucher aux fichiers donnés.
func TestCoffreVerify(t *testing.T) {
	ctx, dir := context.Background(), t.TempDir()
	base, sauv, cle := filepath.Join(dir, "bastion.db"), filepath.Join(dir, "sauvegarde.db"), vault.NewKey()
	d, err := db.Open(base)
	if err != nil {
		t.Fatal(err)
	}
	v, _ := vault.FromKey(cle)
	if _, err := d.Exec(`INSERT INTO accounts(id,name,username,networks,secret_enc) VALUES(1,'c','svc','192.0.2.0/24',?)`,
		v.Seal(vault.AccountContext(1, "svc", "192.0.2.0/24"), []byte("tres-secret"))); err != nil {
		t.Fatal(err)
	}
	if err := db.Backup(ctx, base, sauv); err != nil {
		t.Fatal(err)
	}
	d.Close()
	if err := os.WriteFile(filepath.Join(dir, "cle"), []byte(cle+"\n"), 0o400); err != nil {
		t.Fatal(err)
	}
	avant, _ := os.ReadFile(sauv)
	essai := func(argCle, entree string) (string, error) {
		var out bytes.Buffer
		err := coffreVerify(ctx, []string{sauv, argCle}, strings.NewReader(entree), &out)
		if s := out.String(); strings.Contains(s, "tres-secret") || strings.Contains(s, cle) {
			t.Fatalf("secret affiché : %s", s)
		}
		return out.String(), err
	}
	for _, c := range [][2]string{{filepath.Join(dir, "cle"), ""}, {"-", cle + "\n"}} {
		if out, err := essai(c[0], c[1]); err != nil || !strings.Contains(out, "la clé ouvre tous les secrets") {
			t.Errorf("bonne clé (%s) : %v\n%s", c[0], err, out)
		}
	}
	if out, err := essai("-", vault.NewKey()); err == nil || strings.Contains(out, "la clé ouvre tous") {
		t.Errorf("mauvaise clé acceptée : %s", out)
	}
	if _, err := essai("-", "n'importe quoi"); err == nil {
		t.Error("clé mal formée acceptée")
	}
	if apres, _ := os.ReadFile(sauv); !bytes.Equal(avant, apres) {
		t.Error("sauvegarde modifiée par le contrôle")
	}
	if l, _ := filepath.Glob(sauv + "-*"); len(l) != 0 {
		t.Errorf("fichiers laissés : %v", l)
	}
}
