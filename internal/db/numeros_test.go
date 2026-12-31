package db

import (
	"database/sql"
	"os"
	"path/filepath"
	"testing"
)

// Migrations 22 à 24, sur une base v0.13 : le numéro du prochain équipement suit le plus grand déjà donné, et
// aucun équipement ne reçoit l'exception « anciens algorithmes SSH ».
func TestMigrationNumerosEtEchange(t *testing.T) {
	base, err := os.ReadFile("testdata/base-v22.sql")
	if err != nil {
		t.Fatal(err)
	}
	chemin := filepath.Join(t.TempDir(), "b.db")
	d, err := sql.Open("sqlite", "file:"+chemin)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(string(base)); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO machines(id,name,host,port,auth,kind) VALUES(41,'SRV-X','10.0.0.41',22,'none','ssh')`); err != nil {
		t.Fatal(err)
	}
	avant := colonne(t, d, `SELECT id||name||host||port||kind FROM machines ORDER BY id`)
	d.Close()
	if d, err = Open(chemin); err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if l := colonne(t, d, `SELECT CAST(dernier AS TEXT) FROM numeros WHERE nom='machine'`); len(l) != 1 || l[0] != "41" {
		t.Errorf("dernier numéro : %q", l)
	}
	apres := colonne(t, d, `SELECT id||name||host||port||kind FROM machines ORDER BY id`)
	if len(avant) == 0 || len(avant) != len(apres) || avant[len(avant)-1] != apres[len(apres)-1] {
		t.Errorf("équipements changés : %q puis %q", avant, apres)
	}
	if l := colonne(t, d, `SELECT name FROM machines WHERE ssh_anciens<>0 OR echange<>''`); len(l) != 0 {
		t.Errorf("exception ou échange posé d'office : %q", l)
	}
	if l := colonne(t, d, `SELECT name FROM accounts WHERE coffre_fiche<>0 OR coffre_sceau IS NOT NULL UNION ALL SELECT 'coffre' FROM coffre WHERE actif<>0 OR url<>''`); len(l) != 0 {
		t.Errorf("coffre TeamPass réglé d'office : %q", l)
	}
	if l := colonne(t, d, `SELECT CAST(count(*) AS TEXT) FROM coffre`); l[0] != "1" {
		t.Errorf("réglages du coffre : %q ligne(s)", l)
	}
}
