package db

import (
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// La migration vers la version 22 ajoute la table des alertes vues et deux index partiels, sans toucher au
// journal ni aux sessions. (L'égalité des schémas neuf et migré est contrôlée par TestIndexDates.)
func TestMigrationAlertes(t *testing.T) {
	base, err := os.ReadFile("testdata/base-v20.sql")
	if err != nil {
		t.Fatal(err)
	}
	chemin := filepath.Join(t.TempDir(), "b.db")
	d, err := sql.Open("sqlite", "file:"+chemin)
	if err != nil {
		t.Fatal(err)
	}
	// La version 21, telle qu'elle est installée : la 20 et sa migration.
	if _, err := d.Exec(string(base) + migrations[20] + `PRAGMA user_version=21;`); err != nil {
		t.Fatal(err)
	}
	const journal = `SELECT quote(id)||quote(ts)||quote(actor)||quote(event)||quote(detail)||quote(prev)||quote(hash) FROM audit ORDER BY id`
	const sessions = `SELECT quote(id)||quote(user_name)||quote(started)||quote(ended)||quote(protocole) FROM vnc_sessions ORDER BY id`
	j, s := colonne(t, d, journal), colonne(t, d, sessions)
	d.Close()
	if d, err = Open(chemin); err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if a, b := colonne(t, d, journal), colonne(t, d, sessions); len(a) == 0 || strings.Join(a, "|") != strings.Join(j, "|") || strings.Join(b, "|") != strings.Join(s, "|") {
		t.Error("le journal et les sessions ne doivent pas changer")
	}
	if l := colonne(t, d, `SELECT cle FROM alertes_vues`); len(l) != 0 {
		t.Errorf("aucune alerte ne doit être marquée vue d'office : %q", l)
	}
	if _, err := d.Exec(`INSERT INTO alertes_vues VALUES('a','1','camille','hier')`); err == nil {
		t.Error("table STRICT attendue : une date en texte doit être refusée")
	}
	if _, err := d.Exec(`INSERT INTO alertes_vues VALUES('a','1','camille',1)`); err != nil {
		t.Error(err)
	}
	if _, err := d.Exec(`INSERT INTO alertes_vues VALUES('a','2','camille',1)`); err == nil {
		t.Error("une seule ligne par alerte")
	}
}
