package db

import (
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// La migration vers la version 21 retrouve le protocole des sessions passées d'après ce qui est déjà écrit,
// et laisse vide celui qu'aucune trace ne prouve.
func TestMigrationProtocole(t *testing.T) {
	base, err := os.ReadFile("testdata/base-v20.sql")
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
	cas := []struct {
		id                                 int
		web                                int
		fichier, evenement, detail, voulue string
	}{
		{101, 1, "", "session.web.ouverte", "n° 101, BAIE", "web"},
		{102, 0, "ssh-102.rec", "", "", "ssh"},
		{103, 0, "vnc-103.rec", "", "", "vnc"},
		{104, 0, "", "session.ssh.ouverte", "n° 104, SRV, compte a, motif : panne", "ssh"}, // enregistrement purgé
		{105, 0, "", "session.ouverte", "n° 105, POSTE, compte a, motif : panne", "vnc"},
		{106, 0, "", "", "", ""},
		{107, 0, "", "session.ssh.ouverte", "SRV n° 107", ""},           // forme inattendue : pas deviné
		{108, 0, "", "session.ouverte", "n° 1080, POSTE, compte a", ""}, // une autre session
	}
	for i, c := range cas {
		if _, err := d.Exec(`INSERT INTO vnc_sessions(id,user_name,machine_name,account_name,grant_name,ip,features,reason,started,ended,recording,web)
VALUES(?,'camille','m','a','g','10.20.9.1',0,'',1,2,?,?)`, c.id, c.fichier, c.web); err != nil {
			t.Fatal(err)
		}
		if c.evenement != "" {
			if _, err := d.Exec(`INSERT INTO audit VALUES(?,1,'camille','',?,?,'','')`, 100+i, c.evenement, c.detail); err != nil {
				t.Fatal(err)
			}
		}
	}
	d.Close()
	if d, err = Open(chemin); err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	for _, c := range cas {
		var p string
		if err := d.QueryRow(`SELECT protocole FROM vnc_sessions WHERE id=?`, c.id).Scan(&p); err != nil || p != c.voulue {
			t.Errorf("session %d : protocole %q (%v), attendu %q", c.id, p, err, c.voulue)
		}
	}
	if _, err := d.Exec(`UPDATE vnc_sessions SET protocole='rdp' WHERE id=101`); err == nil {
		t.Error("un protocole inconnu doit être refusé par la base")
	}
}

// Une base neuve et une base migrée ont les mêmes tables, colonnes et index, et lire les dernières heures
// passe par l'index.
func TestIndexDates(t *testing.T) {
	neuve, err := Open(filepath.Join(t.TempDir(), "neuve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer neuve.Close()
	base, err := os.ReadFile("testdata/base-v20.sql")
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
	d.Close()
	migree, err := Open(chemin)
	if err != nil {
		t.Fatal(err)
	}
	defer migree.Close()
	const forme = `SELECT m.type||' '||m.name||' '||coalesce((SELECT group_concat(name) FROM (SELECT name FROM pragma_table_info(m.name) ORDER BY name)),'') FROM sqlite_master m WHERE m.name NOT LIKE 'sqlite_%' ORDER BY 1`
	if a, b := colonne(t, neuve, forme), colonne(t, migree, forme); strings.Join(a, "\n") != strings.Join(b, "\n") {
		t.Errorf("schémas différents :\nneuve  %q\nmigrée %q", a, b)
	}
	for q, index := range map[string]string{
		`SELECT * FROM audit WHERE ts>5`:             "audit_ts",
		`SELECT * FROM vnc_sessions WHERE started>5`: "vnc_sessions_debut",
	} {
		var a, b, c int
		var plan string
		if err := migree.QueryRow(`EXPLAIN QUERY PLAN `+q).Scan(&a, &b, &c, &plan); err != nil || !strings.Contains(plan, index) {
			t.Errorf("%s : %q (%v), index %s attendu", q, plan, err, index)
		}
	}
}
