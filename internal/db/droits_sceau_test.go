package db

import (
	"database/sql"
	"path/filepath"
	"testing"
)

// La migration 26 ajoute la table des sceaux de règles de droits (droits_sceau). Base fraîche et base
// amenée par la migration doivent toutes deux la porter. La table est vide au départ : la passerelle
// scelle l'existant à son démarrage, donc la seule migration ne bloque aucun accès.
func TestMigrationDroitsSceau(t *testing.T) {
	d, err := Open(filepath.Join(t.TempDir(), "b.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	var v int
	if err := d.QueryRow(`PRAGMA user_version`).Scan(&v); err != nil {
		t.Fatal(err)
	}
	if v != latestVersion {
		t.Fatalf("user_version %d, attendu %d", v, latestVersion)
	}
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM droits_sceau`).Scan(&n); err != nil {
		t.Fatalf("table droits_sceau absente : %v", err)
	}
	if n != 0 {
		t.Errorf("droits_sceau devrait être vide au départ, %d lignes", n)
	}
	// La clé primaire (genre, cle) refuse un doublon et accepte deux genres distincts sur la même clé.
	if _, err := d.Exec(`INSERT INTO droits_sceau(genre,cle,sceau) VALUES('user_role','1:6',x'01')`); err != nil {
		t.Fatalf("insertion d'un sceau : %v", err)
	}
	if _, err := d.Exec(`INSERT INTO droits_sceau(genre,cle,sceau) VALUES('user_role','1:6',x'02')`); err == nil {
		t.Error("un doublon (genre,cle) devrait être refusé")
	}
	if _, err := d.Exec(`INSERT INTO droits_sceau(genre,cle,sceau) VALUES('grant','1:6',x'02')`); err != nil {
		t.Errorf("même clé, autre genre devrait être accepté : %v", err)
	}

	// La migration 26, seule, crée la table (aucune dépendance sur une autre table).
	raw, err := sql.Open("sqlite", "file:"+filepath.Join(t.TempDir(), "m.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	raw.SetMaxOpenConns(1)
	if _, err := raw.Exec(migrations[26]); err != nil {
		t.Fatalf("migration 26 : %v", err)
	}
	if err := raw.QueryRow(`SELECT count(*) FROM droits_sceau`).Scan(&n); err != nil {
		t.Fatalf("table droits_sceau après migration : %v", err)
	}
}
