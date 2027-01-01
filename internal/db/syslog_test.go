package db

import (
	"database/sql"
	"path/filepath"
	"testing"
)

// La migration 25 ajoute la table des réglages du collecteur distant (syslog). Base fraîche et base
// amenée par la migration doivent toutes deux la porter, avec sa ligne unique et ses valeurs par défaut.
func TestMigrationSyslog(t *testing.T) {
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
	var enabled, port int
	var envoye int64
	if err := d.QueryRow(`SELECT enabled,port,envoye FROM syslog WHERE id=1`).Scan(&enabled, &port, &envoye); err != nil {
		t.Fatalf("table syslog absente ou sans ligne : %v", err)
	}
	if enabled != 0 || port != 6514 || envoye != 0 {
		t.Errorf("valeurs par défaut inattendues : enabled=%d port=%d envoye=%d", enabled, port, envoye)
	}

	// La migration 25, seule, crée la table (aucune dépendance sur une autre table).
	raw, err := sql.Open("sqlite", "file:"+filepath.Join(t.TempDir(), "m.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	raw.SetMaxOpenConns(1)
	if _, err := raw.Exec(migrations[25]); err != nil {
		t.Fatalf("migration 25 : %v", err)
	}
	var n int
	if err := raw.QueryRow(`SELECT count(*) FROM syslog`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("ligne syslog après migration : n=%d err=%v", n, err)
	}
}
