package db

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// Une mise à jour garde toute la configuration : chaque ligne et chaque colonne d'une base
// antérieure se retrouvent à l'identique après migration. testdata contient une base figée par
// version de schéma déjà installée quelque part ; en ajouter une à chaque version publiée qui
// change le schéma, sans jamais modifier les anciennes.
func TestMigrationGardeTout(t *testing.T) {
	bases, err := filepath.Glob("testdata/base-v*.sql")
	if err != nil || len(bases) == 0 {
		t.Fatalf("aucune base figée (%v)", err)
	}
	for _, f := range bases {
		t.Run(filepath.Base(f), func(t *testing.T) {
			sqlBase, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			chemin := filepath.Join(t.TempDir(), "b.db")
			d, err := sql.Open("sqlite", "file:"+chemin+"?_pragma=foreign_keys(1)")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := d.Exec(string(sqlBase)); err != nil {
				t.Fatal(err)
			}
			tables := colonne(t, d, `SELECT name FROM sqlite_master WHERE type='table'`)
			avant := map[string][]string{}
			requetes := map[string]string{}
			for _, tb := range tables {
				// Les colonnes d'avant, dans l'ordre d'avant : une colonne ajoutée ne compte pas.
				q := ""
				for _, c := range colonne(t, d, `SELECT name FROM pragma_table_info('`+tb+`')`) {
					q += `||'|'||quote("` + c + `")`
				}
				requetes[tb] = `SELECT ` + q[len(`||'|'||`):] + ` FROM "` + tb + `" ORDER BY 1`
				if avant[tb] = colonne(t, d, requetes[tb]); len(avant[tb]) == 0 {
					t.Errorf("table %s vide : la base figée doit remplir toutes les tables", tb)
				}
			}
			d.Close()

			if d, err = Open(chemin); err != nil {
				t.Fatalf("migration : %v", err)
			}
			defer d.Close()
			for _, tb := range tables {
				if apres := colonne(t, d, requetes[tb]); fmt.Sprint(apres) != fmt.Sprint(avant[tb]) {
					t.Errorf("table %s modifiée par la migration :\navant %q\naprès %q", tb, avant[tb], apres)
				}
			}
		})
	}
}

// colonne rend la première colonne d'une requête, en texte.
func colonne(t *testing.T, d *sql.DB, q string) []string {
	t.Helper()
	l, err := d.Query(q)
	if err != nil {
		t.Fatalf("%s : %v", q, err)
	}
	defer l.Close()
	var out []string
	for l.Next() {
		var s string
		if err := l.Scan(&s); err != nil {
			t.Fatal(err)
		}
		out = append(out, s)
	}
	if err := l.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}
