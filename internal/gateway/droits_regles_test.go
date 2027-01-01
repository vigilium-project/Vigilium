package gateway

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/vigilium-project/vigilium/internal/access"
	"github.com/vigilium-project/vigilium/internal/db"
	"github.com/vigilium-project/vigilium/internal/vault"
)

// TestReglesScellees vérifie la décision par sceaux : un chemin d'accès entièrement scellé est accepté ;
// retirer le sceau d'une seule règle, ou altérer le contenu d'une règle sans resceller, vaut refus.
func TestReglesScellees(t *testing.T) {
	d, err := db.Open(filepath.Join(t.TempDir(), "b.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	v, _ := vault.FromKey(vault.NewKey())
	g := &Gateway{DB: d, Vault: v}
	ctx := context.Background()

	for _, q := range []string{
		`INSERT INTO users(id,name,display,pw_hash,created) VALUES(7,'adm','Adm','x',0)`,
		`INSERT INTO user_roles(user_id,role_id) VALUES(7,6)`, // rôle 6 = administrateur complet (connect=2)
		`INSERT INTO ugroups(id,name) VALUES(1,'u')`,
		`INSERT INTO ugroup_members(group_id,user_id) VALUES(1,7)`,
		`INSERT INTO mgroups(id,name) VALUES(1,'m')`,
		`INSERT INTO machines(id,name,host,port,auth) VALUES(1,'c','h',5900,'vnc')`,
		`INSERT INTO mgroup_members(group_id,machine_id) VALUES(1,1)`,
		`INSERT INTO grants(id,name,ugroup_id,mgroup_id,timeframe_id,features) VALUES(1,'g',1,1,1,1024)`,
	} {
		if _, err := d.Exec(q); err != nil {
			t.Fatalf("seed %q : %v", q, err)
		}
	}
	if err := g.AmorcerDroits(ctx); err != nil {
		t.Fatalf("amorçage : %v", err)
	}

	// Chemin entièrement scellé : accepté.
	if err := g.reglesScellees(ctx, 7, 1, 1); err != nil {
		t.Fatalf("chemin scellé refusé : %v", err)
	}

	// Une règle dont on retire le sceau : refus (échec fermé).
	if err := g.effacerRegle(ctx, d, "grant", cle1(1)); err != nil {
		t.Fatal(err)
	}
	if err := g.reglesScellees(ctx, 7, 1, 1); !errors.Is(err, access.ErrDenied) {
		t.Fatalf("autorisation dé-scellée : attendu refus, obtenu %v", err)
	}
	// Reposer le sceau : de nouveau accepté.
	if err := g.AmorcerDroits(ctx); err != nil {
		t.Fatal(err)
	}
	if err := g.reglesScellees(ctx, 7, 1, 1); err != nil {
		t.Fatalf("après re-scellement : %v", err)
	}

	// Contenu altéré sans resceller : le sceau atteste l'ancien contenu -> refus.
	if _, err := d.Exec(`UPDATE grants SET features=2047 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	if err := g.reglesScellees(ctx, 7, 1, 1); !errors.Is(err, access.ErrDenied) {
		t.Fatalf("autorisation altérée : attendu refus, obtenu %v", err)
	}

	// Une appartenance ajoutée en fraude (non scellée) ne donne pas accès à une autre cible.
	if _, err := d.Exec(`UPDATE grants SET features=1024 WHERE id=1`); err != nil { // rétablir le contenu scellé
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO machines(id,name,host,port,auth) VALUES(2,'c2','h2',5900,'vnc')`); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO mgroup_members(group_id,machine_id) VALUES(1,2)`); err != nil {
		t.Fatal(err)
	}
	// La cible 1 est de nouveau accessible (contenu rétabli), mais la cible 2, dont l'appartenance n'a
	// jamais été scellée, reste refusée.
	if err := g.reglesScellees(ctx, 7, 1, 1); err != nil {
		t.Fatalf("cible 1 rétablie : %v", err)
	}
	if err := g.reglesScellees(ctx, 7, 1, 2); !errors.Is(err, access.ErrDenied) {
		t.Fatalf("appartenance non scellée : attendu refus, obtenu %v", err)
	}
}
