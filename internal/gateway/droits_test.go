package gateway

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/vigilium-project/vigilium/internal/db"
	"github.com/vigilium-project/vigilium/internal/vault"
)

// TestAmorcerDroits vérifie l'amorçage : après le démarrage, chaque règle de droits présente porte un
// sceau valide, une règle modifiée après coup n'est plus prouvée (le sceau atteste l'ancien contenu), et
// une règle jamais scellée n'est pas prouvée (échec fermé).
func TestAmorcerDroits(t *testing.T) {
	d, err := db.Open(filepath.Join(t.TempDir(), "b.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	v, _ := vault.FromKey(vault.NewKey())
	g := &Gateway{DB: d, Vault: v}
	ctx := context.Background()

	// Un compte avec le rôle « Administrateur complet » (6), qui porte déjà role_perms au schéma frais.
	if _, err := d.Exec(`INSERT INTO users(id,name,display,pw_hash,created) VALUES(7,'adm','Adm','x',0)`); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO user_roles(user_id,role_id) VALUES(7,6)`); err != nil {
		t.Fatal(err)
	}
	// Une autorisation complète vers une cible, via groupes et plage horaire.
	if _, err := d.Exec(`INSERT INTO ugroups(id,name) VALUES(1,'u')`); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO ugroup_members(group_id,user_id) VALUES(1,7)`); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO mgroups(id,name,need_mfa) VALUES(1,'m',1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO machines(id,name,host,port,auth) VALUES(1,'c','h',5900,'vnc')`); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO mgroup_members(group_id,machine_id) VALUES(1,1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO grants(id,name,ugroup_id,mgroup_id,timeframe_id,features) VALUES(1,'g',1,1,1,1024)`); err != nil {
		t.Fatal(err)
	}

	if err := g.AmorcerDroits(ctx); err != nil {
		t.Fatalf("amorçage : %v", err)
	}

	// Règles scellées et prouvées.
	if !g.prouveRegle(ctx, "user_role", cle2(7, 6), ctxUserRole(7, 6)) {
		t.Error("le rôle de l'administrateur devrait être scellé")
	}
	if !g.prouveRegle(ctx, "role_perm", cle2s(6, "connect"), ctxRolePerm(6, "connect", 2)) {
		t.Error("la permission connect du rôle complet devrait être scellée")
	}
	if !g.prouveRegle(ctx, "grant", cle1(1), ctxGrant(1, "g", 1, 1, 1, 0, 1, 1024, 0, 0, 1, 120, 15)) {
		t.Error("l'autorisation devrait être scellée")
	}
	if !g.prouveRegle(ctx, "ugroup_member", cle2(1, 7), ctxUgroupMembre(1, 7)) {
		t.Error("l'appartenance au groupe d'utilisateurs devrait être scellée")
	}
	if !g.prouveRegle(ctx, "mgroup_member", cle2(1, 1), ctxMgroupMembre(1, 1)) {
		t.Error("l'appartenance au groupe de cibles devrait être scellée")
	}
	if !g.prouveRegle(ctx, "mgroup", cle1(1), ctxMgroupFlags(1, 0, 1)) {
		t.Error("les exigences du groupe de cibles devraient être scellées")
	}
	if !g.prouveRegle(ctx, "timeframe", cle1(1), ctxTimeframe(1, "16777215,16777215,16777215,16777215,16777215,16777215,16777215")) {
		t.Error("la plage horaire devrait être scellée")
	}

	// Contenu changé : le sceau atteste l'ancien niveau, pas le nouveau.
	if g.prouveRegle(ctx, "role_perm", cle2s(6, "connect"), ctxRolePerm(6, "connect", 1)) {
		t.Error("un niveau modifié ne devrait pas être prouvé par le sceau de l'ancien")
	}
	// Règle jamais scellée.
	if g.prouveRegle(ctx, "user_role", cle2(99, 6), ctxUserRole(99, 6)) {
		t.Error("une règle sans sceau ne devrait pas être prouvée")
	}

	// effacerRegle retire le sceau ; la règle n'est alors plus prouvée.
	if err := g.effacerRegle(ctx, d, "user_role", cle2(7, 6)); err != nil {
		t.Fatal(err)
	}
	if g.prouveRegle(ctx, "user_role", cle2(7, 6), ctxUserRole(7, 6)) {
		t.Error("après effacement, la règle ne devrait plus être prouvée")
	}

	// Idempotence : ré-amorcer ne casse rien et rescelle la règle effacée.
	if err := g.AmorcerDroits(ctx); err != nil {
		t.Fatalf("second amorçage : %v", err)
	}
	if !g.prouveRegle(ctx, "user_role", cle2(7, 6), ctxUserRole(7, 6)) {
		t.Error("le second amorçage devrait resceller la règle")
	}
}
