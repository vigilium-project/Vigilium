package access

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/vigilium-project/vigilium/internal/db"
)

// Conditions portées par les groupes de cibles : la plus stricte l'emporte toujours, quel que soit le
// chemin (autorisation, groupe de l'autorisation, autre groupe de la même cible), et une autorisation plus
// souple n'annule jamais une exigence.
func TestConditionsParGroupe(t *testing.T) {
	d, err := db.Open(filepath.Join(t.TempDir(), "b.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	exec := func(q string, a ...any) {
		t.Helper()
		if _, err := d.Exec(q, a...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO users(id,name,display,pw_hash,totp_ok,must_change,created) VALUES(1,'u','U','x',1,0,0)`)
	exec(`INSERT INTO user_roles VALUES(1,5)`)
	exec(`INSERT INTO ugroups VALUES(1,'g')`)
	exec(`INSERT INTO ugroup_members VALUES(1,1)`)
	exec(`INSERT INTO mgroups(id,name) VALUES(1,'tous'),(2,'critiques'),(3,'ailleurs')`)
	exec(`INSERT INTO machines(id,name,host,port,auth,allow_weak,kind) VALUES(1,'a','192.0.2.1',22,'none',0,'ssh'),(2,'b','192.0.2.2',22,'none',0,'ssh')`)
	exec(`INSERT INTO mgroup_members(machine_id,group_id) VALUES(1,1),(1,2),(2,1)`)
	exec(`INSERT INTO grants(id,name,ugroup_id,mgroup_id,timeframe_id,features) VALUES(1,'souple',1,1,1,1),(2,'critique',1,2,1,1)`)

	for _, c := range []struct {
		nom                string
		autorisation       [2]int // motif, code exigés par l'autorisation 1
		tous, critiques    [2]int
		ailleurs           [2]int
		grant, cible       int64
		attMotif, attrCode bool
	}{
		{nom: "rien d'exigé", grant: 1, cible: 1},
		{nom: "autorisation seule", autorisation: [2]int{1, 1}, grant: 1, cible: 1, attMotif: true, attrCode: true},
		{nom: "groupe de l'autorisation", tous: [2]int{1, 0}, grant: 1, cible: 1, attMotif: true},
		{nom: "autre groupe de la cible, par l'autorisation souple", critiques: [2]int{1, 1}, grant: 1, cible: 1, attMotif: true, attrCode: true},
		{nom: "la cible hors du groupe strict n'est pas touchée", critiques: [2]int{1, 1}, grant: 1, cible: 2},
		{nom: "les exigences de deux groupes s'additionnent", tous: [2]int{1, 0}, critiques: [2]int{0, 1}, grant: 1, cible: 1, attMotif: true, attrCode: true},
		{nom: "groupe souple, autorisation stricte", autorisation: [2]int{0, 1}, grant: 1, cible: 1, attrCode: true},
		{nom: "un groupe sans la cible ne compte pas", ailleurs: [2]int{1, 1}, grant: 1, cible: 1},
		{nom: "l'autorisation du groupe strict", critiques: [2]int{0, 1}, grant: 2, cible: 1, attrCode: true},
	} {
		t.Run(c.nom, func(t *testing.T) {
			exec(`UPDATE grants SET need_reason=?,need_mfa=? WHERE id=1`, c.autorisation[0], c.autorisation[1])
			for id, v := range map[int][2]int{1: c.tous, 2: c.critiques, 3: c.ailleurs} {
				exec(`UPDATE mgroups SET need_reason=?,need_mfa=? WHERE id=?`, v[0], v[1], id)
			}
			g, err := Check(context.Background(), d, 1, c.grant, c.cible, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			if g.NeedReason != c.attMotif || g.NeedMFA != c.attrCode {
				t.Errorf("motif %t, code %t ; attendu %t, %t", g.NeedReason, g.NeedMFA, c.attMotif, c.attrCode)
			}
		})
	}
	// Une condition ne donne aucun droit : la cible 2 n'est pas dans le groupe de l'autorisation 2.
	if _, err := Check(context.Background(), d, 1, 2, 2, time.Now()); err != ErrDenied {
		t.Errorf("cible hors de l'autorisation : %v, attendu un refus", err)
	}
}
