package gateway

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/vigilium-project/vigilium/internal/access"
	"github.com/vigilium-project/vigilium/internal/audit"
)

const fermee = `UPDATE timeframes SET hours='0,0,0,0,0,0,0' WHERE id=1`

// Chaque cause de refus laisse une ligne au journal, avec la personne et l'équipement, et la réponse faite à
// la personne ne change pas.
func TestRefusAuJournal(t *testing.T) {
	e := setup(t)
	code := e.g.totpEssai(t)
	verifier := func(chemin string, in map[string]any, attendu int, detail string) {
		t.Helper()
		n, out := e.g.demander(t, e.tok, chemin, in)
		if n != attendu || out["jeton"] != nil {
			t.Fatalf("%s %v : %d %v, attendu %d", chemin, in, n, out, attendu)
		}
		if n := e.journal("acces.refuse", detail); n != 1 {
			t.Errorf("%q : %d lignes au journal, attendu 1", detail, n)
		}
	}
	e.exec(`UPDATE grants SET need_mfa=1,features=features|?`, int64(access.BreakGlass))
	verifier("/acces/ouvrir", map[string]any{"Machine": 2, "Grant": 1}, 409, "AUTRE : accès non autorisé")
	verifier("/acces/ouvrir", map[string]any{"Machine": 987, "Grant": 1}, 409, "équipement inconnu : accès non autorisé")
	verifier("/acces/ouvrir", map[string]any{"Machine": 1, "Grant": 1, "Motif": "x", "Code": "000000"}, 401, "POSTE : code refusé")
	verifier("/acces/debloquer", map[string]any{"Machine": 2, "Grant": 1, "Motif": "x"}, 409, "AUTRE : déblocage exceptionnel non autorisé")
	e.exec(fermee)
	verifier("/acces/ouvrir", map[string]any{"Machine": 1, "Grant": 1, "Motif": "x"}, 409, "POSTE : hors plage horaire")
	verifier("/acces/debloquer", map[string]any{"Machine": 1, "Grant": 1, "Motif": "x", "Code": "000000"}, 401, "POSTE : déblocage exceptionnel, code refusé")
	var qui, ip string
	e.d.QueryRow(`SELECT actor,ip FROM audit WHERE event='acces.refuse' LIMIT 1`).Scan(&qui, &ip)
	if qui != "alex" || ip != "10.0.0.7" {
		t.Errorf("auteur %q depuis %q", qui, ip)
	}
	// Ni un accès accordé, ni un oubli de motif, ni une demande sans session ne sont des refus.
	avant := e.journal("acces.refuse", "")
	e.exec(`UPDATE timeframes SET hours='16777215,16777215,16777215,16777215,16777215,16777215,16777215' WHERE id=1`)
	e.exec(`UPDATE grants SET need_reason=1`)
	e.g.demander(t, e.tok, "/acces/ouvrir", map[string]any{"Machine": 1, "Grant": 1})
	e.g.demander(t, "", "/acces/ouvrir", map[string]any{"Machine": 2, "Grant": 1})
	if n, out := e.g.demander(t, e.tok, "/acces/ouvrir", map[string]any{"Machine": 1, "Grant": 1, "Motif": "x", "Code": code(0)}); n != 200 {
		t.Fatalf("accès permis : %d %v", n, out)
	}
	if n := e.journal("acces.refuse", ""); n != avant {
		t.Errorf("%d lignes en trop", n-avant)
	}
	if _, err := audit.Verify(context.Background(), e.d); err != nil {
		t.Error(err)
	}
}

// Une personne qui insiste, ou qui essaie tout le parc, ne remplit pas le journal, et n'empêche pas les
// refus d'une autre personne d'y figurer.
func TestRefusSansInondation(t *testing.T) {
	e := setup(t)
	for i := 100; i < 200; i++ {
		e.exec(`INSERT INTO machines(id,name,host,port,auth) VALUES(?,?,'127.0.0.1',1,'none')`, i, fmt.Sprintf("M%d", i))
	}
	for range 5 {
		e.g.demander(t, e.tok, "/acces/ouvrir", map[string]any{"Machine": 2, "Grant": 1})
	}
	if n := e.journal("acces.refuse", ""); n != 1 {
		t.Errorf("le même refus répété : %d lignes, attendu 1", n)
	}
	for i := 100; i < 200; i++ {
		e.g.demander(t, e.tok, "/acces/ouvrir", map[string]any{"Machine": i, "Grant": 1})
	}
	if n := e.journal("acces.refuse", ""); n != maxRefus+1 {
		t.Errorf("tout le parc essayé : %d lignes, attendu %d", n, maxRefus+1)
	}
	if n := e.journal("acces.refuse", "nombreux refus"); n != 1 {
		t.Errorf("le plafond doit être dit une fois : %d", n)
	}
	if noter, trop := e.g.refusANoter(2, "2|x", time.Now()); !noter || trop {
		t.Error("les refus d'une autre personne ne doivent pas être cachés")
	}
	if noter, trop := e.g.refusANoter(1, "2|accès non autorisé", time.Now().Add(periodeRefus)); !noter || trop {
		t.Error("une période plus tard, le refus est noté de nouveau")
	}
	if len(e.g.refus) != 1 {
		t.Errorf("mémoire non libérée : %d personnes", len(e.g.refus))
	}
}

// Un journal qui n'écrit plus ne transforme pas un refus en accord.
func TestRefusSansJournal(t *testing.T) {
	e := setup(t)
	e.exec(`DROP TABLE audit`)
	if n, out := e.g.demander(t, e.tok, "/acces/ouvrir", map[string]any{"Machine": 2, "Grant": 1}); n != 409 || out["jeton"] != nil {
		t.Errorf("%d %v", n, out)
	}
}
