package portal

import (
	"strings"
	"testing"
	"time"

	"github.com/vigilium-project/vigilium/internal/auth"
)

func revueSite(t *testing.T) *site {
	t.Helper()
	s := setup(t)
	s.exec(`INSERT INTO ugroups VALUES(1,'équipe')`)
	s.exec(`INSERT INTO mgroups(id,name) VALUES(1,'postes')`)
	s.exec(`INSERT INTO grants(id,name,ugroup_id,mgroup_id,timeframe_id) VALUES(1,'acces-postes',1,1,1)`)
	s.exec(`INSERT INTO grants(id,name,ugroup_id,mgroup_id,timeframe_id,enabled) VALUES(2,'acces-serveurs',1,1,1,0)`)
	return s
}

func TestRevue(t *testing.T) {
	s := revueSite(t)
	tok := s.user(1, 1, auth.StageFull) // Administrateur des accès : grants en édition
	b := s.do(tok, "GET", "/revue", "").Body.String()
	for _, x := range []string{"Jamais revue", "acces-postes", "acces-serveurs", "Marquer les 2 habilitations", "Désactivée"} {
		if !strings.Contains(b, x) {
			t.Errorf("absent de la page : %q", x)
		}
	}
	if w := s.do(tok, "POST", "/revue", ""); w.Code != 303 || w.Header().Get("Location") != "/revue" {
		t.Fatalf("marquage : %d %q", w.Code, w.Header().Get("Location"))
	}
	if f := s.flash(tok); !strings.Contains(f, "Revue des 2 habilitations") {
		t.Errorf("flash : %q", f)
	}
	if a, e, d := s.dernier(); a != "u1" || e != "habilitations.revue" || d != "2 habilitations en cours revues" {
		t.Errorf("ligne au journal : %q %q %q", a, e, d)
	}
	if b = s.do(tok, "GET", "/revue", "").Body.String(); !strings.Contains(b, "Revue à jour") || !strings.Contains(b, "par u1") || strings.Contains(b, "Revue à refaire") {
		t.Error("après marquage, la revue doit être à jour")
	}
}

// Une revue plus vieille qu'un trimestre est signalée comme à refaire.
func TestRevueArefaire(t *testing.T) {
	s := revueSite(t)
	tok := s.user(1, 1, auth.StageFull)
	vieux := time.Now().Add(-120 * 24 * time.Hour).Unix()
	s.exec(`INSERT INTO audit VALUES(500,?,'u9','','habilitations.revue','ancienne','','')`, vieux)
	if b := s.do(tok, "GET", "/revue", "").Body.String(); !strings.Contains(b, "Revue à refaire") || strings.Contains(b, "Jamais revue") {
		t.Error("une revue trop ancienne doit être à refaire")
	}
}

// Le droit « grants » garde la page et le marquage.
func TestRevueDroits(t *testing.T) {
	s := revueSite(t)
	sans := s.user(2, 5, auth.StageFull) // Utilisateur : aucun droit sur les autorisations
	for _, x := range [][2]string{{"GET", "/revue"}, {"POST", "/revue"}} {
		if w := s.do(sans, x[0], x[1], ""); w.Code != 403 {
			t.Errorf("%s %s sans droit : %d", x[0], x[1], w.Code)
		}
	}
}
