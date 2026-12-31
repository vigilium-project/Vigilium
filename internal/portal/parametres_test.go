package portal

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/vigilium-project/vigilium/internal/auth"
	"github.com/vigilium-project/vigilium/internal/gateway"
)

// repond remplace la passerelle par une réponse fixe et rend les corps reçus.
func (s *site) repond(code int, v any) *[]string {
	recus := &[]string{}
	s.p.gw = &http.Client{Transport: fausse(func(r *http.Request) (*http.Response, error) {
		b, _ := io.ReadAll(r.Body)
		*recus = append(*recus, r.URL.Path+" "+string(b))
		w := httptest.NewRecorder()
		reply(w, code, v)
		return w.Result(), nil
	})}
	return recus
}

// La page dit d'où vient la plage en vigueur, et ce qui se passe tant qu'elle est vide.
func TestParametresPlage(t *testing.T) {
	s := setup(t)
	admin := s.user(1, 6, auth.StageFull)
	simple := s.user(2, 5, auth.StageFull)
	for _, c := range []struct {
		v       map[string]any
		attendu string
	}{
		{map[string]any{"reseaux": "", "interface": false, "alteree": false, "totale": false}, "Aucune plage définie"},
		{map[string]any{"reseaux": "10.0.0.0/8", "interface": false, "alteree": false, "totale": false}, "(BASTION_RESEAUX)"},
		{map[string]any{"reseaux": "0.0.0.0/0", "interface": false, "alteree": false, "totale": true}, "toutes les adresses (/0)"},
		{map[string]any{"reseaux": "10.0.0.0/8", "interface": true, "alteree": false, "totale": false}, "définie sur cette page"},
		{map[string]any{"reseaux": "", "interface": true, "alteree": true, "totale": false}, "modifiée hors du bastion"},
	} {
		s.repond(200, c.v)
		if w := s.do(admin, "GET", "/parametres", ""); w.Code != 200 || !strings.Contains(w.Body.String(), c.attendu) || !strings.Contains(w.Body.String(), `name="code"`) {
			t.Errorf("%s : %d", c.attendu, w.Code)
		}
	}
	s.repond(500, map[string]string{"error": "erreur interne"})
	if w := s.do(admin, "GET", "/parametres", ""); w.Code != 200 || !strings.Contains(w.Body.String(), "La passerelle ne répond pas") {
		t.Errorf("passerelle muette : %d", w.Code)
	}
	if w := s.do(simple, "GET", "/parametres", ""); w.Code != 403 {
		t.Errorf("sans droit complet : %d", w.Code)
	}
	recus := s.repond(200, map[string]string{"reseaux": "192.168.1.0/24"})
	if w := s.do(simple, "POST", "/parametres/plage", "reseaux=10.0.0.0/8&code=123456"); w.Code != 403 || len(*recus) != 0 {
		t.Errorf("envoi sans droit complet : %d %v", w.Code, *recus)
	}
	s.do(admin, "POST", "/parametres/plage", "reseaux=192.168.1.0/24&code=123456&facteur=totp")
	if msg := s.flash(admin); !strings.Contains(msg, "192.168.1.0/24") || len(*recus) == 0 || !strings.Contains((*recus)[0], `"Code":"123456"`) {
		t.Errorf("enregistrement : %q %v", msg, *recus)
	}
}

// La cause destinée à la personne est affichée avec le texte de la liste ; tout le reste reste générique.
func TestRaisonPasserelle(t *testing.T) {
	s := setup(t)
	admin := s.user(1, 6, auth.StageFull)
	s.exec(`INSERT INTO machines(id,name,host,port,auth,allow_weak,kind,scheme) VALUES(1,'carte','192.0.2.9',443,'none',0,'web','https')`)
	s.repond(502, map[string]string{"error": "dial tcp /run/secret", "raison": string(gateway.RaisonRefusee)})
	s.do(admin, "POST", "/targets/1", "do=inspect")
	if msg := s.flash(admin); !strings.Contains(msg, "refuse la connexion") || strings.Contains(msg, "secret") {
		t.Errorf("raison connue : %q", msg)
	}
	for _, v := range []map[string]string{{"error": "dial tcp /run/secret"}, {"error": "dial tcp /run/secret", "raison": "inventee"}} {
		s.repond(502, v)
		if w := s.do(admin, "POST", "/targets/1", "do=inspect"); w.Code != 500 || strings.Contains(w.Body.String(), "secret") {
			t.Errorf("%v : %d %s", v, w.Code, w.Body)
		}
	}
}
