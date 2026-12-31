package portal

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/vigilium-project/vigilium/internal/auth"
	"github.com/vigilium-project/vigilium/internal/gateway"
)

// ouvrir demande la console de la cible n° 1 et rend l'adresse d'ouverture.
func (s *site) ouvrir(u string) string {
	s.t.Helper()
	w := s.do(u, "POST", "/console", "grant=1&machine=1")
	_, lien, ok := strings.Cut(w.Header().Get("Refresh"), "url=")
	if w.Code != 200 || !ok {
		s.t.Fatalf("/console : %d %s", w.Code, w.Body)
	}
	return lien
}

// Une adresse par équipement si le certificat et le DNS suivent, sinon l'adresse commune.
func TestAdresseConsole(t *testing.T) {
	s, u := siteWeb(t)
	const propre, commune = "https://c1.console.bastion.test/", "https://console.bastion.test/"
	dns := map[string][]string{}
	questions := 0
	s.p.resoudre = func(_ context.Context, nom string) ([]string, error) {
		questions++
		if ip := dns[nom]; ip != nil {
			return ip, nil
		}
		return nil, errors.New("inconnu")
	}
	joker := false
	s.p.CertCouvre = func(nom string) bool { return joker || !strings.HasPrefix(nom, "c1.") }
	for _, c := range []struct {
		nom    string
		joker  bool
		dns    map[string][]string
		debut  string
		raison string
	}{
		{"rien", false, nil, commune, "certificat"},
		{"DNS sans certificat", false, map[string][]string{"c1.console.bastion.test": {"192.0.2.1"}}, commune, "certificat"},
		{"certificat sans DNS", true, nil, commune, "DNS"},
		{"nom qui mène ailleurs", true, map[string][]string{"c1.console.bastion.test": {"192.0.2.9"}, "console.bastion.test": {"192.0.2.1"}}, commune, "DNS"},
		{"les deux", true, map[string][]string{"c1.console.bastion.test": {"192.0.2.1"}, "console.bastion.test": {"192.0.2.1"}}, propre, ""},
	} {
		joker, dns, s.p.noms = c.joker, c.dns, nil
		if lien := s.ouvrir(u); !strings.HasPrefix(lien, c.debut) {
			t.Errorf("%s : %s", c.nom, lien)
		}
		if _, pourquoi := s.p.adresseConsole(t.Context(), 1); (c.raison == "") != (pourquoi == "") || !strings.Contains(pourquoi, c.raison) {
			t.Errorf("%s : raison %q", c.nom, pourquoi)
		}
	}
	questions = 0
	s.ouvrir(u)
	if questions != 0 {
		t.Errorf("%d question(s) au DNS malgré la réponse gardée", questions)
	}
	// L'administrateur voit pourquoi il n'y a qu'une adresse.
	joker = false
	admin := s.user(2, 6, auth.StageFull)
	if b := s.do(admin, "GET", "/parametres", "").Body.String(); !strings.Contains(b, "ne couvre pas *.console.bastion.test") {
		t.Error("repli non expliqué dans les Paramètres")
	}
}

// Le passage d'une cible ne s'ouvre pas à l'adresse d'une autre, et le jeton posé est lié à l'adresse.
func TestOuvertureParAdresse(t *testing.T) {
	s, u := siteWeb(t)
	s.p.CertCouvre = func(string) bool { return true }
	s.p.resoudre = func(context.Context, string) ([]string, error) { return []string{"192.0.2.1"}, nil }
	aller := func(lien string, entetes ...string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", lien, nil)
		for i := 0; i+1 < len(entetes); i += 2 {
			r.Header.Set(entetes[i], entetes[i+1])
		}
		w := httptest.NewRecorder()
		s.h.ServeHTTP(w, r)
		return w
	}
	if w := aller(strings.Replace(s.ouvrir(u), "//c1.", "//c5.", 1)); w.Code != http.StatusForbidden || len(w.Result().Cookies()) != 0 {
		t.Errorf("adresse d'un autre équipement : %d", w.Code)
	}
	if n := s.nombre(`SELECT count(*) FROM web_tokens`); n != 0 {
		t.Error("jeton créé pour une autre adresse")
	}
	if w := aller(s.ouvrir(u), "Sec-Fetch-Dest", "iframe"); w.Code != http.StatusForbidden {
		t.Errorf("ouverture dans un cadre : %d", w.Code)
	}
	w := aller(s.ouvrir(u), "Sec-Fetch-Dest", "document")
	if w.Code != 200 || len(w.Result().Cookies()) != 1 {
		t.Fatalf("ouverture : %d", w.Code)
	}
	if c := w.Result().Cookies()[0]; c.Name != gateway.WebCookie || !strings.HasPrefix(c.Value, "c1.") || c.Domain != "" {
		t.Errorf("cookie : %+v", c)
	}
	for hote, code := range map[string]int{"c1.console.bastion.test": 502, "c03.console.bastion.test": 421, "x.console.bastion.test": 421, "c1.console.pirate.test": 421, "c1.bastion.test": 421} {
		if w := aller("https://" + hote + "/"); w.Code != code { // 502 : reconnu, mais pas de passerelle dans ce test
			t.Errorf("%s : %d, attendu %d", hote, w.Code, code)
		}
	}
	// Une seule route du portail existe sous ces noms, et aucune API.
	if w := aller("https://c1.console.bastion.test/login"); w.Code != 502 {
		t.Errorf("/login sous l'adresse d'un équipement : %d", w.Code)
	}
}
