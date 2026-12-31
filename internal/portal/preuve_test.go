package portal

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"

	"github.com/vigilium-project/vigilium/internal/auth"
	"github.com/vigilium-project/vigilium/internal/gateway"
	"github.com/vigilium-project/vigilium/internal/vault"
)

// vraiePasserelle branche le portail sur une passerelle complète, sur la même base, et donne un TOTP à la
// personne n° 1. Elle rend de quoi calculer un code ; chacun ne sert qu'une fois.
func (s *site) vraiePasserelle() func() string {
	s.t.Helper()
	v, err := vault.FromKey(vault.NewKey())
	if err != nil {
		s.t.Fatal(err)
	}
	k, err := totp.Generate(totp.GenerateOpts{Issuer: "Bastion", AccountName: "u1"})
	if err != nil {
		s.t.Fatal(err)
	}
	s.exec(`UPDATE users SET totp_ok=1,totp_enc=? WHERE id=1`, v.Seal(vault.TOTPContext(1), []byte(k.Secret())))
	h := (&gateway.Gateway{DB: s.d, Vault: v}).Handler()
	s.p.gw = &http.Client{Transport: fausse(func(r *http.Request) (*http.Response, error) {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Result(), nil
	})}
	return func() string {
		c, err := totp.GenerateCode(k.Secret(), time.Now())
		if err != nil {
			s.t.Fatal(err)
		}
		return c
	}
}

// Le portail n'admet que ce qui part de ses pages. Une console est du même site, pas de la même origine.
func TestMemeOrigine(t *testing.T) {
	const moi, console = "https://bastion.test", "https://c1.console.bastion.test"
	for _, c := range []struct {
		quoi, methode, chemin string
		entetes               []string
		admis                 bool
	}{
		{"adresse saisie", "GET", "/access", []string{"Sec-Fetch-Site", "none"}, true},
		{"page du portail", "GET", "/access", []string{"Sec-Fetch-Site", "same-origin"}, true},
		{"navigateur ancien", "GET", "/access", nil, true},
		{"lien dans un courriel web", "GET", "/access", []string{"Sec-Fetch-Site", "cross-site", "Sec-Fetch-Mode", "navigate", "Sec-Fetch-Dest", "document"}, true},
		{"image d'une console", "GET", "/access", []string{"Sec-Fetch-Site", "same-site", "Sec-Fetch-Mode", "no-cors", "Sec-Fetch-Dest", "image"}, false},
		{"cadre d'une console", "GET", "/access", []string{"Sec-Fetch-Site", "same-site", "Sec-Fetch-Mode", "navigate", "Sec-Fetch-Dest", "iframe"}, false},
		{"lecture par une console", "GET", "/session", []string{"Sec-Fetch-Site", "same-site", "Sec-Fetch-Mode", "cors", "Origin", console}, false},
		{"fichier depuis ailleurs", "GET", "/fichier/reception", []string{"Sec-Fetch-Site", "same-site", "Sec-Fetch-Mode", "navigate", "Sec-Fetch-Dest", "document"}, false},
		{"envoi du portail", "POST", "/logout", []string{"Sec-Fetch-Site", "same-origin", "Origin", moi}, true},
		{"envoi, Origin seul", "POST", "/logout", []string{"Origin", moi}, true},
		{"envoi sans aucune annonce", "POST", "/logout", nil, false},
		{"envoi d'une console", "POST", "/logout", []string{"Sec-Fetch-Site", "same-site", "Origin", console}, false},
		{"envoi d'une console, Origin seul", "POST", "/logout", []string{"Origin", console}, false},
		{"formulaire du portail (Referrer-Policy: no-referrer)", "POST", "/logout", []string{"Sec-Fetch-Site", "same-origin", "Origin", "null"}, true},
		{"origine masquée, rien ne la confirme", "POST", "/logout", []string{"Origin", "null"}, false},
		{"formulaire d'une console, origine masquée", "POST", "/logout", []string{"Sec-Fetch-Site", "same-site", "Origin", "null"}, false},
		{"cadre isolé", "POST", "/logout", []string{"Sec-Fetch-Site", "cross-site", "Origin", "null"}, false},
		{"écran, origine masquée", "GET", "/ws/vnc", []string{"Sec-Fetch-Site", "same-origin", "Origin", "null"}, false},
		{"envoi sans page", "POST", "/logout", []string{"Sec-Fetch-Site", "none"}, false},
		{"en clair", "POST", "/logout", []string{"Origin", "http://bastion.test"}, false},
		{"autre port", "POST", "/logout", []string{"Origin", moi + ":8443"}, false},
		{"écran du portail", "GET", "/ws/vnc", []string{"Sec-Fetch-Site", "same-origin", "Origin", moi}, true},
		{"écran sans origine", "GET", "/ws/vnc", nil, false},
		{"écran d'une console", "GET", "/ws/ssh", []string{"Origin", console}, false},
		{"écran, sites contradictoires", "GET", "/ws/ssh", []string{"Sec-Fetch-Site", "same-site", "Origin", moi}, false},
	} {
		r := httptest.NewRequest(c.methode, moi+c.chemin, nil)
		for i := 0; i+1 < len(c.entetes); i += 2 {
			r.Header.Set(c.entetes[i], c.entetes[i+1])
		}
		vu := false
		w := httptest.NewRecorder()
		memeOrigine(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { vu = true })).ServeHTTP(w, r)
		if vu != c.admis || !vu && w.Code != http.StatusForbidden {
			t.Errorf("%s : admis %v, code %d", c.quoi, vu, w.Code)
		}
	}
}

// Suivre un lien ne crée rien : une console, un ticket ou un prolongement de session demandent un envoi.
func TestLectureSansEffet(t *testing.T) {
	s, u := siteWeb(t)
	if w := s.do(u, "GET", "/console?grant=1&machine=1", ""); w.Code != 200 || !strings.Contains(w.Body.String(), "Ouvrir la console") {
		t.Errorf("page d'ouverture : %d", w.Code)
	}
	if n := s.nombre(`SELECT count(*) FROM web_handoff`); n != 0 {
		t.Error("un lien suffit à créer un passage")
	}
	for _, chemin := range []string{"/keepalive", "/ticket?grant=1&machine=1"} {
		if w := s.do(u, "GET", chemin, ""); w.Code == 200 {
			t.Errorf("GET %s accepté", chemin)
		}
	}
}

// Un portail qui écrit lui-même dans la base un passage ou un ticket n'ouvre rien.
func TestPassageEcritParLePortail(t *testing.T) {
	s, u := siteWeb(t)
	s.exec(`INSERT INTO web_handoff(hash,web_hash,machine_id,grant_id,expires,mfa) VALUES(?,?,1,1,?,1)`, auth.Hash("forge"), auth.Hash(u), time.Now().Unix()+30)
	w := httptest.NewRecorder()
	s.h.ServeHTTP(w, httptest.NewRequest("GET", "https://console.bastion.test/web/_ouvrir?t=forge", nil))
	if w.Code != http.StatusForbidden || len(w.Result().Cookies()) != 0 {
		t.Fatalf("passage sans preuve : %d", w.Code)
	}
}

// Chacun voit et ferme ses propres consoles, jamais celles d'un autre, ni une session VNC.
func TestFermerSaConsole(t *testing.T) {
	s, u := siteWeb(t)
	s.exec(`INSERT INTO vnc_sessions(id,user_name,machine_name,account_name,grant_name,ip,features,reason,started,web) VALUES
 (1,'u1','bmc','','web','10.0.0.1',0,'',1,1),(2,'u2','bmc-autre','','web','10.0.0.1',0,'',1,1),(3,'u1','poste','','vnc','10.0.0.1',0,'',1,0)`)
	b := s.do(u, "GET", "/access", "").Body.String()
	if !strings.Contains(b, "consoles web ouvertes") || !strings.Contains(b, `name="id" value="1"`) || strings.Contains(b, "bmc-autre") || strings.Contains(b, `name="id" value="3"`) {
		t.Error("liste des consoles ouvertes incorrecte")
	}
	for id, attendu := range map[string]int{"1": gateway.CoupureSoi, "2": 0, "3": 0} {
		s.do(u, "POST", "/console/fermer", "id="+id)
		if n := s.nombre(`SELECT kill FROM vnc_sessions WHERE id=` + id); n != attendu {
			t.Errorf("session %s : kill=%d, attendu %d", id, n, attendu)
		}
	}
	// Les demandes refusées restent au journal, suivies de leur annulation.
	if n, a := s.nombre(`SELECT count(*) FROM audit WHERE event='session.web.fermeture_demandee'`), s.nombre(`SELECT count(*) FROM audit WHERE event='session.web.fermeture_demandee.annule'`); n != 3 || a != 2 {
		t.Errorf("journal : %d demande(s), %d annulation(s)", n, a)
	}
}
