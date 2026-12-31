package portal

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/vigilium-project/vigilium/internal/audit"
	"github.com/vigilium-project/vigilium/internal/auth"
	"github.com/vigilium-project/vigilium/internal/gateway"
)

type fausse func(*http.Request) (*http.Response, error)

func (f fausse) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// siteWeb prépare une cible web autorisée et une passerelle factice qui n'accepte que le code 123456.
func siteWeb(t *testing.T) (*site, string) {
	s := setup(t)
	u := s.user(1, 5, auth.StageFull)
	s.exec(`INSERT INTO ugroups VALUES(1,'g')`)
	s.exec(`INSERT INTO ugroup_members VALUES(1,1)`)
	s.exec(`INSERT INTO mgroups(id,name) VALUES(1,'m')`)
	s.exec(`INSERT INTO machines(id,name,host,port,auth,allow_weak,kind,scheme) VALUES(1,'bmc','10.0.0.9',443,'none',0,'web','https')`)
	s.exec(`INSERT INTO mgroup_members VALUES(1,1)`)
	s.exec(`INSERT INTO grants(id,name,ugroup_id,mgroup_id,timeframe_id,features) VALUES(1,'web',1,1,1,1024)`)
	s.p.gw = &http.Client{Transport: fausse(func(r *http.Request) (*http.Response, error) {
		b, _ := io.ReadAll(r.Body)
		w := httptest.NewRecorder()
		if r.URL.Path != "/totp/verify" || !strings.Contains(string(b), `"123456"`) {
			w.Code = http.StatusForbidden
		}
		io.WriteString(w.Body, "{}")
		return w.Result(), nil
	})}
	return s, u
}

func (s *site) nombre(q string) (n int) {
	s.t.Helper()
	if err := s.d.QueryRow(q).Scan(&n); err != nil {
		s.t.Fatal(err)
	}
	return n
}

// Motif et TOTP sont demandés avant l'ouverture, et suivent le passage puis le jeton que la passerelle
// contrôle. Rien n'est créé tant qu'il manque l'un des deux.
func TestConsoleConditions(t *testing.T) {
	const adresse = "/console?grant=1&machine=1"
	s, u := siteWeb(t)
	s.exec(`UPDATE grants SET need_reason=1,need_mfa=1`)
	w := s.do(u, "GET", adresse, "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `name="reason"`) || !strings.Contains(w.Body.String(), `name="code"`) {
		t.Fatalf("formulaire attendu : %d %s", w.Code, w.Body)
	}
	for form, attendu := range map[string]string{
		"grant=1&machine=1&code=123456":                                    "motif",
		"grant=1&machine=1&reason=panne&code=000000":                       "TOTP refusé",
		"grant=1&machine=1&code=123456&reason=" + strings.Repeat("a", 301): "trop long",
		"grant=1&machine=9&reason=panne&code=123456":                       "n'existe pas",
	} {
		w := s.do(u, "POST", adresse, form)
		// L'erreur revient au formulaire de cette cible, pas à une page qui ne la connaît plus.
		if w.Code != 303 || w.Header().Get("Location") != adresse {
			t.Errorf("%s : %d %q", form, w.Code, w.Header().Get("Location"))
		}
		if msg := s.flash(u); !strings.Contains(msg, attendu) {
			t.Errorf("%s : message %q", form, msg)
		}
	}
	if n := s.nombre(`SELECT count(*) FROM web_handoff`); n != 0 {
		t.Fatalf("%d passage(s) créé(s) sans les conditions", n)
	}
	w = s.do(u, "POST", adresse, "grant=1&machine=1&reason=panne&code=123456")
	_, lien, ok := strings.Cut(w.Header().Get("Refresh"), "url=")
	if w.Code != 200 || !ok || !strings.HasPrefix(lien, "https://console.bastion.test/web/_ouvrir?t=") {
		t.Fatalf("ouverture : %d, Refresh %q", w.Code, w.Header().Get("Refresh"))
	}
	if csp := w.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "form-action 'self';") {
		t.Errorf("CSP assouplie : %s", csp)
	}
	rec := httptest.NewRecorder()
	s.h.ServeHTTP(rec, httptest.NewRequest("GET", lien, nil))
	if rec.Code != 200 || rec.Header().Get("Refresh") != "0; url=/" || len(rec.Result().Cookies()) != 1 || rec.Result().Cookies()[0].Name != gateway.WebCookie {
		t.Fatalf("passage : %d", rec.Code)
	}
	if n := s.nombre(`SELECT count(*) FROM web_tokens WHERE reason='panne' AND mfa=1`); n != 1 {
		t.Fatal("motif et TOTP n'ont pas suivi jusqu'au jeton")
	}
	// Un seul des deux exigé : le jeton ne prétend pas à un TOTP que personne n'a donné.
	s.exec(`UPDATE grants SET need_mfa=0`)
	if w := s.do(u, "POST", adresse, "grant=1&machine=1&reason=panne"); w.Code != 200 {
		t.Fatalf("motif seul : %d", w.Code)
	}
	if n := s.nombre(`SELECT mfa FROM web_handoff`); n != 0 {
		t.Fatal("TOTP noté sans avoir été vérifié")
	}
}

// Une action sensible demandée par un compte sans TOTP dit quoi faire, au lieu de parler d'un mauvais code.
func TestActionSansTOTP(t *testing.T) {
	s, u := siteWeb(t)
	s.p.gw = &http.Client{Transport: fausse(func(*http.Request) (*http.Response, error) {
		w := httptest.NewRecorder()
		reply(w, 403, map[string]string{"error": "aucun code TOTP n'est configuré sur ce compte, et cette action en exige un"})
		return w.Result(), nil
	})}
	s.exec(`INSERT INTO timeframes(id,name,hours) VALUES(9,'fermee','0,0,0,0,0,0,0')`)
	s.exec(`UPDATE grants SET need_mfa=1`)
	attendu := func(quoi, texte string) {
		t.Helper()
		if !strings.Contains(texte, "aucun code TOTP") {
			t.Errorf("%s : %q", quoi, texte)
		}
	}
	s.do(u, "POST", "/console?grant=1&machine=1", "grant=1&machine=1&code=123456")
	attendu("console", s.flash(u))
	attendu("ticket", s.do(u, "POST", "/ticket", "grant=1&machine=1&code=123456").Body.String())
	s.exec(`UPDATE grants SET timeframe_id=9`)
	s.do(u, "POST", "/breakglass?grant=1&machine=1", "grant=1&machine=1&reason=x&code=123456")
	attendu("déblocage", s.flash(u))
}

// Hors plage, le déblocage exceptionnel vaut aussi pour une console web. Une fois posé, « Mes accès »
// propose d'ouvrir la cible, jusqu'à son échéance ou au retrait de la fonction.
func TestConsoleDebloquee(t *testing.T) {
	s, u := siteWeb(t)
	s.exec(`INSERT INTO timeframes(id,name,hours) VALUES(9,'fermee','0,0,0,0,0,0,0')`)
	s.exec(`UPDATE grants SET timeframe_id=9,features=features&~1024`)
	acces := func() string { return s.do(u, "GET", "/access", "").Body.String() }
	if strings.Contains(acces(), "/breakglass") {
		t.Error("déblocage proposé sans que l'autorisation le permette")
	}
	s.exec(`UPDATE grants SET features=features|1024`)
	if b := acces(); !strings.Contains(b, "/breakglass?grant=1") || strings.Contains(b, "/console?grant=1") {
		t.Error("hors plage : déblocage attendu, console fermée")
	}
	if w := s.do(u, "GET", "/breakglass?grant=1&machine=1", ""); w.Code != 200 || !strings.Contains(w.Body.String(), "n'est pas filmée") {
		t.Errorf("page de déblocage : %d", w.Code)
	}
	s.exec(`INSERT INTO breakglass(user_id,grant_id,machine_id,reason,created,expires) VALUES(1,1,1,'x',0,?)`, time.Now().Add(time.Hour).Unix())
	if b := acces(); !strings.Contains(b, "/console?grant=1") || !strings.Contains(b, "Débloqué jusqu") {
		t.Error("accès débloqué mais pas ouvrable")
	}
	if w := s.do(u, "GET", "/console?grant=1&machine=1", ""); w.Code != 303 && w.Code != 200 {
		t.Errorf("console débloquée : %d", w.Code)
	}
	s.exec(`UPDATE breakglass SET expires=1`)
	if strings.Contains(acces(), "/console?grant=1") {
		t.Error("console encore proposée après l'échéance")
	}
}

// Le relevé d'une console ne montre que ses propres lignes, aux seuls rôles qui relisent les
// enregistrements, et sa lecture est inscrite au journal.
func TestReleveConsole(t *testing.T) {
	s, u := siteWeb(t)
	auditeur := s.user(3, 4, auth.StageFull)
	for _, id := range []string{"1", "11"} {
		s.exec(`INSERT INTO vnc_sessions(id,user_name,machine_name,account_name,grant_name,ip,features,reason,started,ended,web) VALUES(` + id + `,'u1','bmc','','web','10.0.0.1',0,'panne',1,2,1)`)
	}
	for _, l := range [][2]string{{"session.web.ouverte", "n° 1, bmc"}, {"session.web.requete", "n° 1, bmc GET /page-une -> 200 (3 o)"},
		{"session.web.requete", "n° 11, bmc GET /page-autre -> 200 (3 o)"}, {"session.ouverte", "n° 1, session-vnc"}} {
		if err := audit.Log(context.Background(), s.d, "u1", "10.0.0.1", l[0], l[1]); err != nil {
			t.Fatal(err)
		}
	}
	if b := s.do(auditeur, "GET", "/sessions", "").Body.String(); !strings.Contains(b, "/releve?id=1\"") {
		t.Error("relevé non proposé dans Sessions")
	}
	w := s.do(auditeur, "GET", "/releve?id=1", "")
	if b := w.Body.String(); w.Code != 200 || !strings.Contains(b, "/page-une") || strings.Contains(b, "/page-autre") || strings.Contains(b, "session-vnc") {
		t.Errorf("relevé : %d %s", w.Code, b)
	}
	if n := s.nombre(`SELECT count(*) FROM audit WHERE event='enregistrement.relu' AND detail LIKE 'session n° 1,%'`); n != 1 {
		t.Errorf("%d lecture(s) au journal, attendu 1", n)
	}
	if w := s.do(u, "GET", "/releve?id=1", ""); w.Code != 403 {
		t.Errorf("relevé lu sans le droit : %d", w.Code)
	}
}

// Une console ouverte figure dans les sessions et se coupe comme les autres.
func TestConsoleDansSessions(t *testing.T) {
	s, _ := siteWeb(t)
	admin := s.user(2, 6, auth.StageFull)
	s.exec(`INSERT INTO vnc_sessions(id,user_name,machine_name,account_name,grant_name,ip,features,reason,started,web) VALUES(1,'u1','bmc','','web','10.0.0.1',0,'panne',1,1)`)
	for _, page := range []string{"/sessions", "/dashboard"} {
		if b := s.do(admin, "GET", page, "").Body.String(); !strings.Contains(b, "Console web") || !strings.Contains(b, "Couper") {
			t.Errorf("%s ne montre pas la console ouverte", page)
		}
	}
	s.do(admin, "POST", "/sessions", "id=1")
	if n := s.nombre(`SELECT kill FROM vnc_sessions`); n != 1 {
		t.Error("coupure non demandée")
	}
}
