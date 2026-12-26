package gateway

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/vigilium-project/vigilium/internal/auth"
)

// envoieWeb passe par Handler, comme le portail, avec le nom des consoles que voit le navigateur.
func (g *Gateway) envoieWeb(jeton, methode, chemin string, entetes ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(methode, chemin, nil)
	r.Host = "console.bastion.test"
	r.AddCookie(&http.Cookie{Name: WebCookie, Value: jeton})
	for i := 0; i+1 < len(entetes); i += 2 {
		r.Header.Add(entetes[i], entetes[i+1])
	}
	w := httptest.NewRecorder()
	g.Handler().ServeHTTP(w, r)
	return w
}

// Une page de connexion par cookie fonctionne : la passerelle garde les cookies de l'équipement et les
// lui rend. Rien de ce que le navigateur envoie comme cookie n'atteint l'équipement.
func TestWebCookiesEquipement(t *testing.T) {
	var recu string
	g, jeton, session := consoleEssai(t, func(w http.ResponseWriter, r *http.Request) {
		recu = r.Header.Get("Cookie")
		if r.URL.Path == "/login" {
			w.Header().Add("Set-Cookie", "SESSION=secret; Path=/; HttpOnly; Domain=equipement.exemple.lan")
			w.Header().Add("Set-Cookie", "XSRF=lisible; Path=/ui; Domain=bastion.test; Max-Age=999999")
			w.Header().Add("Set-Cookie", WebCookie+"=vole; Path=/; Secure")
			w.Header().Add("Set-Cookie", Cookie+"=vole; Path=/; Secure")
			w.Header().Set("Clear-Site-Data", `"cookies"`)
		}
	})
	w := g.envoieWeb(jeton, "POST", "/web/login", "Cookie", Cookie+"=portail; AUTRE=equipement-voisin")
	if recu != "" {
		t.Fatalf("cookies du navigateur transmis à l'équipement : %q", recu)
	}
	c := w.Result().Cookies()
	if len(c) != 1 || c[0].Name != "XSRF" || c[0].Domain != "" || c[0].Path != "/" || !c[0].Secure || c[0].MaxAge != 0 {
		t.Fatalf("cookies rendus au navigateur : %v (attendu : XSRF seul, sans domaine ni durée)", c)
	}
	if w.Header().Get("Clear-Site-Data") != "" {
		t.Error("l'équipement peut effacer les cookies du portail")
	}
	g.envoieWeb(jeton, "GET", "/web/etat")
	if recu != "SESSION=secret" {
		t.Fatalf("session de l'équipement perdue : %q", recu)
	}
	g.envoieWeb(jeton, "GET", "/web/ui/etat")
	if !strings.Contains(recu, "SESSION=secret") || !strings.Contains(recu, "XSRF=lisible") {
		t.Fatalf("cookies du chemin /ui : %q", recu)
	}

	// Une autre ouverture repart sans les cookies de la première.
	g.exec(t, `INSERT INTO web_tokens(hash,web_hash,machine_id,grant_id,started,expires,kill,reason,mfa)
		SELECT ?,?,machine_id,grant_id,started,expires,0,reason,mfa FROM web_tokens`, auth.Hash("autre"), session)
	g.envoieWeb("autre", "GET", "/web/etat")
	if recu != "" {
		t.Fatalf("cookies d'une console passés à une autre : %q", recu)
	}
	// Une console close oublie les siens.
	g.finirWeb(t.Context(), 1, "essai")
	g.bocauxMu.Lock()
	defer g.bocauxMu.Unlock()
	if g.bocaux[1] != nil {
		t.Error("cookies gardés après la fin de la console")
	}
}

// Un équipement ne peut pas remplir la mémoire de la passerelle avec des cookies.
func TestWebCookiesBornes(t *testing.T) {
	g, jeton, _ := consoleEssai(t, func(w http.ResponseWriter, r *http.Request) {
		for i := range 3 * maxCookies {
			w.Header().Add("Set-Cookie", fmt.Sprintf("c%d=x; HttpOnly", i))
		}
		w.Header().Add("Set-Cookie", "gros="+strings.Repeat("x", maxCookie+1))
	})
	g.envoieWeb(jeton, "GET", "/web/")
	if n := len(g.bocal(1).noms); n != maxCookies {
		t.Fatalf("%d cookies gardés, attendu %d", n, maxCookies)
	}
}

// Les chemins arrivent tels quels, et l'équipement se croit joint directement : son nom et son port
// dans Host, son origine dans Origin et Referer. Une autre origine n'est jamais maquillée.
func TestWebRequeteFidele(t *testing.T) {
	var vu *http.Request
	g, jeton, _ := consoleEssai(t, func(_ http.ResponseWriter, r *http.Request) { vu = r })
	var port int
	if err := g.DB.QueryRow(`SELECT port FROM machine_web WHERE machine_id=1`).Scan(&port); err != nil {
		t.Fatal(err)
	}
	cible := net.JoinHostPort("127.0.0.1", fmt.Sprint(port))
	for _, chemin := range []string{"/", "/login", "/css//style.css", "/a%2Fb", "/web/page", "/a/../b", "/../ws/vnc", "//x/y"} {
		vu = nil
		w := g.envoieWeb(jeton, "GET", "/web"+chemin)
		if vu == nil || vu.RequestURI != chemin {
			t.Errorf("%s : code %d, reçu %v", chemin, w.Code, vu)
		}
	}
	g.envoieWeb(jeton, "POST", "/web/x", "Origin", "https://console.bastion.test", "Referer", "https://console.bastion.test/login?a=1")
	if vu.Host != cible || vu.Header.Get("Origin") != "http://"+cible || vu.Header.Get("Referer") != "http://"+cible+"/login?a=1" {
		t.Errorf("Host %q, Origin %q, Referer %q", vu.Host, vu.Header.Get("Origin"), vu.Header.Get("Referer"))
	}
	g.envoieWeb(jeton, "POST", "/web/x", "Origin", "https://console.bastion.test.pirate.test", "Referer", "https://console.bastion.test.pirate.test/")
	if o, f := vu.Header.Get("Origin"), vu.Header.Get("Referer"); o != "https://console.bastion.test.pirate.test" || f != "https://console.bastion.test.pirate.test/" {
		t.Errorf("origine étrangère maquillée : %q %q", o, f)
	}
	if n := g.compte(t, `SELECT count(*) FROM audit WHERE event='session.web.requete' AND detail LIKE '% GET /login -> 200%'`); n != 1 {
		t.Error("le relevé doit porter le chemin demandé à l'équipement")
	}
}

// Une redirection vers l'équipement reste dans la console, même écrite avec son adresse complète. Les
// autres ne sont pas maquillées en adresses de la console.
func TestWebRedirections(t *testing.T) {
	var vers string
	g, jeton, _ := consoleEssai(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", strings.ReplaceAll(vers, "CIBLE", r.Host))
		w.WriteHeader(http.StatusFound)
	})
	for _, c := range [][2]string{
		{"/login", "https://console.bastion.test/login"},
		{"suite?x=1#bas", "https://console.bastion.test/dossier/suite?x=1#bas"},
		{"http://CIBLE/accueil", "https://console.bastion.test/accueil"},
		{"http://CIBLE//pirate.test/", "https://console.bastion.test//pirate.test/"},
		{"http://ailleurs.exemple.lan/", "http://ailleurs.exemple.lan/"},
		{"//ailleurs.exemple.lan/", "//ailleurs.exemple.lan/"},
	} {
		vers = c[0]
		w := g.envoieWeb(jeton, "GET", "/web/dossier/page")
		if obtenu := w.Header().Get("Location"); w.Code != 302 || obtenu != c[1] {
			t.Errorf("%s : %d %q, attendu %q", c[0], w.Code, obtenu, c[1])
		}
	}
}
