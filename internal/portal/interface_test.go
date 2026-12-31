package portal

import (
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/vigilium-project/vigilium/internal/auth"
	"github.com/vigilium-project/vigilium/internal/gateway"
)

// Une icône mal nommée ferait échouer toute la page : chaque nom employé doit exister, et un dessin
// embarqué doit servir.
func TestIcones(t *testing.T) {
	b, err := os.ReadFile("ui/pages.html")
	if err != nil {
		t.Fatal(err)
	}
	vues := map[string]bool{}
	for _, m := range regexp.MustCompile(`\{\{icone "([^"]+)"\}\}`).FindAllStringSubmatch(string(b), -1) {
		vues[m[1]] = true
		if _, err := icone(m[1]); err != nil {
			t.Error(err)
		}
	}
	for nom, dessin := range icones {
		if !vues[nom] {
			t.Errorf("icône embarquée mais jamais utilisée : %s", nom)
		}
		if s := string(dessin); !strings.HasPrefix(s, "<svg ") || !strings.HasSuffix(s, "</svg>") || strings.Contains(s, "<script") {
			t.Errorf("dessin inattendu : %s", nom)
		}
	}
	if _, err := icone("inconnue"); err == nil {
		t.Error("une icône inconnue doit être signalée")
	}
}

func TestInitiales(t *testing.T) {
	for nom, attendu := range map[string]string{"Alice": "A", "admin.exemple": "AE", "Émile de la Tour": "ÉT", "": "?", "<b>": "B"} {
		if s := initiales(nom); s != attendu {
			t.Errorf("%q : %q, attendu %q", nom, s, attendu)
		}
	}
}

// Le menu ne montre que les pages permises, et le cookie d'affichage ne fait que replier le menu.
func TestMenu(t *testing.T) {
	s := setup(t)
	tok := s.user(1, 5, auth.StageFull) // rôle Utilisateur : seulement se connecter
	page := func(menu string) string {
		r := httptest.NewRequest("GET", "https://"+s.p.host+"/access", nil)
		r.Header.Set("Cookie", gateway.Cookie+"="+tok+menu)
		w := httptest.NewRecorder()
		s.p.Handler().ServeHTTP(w, r)
		if w.Code != 200 {
			t.Fatalf("page des accès : %d %s", w.Code, w.Body)
		}
		return w.Body.String()
	}
	b := page("")
	for _, x := range []string{`href="/access"`, `href="/password"`, `href="/profil"`, `action="/logout"`, "TOTP actif", "Utilisateur"} {
		if !strings.Contains(b, x) {
			t.Errorf("absent du menu : %s", x)
		}
	}
	for _, x := range []string{`href="/users"`, `href="/audit"`, `href="/dashboard"`, `href="/parametres"`, `class="full"`} {
		if strings.Contains(b, x) {
			t.Errorf("menu trop bavard : %s", x)
		}
	}
	if strings.Contains(b, `class="app replie"`) || !strings.Contains(page("; __Host-menu=replie"), `class="app replie"`) {
		t.Error("le choix d'affichage n'est pas suivi")
	}
	if b := page(`; __Host-menu="><b>x`); strings.Contains(b, "replie\"") && strings.Contains(b, "<b>x") {
		t.Error("la valeur du cookie ne doit jamais être recopiée dans la page")
	}
}
