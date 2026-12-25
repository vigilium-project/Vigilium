package portal

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vigilium-project/vigilium/internal/auth"
)

// La page « Mise à jour » réunit les contrôles du serveur et ceux du portail. Un contrôle absent ou
// trop vieux se voit : il ne doit jamais passer pour un bon résultat.
func TestVerifs(t *testing.T) {
	s := setup(t)
	full := s.user(1, 6, auth.StageFull)
	s.p.Verifs = filepath.Join(t.TempDir(), "etat.json")
	exp := time.Now().Add(200 * 24 * time.Hour)
	s.p.CertExpiry = func() time.Time { return exp }
	couvert := map[string]bool{s.p.host: true}
	s.p.CertCouvre = func(n string) bool { return couvert[n] }
	ecrire := func(age time.Duration, points string) {
		if err := os.WriteFile(s.p.Verifs, fmt.Appendf(nil, `{"calcule":%d,"points":[%s]}`, time.Now().Add(-age).Unix(), points), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	page := func(chemin string) string {
		w := s.do(full, "GET", chemin, "")
		if w.Code != 200 {
			t.Fatalf("%s : %d", chemin, w.Code)
		}
		return w.Body.String()
	}
	const absent, decale = "aucun résultat récent", `{"etat":"defaut","nom":"Heure du serveur","constat":"horloge <b>non</b> synchronisée","faire":"Régler"}`

	if b := page("/maj"); !strings.Contains(b, absent) || !strings.Contains(b, "elle ne répond pas au portail") {
		t.Error("contrôles impossibles non signalés")
	}
	ecrire(time.Hour, `{"etat":"ok","nom":"Heure du serveur","constat":"synchronisée","faire":""}`)
	if b := page("/maj"); !strings.Contains(b, absent) || strings.Contains(b, "Heure du serveur") {
		t.Error("un vieux résultat passe pour actuel")
	}
	ecrire(time.Minute, decale)
	b := page("/maj")
	if strings.Contains(b, absent) || !strings.Contains(b, "horloge &lt;b&gt;non") || !strings.Contains(b, "Régler") {
		t.Error("défaut du serveur mal affiché")
	}
	if !strings.Contains(page("/dashboard"), "À corriger sur le serveur : Heure du serveur (") {
		t.Error("bandeau absent pour un point à corriger")
	}
	ecrire(time.Minute, `{"etat":"inattendu","nom":"Sauvegarde","constat":"x","faire":""}`)
	if strings.Contains(page("/dashboard"), "À corriger sur le serveur") {
		t.Error("bandeau affiché sans point à corriger")
	}

	s.p.MajSysteme = filepath.Join(t.TempDir(), "maj.json")
	for age, attendu := range map[time.Duration]string{time.Hour: "aucun correctif de sécurité en attente", 5 * 24 * time.Hour: "aucun décompte récent"} {
		os.WriteFile(s.p.MajSysteme, fmt.Appendf(nil, `{"securite":0,"total":0,"calcule":%d}`, time.Now().Add(-age).Unix()), 0o644)
		if !strings.Contains(page("/maj"), attendu) {
			t.Errorf("décompte vieux de %v : « %s » attendu", age, attendu)
		}
	}

	// Certificat : date, puis noms. Le nom de la console ne compte que s'il existe une console web.
	for _, c := range []struct {
		dans    time.Duration
		console bool
		etat    string
	}{{-time.Hour, false, "defaut"}, {10 * 24 * time.Hour, false, "attention"}, {200 * 24 * time.Hour, false, "ok"}, {200 * 24 * time.Hour, true, "defaut"}} {
		exp = time.Now().Add(c.dans)
		if v := s.p.verifCertificat(c.console); v.Etat != c.etat {
			t.Errorf("certificat dans %v, console %v : %+v", c.dans, c.console, v)
		}
	}

	// Recherche sur GitHub activée seule : la version trouvée est annoncée, sans bouton.
	s.p.Version, s.p.MajDisponible = "v0.9.0", filepath.Join(t.TempDir(), "d")
	os.WriteFile(s.p.MajDisponible, []byte(`{"version":"v0.10.0","controle":1700000000}`), 0o644)
	if b := page("/maj"); !strings.Contains(b, "releases/tag/v0.10.0") || strings.Contains(b, `action="/maj"`) {
		t.Error("nouvelle version non annoncée, ou bouton affiché à tort")
	}
}
