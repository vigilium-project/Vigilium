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

// La page montre la version prête, l'avancement et l'issue, et n'offre le bouton que s'il a un sens.
func TestPageMajWeb(t *testing.T) {
	s := setup(t)
	u := s.user(1, 6, auth.StageFull)
	dir := t.TempDir()
	s.p.Version = "v0.9.0"
	s.p.MajDisponible, s.p.MajResultat = filepath.Join(dir, "d"), filepath.Join(dir, "r")
	ecrire := func(f, c string) {
		if err := os.WriteFile(f, []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	page := func() string {
		w := s.do(u, "GET", "/maj", "")
		if w.Code != 200 {
			t.Fatalf("code %d", w.Code)
		}
		return w.Body.String()
	}
	const bouton = `action="/maj"`
	ecrire(s.p.MajDisponible, `{"version":"v0.10.0","publiee":1,"controle":2}`)
	if b := page(); strings.Contains(b, bouton) || !strings.Contains(b, "ne fait que guider") {
		t.Error("bouton affiché alors que la fonction est désactivée")
	}
	s.p.MajWeb = true
	if b := page(); !strings.Contains(b, bouton) || !strings.Contains(b, `value="v0.10.0"`) {
		t.Error("bouton absent pour une nouvelle version")
	}
	maintenant := time.Now().Unix()
	for _, c := range []struct {
		dispo, res, attendu string
		bouton              bool
	}{
		{`{"version":"v0.9.0"}`, `{}`, "a la dernière version", false},
		{`{"version":"n'importe quoi"}`, `{}`, "Aucune version contrôlée", false},
		{`{"version":"v0.10.0"}`, fmt.Sprintf(`{"version":"v0.10.0","etat":"en_cours","debut":%d}`, maintenant), "en cours", false},
		{`{"version":"v0.10.0"}`, `{"version":"v0.10.0","etat":"en_cours","debut":5}`, "interrompue", true},
		{`{"version":"v0.10.0"}`, `{"version":"v0.10.0","etat":"annulee","message":"<b>x</b>"}`, "précédente remise</b> : &lt;b&gt;x", true},
		{`{"version":"v0.10.0"}`, `{"version":"v0.10.0","etat":"manuel"}`, "Intervention requise", true},
	} {
		ecrire(s.p.MajDisponible, c.dispo)
		ecrire(s.p.MajResultat, c.res)
		if b := page(); !strings.Contains(b, c.attendu) || strings.Contains(b, bouton) != c.bouton {
			t.Errorf("%s / %s : « %s » ou bouton (%v) incorrect", c.dispo, c.res, c.attendu, c.bouton)
		}
	}
}

// Un compte dont le code e-mail est le seul 2e facteur, sans serveur d'envoi utilisable, ne peut plus
// se connecter : la page Mise à jour le signale, et le point disparaît quand l'e-mail n'est utilisé
// par personne ou que le SMTP est configuré.
func TestVerifServeurCourriel(t *testing.T) {
	s := setup(t)
	u := s.user(1, 6, auth.StageFull)
	page := func() string {
		w := s.do(u, "GET", "/maj", "")
		if w.Code != 200 {
			t.Fatalf("code %d", w.Code)
		}
		return w.Body.String()
	}
	// Aucun compte en e-mail seul (défaut 'totp') : le point n'apparaît pas.
	if strings.Contains(page(), "Serveur de courriel") {
		t.Error("point affiché alors qu'aucun compte ne dépend du code e-mail")
	}
	// Un compte n'a que le code e-mail, et le SMTP seedé est inactif : défaut, verrouillage annoncé.
	s.exec(`UPDATE users SET mfa_kind='email' WHERE id=1`)
	if b := page(); !strings.Contains(b, "Serveur de courriel") || !strings.Contains(b, "ne peuvent plus se connecter") {
		t.Error("défaut serveur de courriel absent alors qu'un compte dépend de l'e-mail sans SMTP")
	}
	// SMTP configuré : le point passe au vert.
	s.exec(`UPDATE smtp SET enabled=1,host='smtp.test',sender='bastion@test' WHERE id=1`)
	if b := page(); !strings.Contains(b, "Serveur de courriel") || !strings.Contains(b, "peuvent recevoir leur code") {
		t.Error("serveur de courriel configuré non reconnu comme bon")
	}
}
