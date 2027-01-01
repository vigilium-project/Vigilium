package portal

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/csv"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/vigilium-project/vigilium/internal/audit"
	"github.com/vigilium-project/vigilium/internal/auth"
)

// conformite prépare un lecteur et des lignes de journal écrites par le chemin habituel, plus une ligne
// ancienne insérée directement pour éprouver le filtre de période.
func conformite(t *testing.T) (*site, string) {
	t.Helper()
	s := setup(t)
	tok := s.user(1, 4, auth.StageFull) // Auditeur : audit en lecture
	for _, l := range [][2]string{
		{"alice", "connexion.ouverte"}, {"alice", "session.ouverte"}, {"alice", "session.ssh.ouverte"},
		{"alice", "acces.debloque"},
		{"bob", "session.web.ouverte"}, {"bob", "acces.refuse"}, {"bob", "session.ssh.echec"},
		{"chef", "connexion.refusee"}, {"chef", "connexion.code_envoye"},
	} {
		if err := audit.Log(context.Background(), s.d, l[0], "192.0.2.1", l[1], ""); err != nil {
			t.Fatal(err)
		}
	}
	// Ligne ancienne (200 jours) : hors trimestre, dans les 12 mois. Insérée directement (hors chaîne) :
	// le rapport ne lit que des comptes, pas la chaîne.
	vieux := time.Now().Add(-200 * 24 * time.Hour).Unix()
	s.exec(`INSERT INTO audit VALUES(1000,?,'vieux','','session.ouverte','','','')`, vieux)
	return s, tok
}

// recap lit l'export et rend le récapitulatif (étiquette -> nombre) et la ventilation (personne -> colonnes).
func (s *site) recap(tok, form string) (global map[string]string, parPersonne map[string][3]string, corps []byte) {
	s.t.Helper()
	w := s.do(tok, "POST", "/conformite/export", form)
	if w.Code != 200 {
		s.t.Fatalf("export %q : %d %s", form, w.Code, w.Body)
	}
	if ct := w.Header().Get("Content-Type"); ct != "text/csv; charset=utf-8" {
		s.t.Errorf("Content-Type : %q", ct)
	}
	if cd := w.Header().Get("Content-Disposition"); !strings.HasPrefix(cd, `attachment; filename="conformite-`) {
		s.t.Errorf("Content-Disposition : %q", cd)
	}
	corps = bytes.Clone(w.Body.Bytes())
	r := csv.NewReader(bytes.NewReader(bytes.TrimPrefix(corps, []byte("\ufeff"))))
	r.Comma, r.FieldsPerRecord = ';', -1
	lignes, err := r.ReadAll()
	if err != nil {
		s.t.Fatalf("CSV illisible : %v %q", err, corps)
	}
	global, parPersonne = map[string]string{}, map[string][3]string{}
	dansPersonnes := false
	for _, l := range lignes {
		switch {
		case len(l) == 4 && l[0] == "Personne":
			dansPersonnes = true
		case len(l) == 4 && dansPersonnes:
			parPersonne[l[0]] = [3]string{l[1], l[2], l[3]}
		case len(l) == 2 && l[1] != "Nombre":
			global[l[0]] = l[1]
		}
	}
	return global, parPersonne, corps
}

func TestConformiteExport(t *testing.T) {
	s, tok := conformite(t)
	g, gens, corps := s.recap(tok, "") // défaut : le trimestre
	for cle, attendu := range map[string]string{
		"Connexions au portail réussies":            "1",
		"Connexions au portail refusées":            "1",
		"Codes d'authentification e-mail envoyés":   "1",
		"Sessions ouvertes (VNC, SSH, console web)": "3",
		"Accès aux cibles refusés":                  "2",
		"Déblocages exceptionnels hors plage":       "1",
	} {
		if g[cle] != attendu {
			t.Errorf("récap %q : %q, attendu %q", cle, g[cle], attendu)
		}
	}
	// Ventilation : alice (2 sessions, 0 refus, 1 déblocage) et bob (1, 2, 0) ; chef (connexions seules)
	// et la ligne ancienne hors trimestre sont absents.
	if gens["alice"] != [3]string{"2", "0", "1"} {
		t.Errorf("alice : %v", gens["alice"])
	}
	if gens["bob"] != [3]string{"1", "2", "0"} {
		t.Errorf("bob : %v", gens["bob"])
	}
	if _, ok := gens["chef"]; ok {
		t.Error("chef n'a que des connexions : absent de la ventilation")
	}
	if _, ok := gens["vieux"]; ok {
		t.Error("la ligne ancienne est hors trimestre")
	}
	// L'empreinte inscrite est celle du fichier reçu, et l'export lui-même n'y figure pas.
	if a, e, d := s.dernier(); a != "u1" || e != "conformite.exporte" || !strings.Contains(d, fmt.Sprintf("%x", sha256.Sum256(corps))) || !strings.Contains(d, "2 personnes") {
		t.Errorf("ligne au journal : %q %q %q", a, e, d)
	}
}

// La période choisie change le périmètre ; une valeur inconnue retombe sur le trimestre.
func TestConformitePeriode(t *testing.T) {
	s, tok := conformite(t)
	if g, gens, _ := s.recap(tok, "periode=12m"); g["Sessions ouvertes (VNC, SSH, console web)"] != "4" || gens["vieux"] != [3]string{"1", "0", "0"} {
		t.Errorf("12 mois : sessions %q, vieux %v", g["Sessions ouvertes (VNC, SSH, console web)"], gens["vieux"])
	}
	if g, _, _ := s.recap(tok, "periode=inconnue"); g["Sessions ouvertes (VNC, SSH, console web)"] != "3" {
		t.Errorf("période inconnue doit valoir le trimestre : %q", g["Sessions ouvertes (VNC, SSH, console web)"])
	}
}

func TestConformitePage(t *testing.T) {
	s, tok := conformite(t)
	b := s.do(tok, "GET", "/conformite", "").Body.String()
	for _, x := range []string{"Rapport de conformité", "Récapitulatif — 3 mois", "alice", "bob", "Par personne", "ventilation est par personne"} {
		if !strings.Contains(b, x) {
			t.Errorf("absent de la page : %q", x)
		}
	}
	// La période se reflète dans le lien actif et dans le champ caché de l'export.
	if b2 := s.do(tok, "GET", "/conformite?periode=12m", "").Body.String(); !strings.Contains(b2, `name="periode" value="12m"`) || !strings.Contains(b2, `aria-current="true">12 mois`) {
		t.Error("la période choisie doit se refléter dans la page")
	}
}

// Le rapport suit le droit « audit » comme le journal.
func TestConformiteDroits(t *testing.T) {
	s, _ := conformite(t)
	sans := s.user(2, 5, auth.StageFull) // Utilisateur : aucun droit sur le journal
	for _, x := range [][2]string{{"GET", "/conformite"}, {"POST", "/conformite/export"}} {
		if w := s.do(sans, x[0], x[1], ""); w.Code != 403 {
			t.Errorf("%s %s sans droit : %d", x[0], x[1], w.Code)
		}
	}
}
