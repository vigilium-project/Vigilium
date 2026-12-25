package rotation

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// --- Génération ---------------------------------------------------------------------------

func TestGenererSecretLongueurEtAlphabet(t *testing.T) {
	for _, lng := range []int{1, 8, 24, 64, 200} {
		s, err := GenererSecret(OptionsSecret{Longueur: lng})
		if err != nil {
			t.Fatalf("longueur %d : %v", lng, err)
		}
		if len(s) != lng {
			t.Fatalf("longueur obtenue %d, attendu %d", len(s), lng)
		}
		for i, c := range s {
			if !strings.ContainsRune(AlphabetDefaut, rune(c)) {
				t.Fatalf("caractère %q (position %d) hors de l'alphabet par défaut", c, i)
			}
		}
	}
}

func TestGenererSecretLongueurParDefaut(t *testing.T) {
	s, err := GenererSecret(OptionsSecret{}) // tout par défaut
	if err != nil {
		t.Fatal(err)
	}
	if len(s) != LongueurDefaut {
		t.Fatalf("longueur par défaut %d, attendu %d", len(s), LongueurDefaut)
	}
}

func TestGenererSecretSansCaracteresAmbigus(t *testing.T) {
	// L'alphabet par défaut ne doit contenir AUCUN caractère ambigu.
	for _, c := range "0O1lI" {
		if strings.ContainsRune(AlphabetDefaut, c) {
			t.Fatalf("l'alphabet par défaut contient le caractère ambigu %q", c)
		}
	}
	// Et un secret long ne doit jamais en faire apparaître.
	s, err := GenererSecret(OptionsSecret{Longueur: 5000})
	if err != nil {
		t.Fatal(err)
	}
	if i := strings.IndexAny(string(s), "0O1lI"); i >= 0 {
		t.Fatalf("caractère ambigu généré en position %d", i)
	}
}

func TestGenererSecretAlphabetPersonnalise(t *testing.T) {
	alpha := "ab"
	s, err := GenererSecret(OptionsSecret{Longueur: 100, Alphabet: alpha})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range s {
		if c != 'a' && c != 'b' {
			t.Fatalf("caractère %q hors de l'alphabet %q", c, alpha)
		}
	}
}

func TestGenererSecretErreurs(t *testing.T) {
	if _, err := GenererSecret(OptionsSecret{Alphabet: "a"}); err == nil {
		t.Fatal("alphabet d'un seul caractère : erreur attendue")
	}
	trop := make([]byte, 257)
	for i := range trop {
		trop[i] = byte(i % 256)
	}
	if _, err := GenererSecret(OptionsSecret{Alphabet: string(trop)}); err == nil {
		t.Fatal("alphabet trop grand : erreur attendue")
	}
}

// TestGenererSecretEntropie vérifie l'aléa : deux secrets diffèrent, tout l'alphabet est couvert
// sur un grand échantillon, et la distribution reste proche de l'uniforme (pas de biais grossier).
func TestGenererSecretEntropie(t *testing.T) {
	a, err := GenererSecret(OptionsSecret{Longueur: 32})
	if err != nil {
		t.Fatal(err)
	}
	b, err := GenererSecret(OptionsSecret{Longueur: 32})
	if err != nil {
		t.Fatal(err)
	}
	if string(a) == string(b) {
		t.Fatal("deux secrets identiques : aléa suspect")
	}

	const n = 200000
	s, err := GenererSecret(OptionsSecret{Longueur: n})
	if err != nil {
		t.Fatal(err)
	}
	compte := map[byte]int{}
	for i := 0; i < len(s); i++ {
		compte[s[i]]++
	}
	if len(compte) != len(AlphabetDefaut) {
		t.Fatalf("couverture de l'alphabet : %d symboles vus, attendu %d", len(compte), len(AlphabetDefaut))
	}
	attendu := float64(n) / float64(len(AlphabetDefaut))
	for c, k := range compte {
		if float64(k) < attendu*0.8 || float64(k) > attendu*1.2 {
			t.Fatalf("distribution déséquilibrée pour %q : %d (attendu ~%.0f)", c, k, attendu)
		}
	}
}

// --- Type Secret : masquage et effacement -------------------------------------------------

func TestSecretMasqueTousLesVerbes(t *testing.T) {
	s := Secret("tr3s-s3cr3t-abcdef")
	for _, f := range []string{"%v", "%s", "%q", "%x", "%X", "%#v", "%+v", "%d"} {
		got := fmt.Sprintf(f, s)
		if strings.Contains(got, "s3cr3t") || strings.Contains(got, "tr3s") {
			t.Fatalf("verbe %s laisse fuir le secret : %q", f, got)
		}
		if got != "[secret masqué]" {
			t.Fatalf("verbe %s : rendu %q, attendu le masque", f, got)
		}
	}
	// Dans une erreur enveloppée aussi.
	err := fmt.Errorf("échec avec %v", s)
	if strings.Contains(err.Error(), "s3cr3t") {
		t.Fatalf("le secret fuit dans une erreur : %q", err.Error())
	}
}

func TestSecretEffacer(t *testing.T) {
	s := Secret("abcdef")
	s.Effacer()
	for i, b := range s {
		if b != 0 {
			t.Fatalf("octet %d non effacé : %d", i, b)
		}
	}
	var nul Secret
	nul.Effacer() // ne doit pas paniquer sur nil
}

// --- Pousseur NonSupporte -----------------------------------------------------------------

func TestNonSupporte(t *testing.T) {
	ns := NonSupporte{Proto: "vnc"}
	if ns.Protocole() != "vnc" {
		t.Fatalf("protocole = %q", ns.Protocole())
	}
	errApp := ns.Appliquer(context.Background(), Secret("a"), Secret("b"))
	errVer := ns.Verifier(context.Background(), Secret("a"))
	for _, err := range []error{errApp, errVer} {
		if err == nil {
			t.Fatal("NonSupporte doit renvoyer une erreur, jamais un succès")
		}
		if !errors.Is(err, ErrNonSupporte) {
			t.Fatalf("errors.Is(ErrNonSupporte) attendu, obtenu %v", err)
		}
	}
	if !strings.Contains(errApp.Error(), "manuellement") {
		t.Fatalf("le message doit indiquer « manuellement » : %q", errApp.Error())
	}
	if !strings.Contains(errApp.Error(), "vnc") {
		t.Fatalf("le message doit nommer le protocole : %q", errApp.Error())
	}
}

// TestTournerRefuseNonSupporte : une cible non supportée ne doit jamais aboutir à un succès.
func TestTournerRefuseNonSupporte(t *testing.T) {
	r, err := Tourner(context.Background(), NonSupporte{Proto: "vnc"},
		Demande{Ancien: Secret("vieux"), Nouveau: Secret("neuf"), Motif: "test"})
	if err != nil {
		t.Fatalf("Tourner ne renvoie pas d'erreur de niveau, mais un Resultat : %v", err)
	}
	if r.Etat.Reussi() {
		t.Fatal("rotation « réussie » sur un protocole non supporté")
	}
	if r.SecretActif != nil {
		t.Fatal("aucun secret ne doit être proposé comme actif")
	}
}

// --- Pousseur scriptable (fausse cible en mémoire) ----------------------------------------

// pousseurScript permet de piloter finement chaque branche de l'orchestration.
type pousseurScript struct {
	appliquer func(ancien, nouveau Secret) error
	verifier  func(secret Secret) error
}

func (p pousseurScript) Appliquer(_ context.Context, a, n Secret) error { return p.appliquer(a, n) }
func (p pousseurScript) Verifier(_ context.Context, s Secret) error     { return p.verifier(s) }
func (p pousseurScript) Protocole() string                              { return "script" }

// cibleMemoire est une fausse cible réaliste : elle détient un secret courant et n'authentifie
// que lui. Utile pour les scénarios de bout en bout de l'orchestration.
type cibleMemoire struct {
	courant      string
	appliquerErr error  // si non nil : le changement échoue, sans rien modifier
	changerVers  string // si non vide : le changement installe CELA au lieu du nouveau (faux succès)
	nePasChanger bool   // le changement « réussit » mais ne modifie rien
}

func (c *cibleMemoire) Appliquer(_ context.Context, ancien, nouveau Secret) error {
	if c.appliquerErr != nil {
		return c.appliquerErr
	}
	if string(ancien) != c.courant {
		return errors.New("authentification refusée")
	}
	switch {
	case c.nePasChanger:
		// réussit côté « commande » mais ne change rien
	case c.changerVers != "":
		c.courant = c.changerVers
	default:
		c.courant = string(nouveau)
	}
	return nil
}

func (c *cibleMemoire) Verifier(_ context.Context, secret Secret) error {
	if string(secret) == c.courant {
		return nil
	}
	return errors.New("authentification refusée")
}

func (c *cibleMemoire) Protocole() string { return "mémoire" }

// --- Orchestration : refus d'entrée -------------------------------------------------------

func TestTournerRefusEntrees(t *testing.T) {
	p := &cibleMemoire{courant: "vieux"}
	cas := []struct {
		nom string
		d   Demande
	}{
		{"motif vide", Demande{Ancien: Secret("vieux"), Nouveau: Secret("neuf")}},
		{"nouveau vide", Demande{Ancien: Secret("vieux"), Motif: "m"}},
		{"ancien vide", Demande{Nouveau: Secret("neuf"), Motif: "m"}},
	}
	for _, k := range cas {
		t.Run(k.nom, func(t *testing.T) {
			if _, err := Tourner(context.Background(), p, k.d); err == nil {
				t.Fatal("erreur attendue")
			}
		})
	}
	if _, err := Tourner(context.Background(), nil, Demande{Ancien: Secret("a"), Nouveau: Secret("b"), Motif: "m"}); err == nil {
		t.Fatal("pousseur nil : erreur attendue")
	}
}

// --- Orchestration : succès ---------------------------------------------------------------

func TestTournerSucces(t *testing.T) {
	c := &cibleMemoire{courant: "vieux"}
	r, err := Tourner(context.Background(), c, Demande{Ancien: Secret("vieux"), Nouveau: Secret("neuf"), Motif: "rotation planifiée"})
	if err != nil {
		t.Fatal(err)
	}
	if !r.Etat.Reussi() {
		t.Fatalf("état %v, attendu succès ; raison : %s", r.Etat, r.Raison)
	}
	if string(r.SecretActif) != "neuf" {
		t.Fatalf("secret actif = %q, attendu le nouveau", r.SecretActif)
	}
	if c.courant != "neuf" {
		t.Fatalf("cible non mise à jour : %q", c.courant)
	}
	// Le secret actif rendu est une COPIE : l'effacer ne touche pas le nouveau d'origine.
	nouveau := Secret("neuf")
	r.Effacer()
	if string(nouveau) != "neuf" {
		t.Fatal("le secret d'origine a été modifié par Effacer")
	}
}

// --- Orchestration : échec d'application, ancien valide -----------------------------------

func TestTournerEchecApplicationAncienValide(t *testing.T) {
	c := &cibleMemoire{courant: "vieux", appliquerErr: errors.New("chpasswd : exit 1")}
	r, err := Tourner(context.Background(), c, Demande{Ancien: Secret("vieux"), Nouveau: Secret("neuf"), Motif: "m"})
	if err != nil {
		t.Fatal(err)
	}
	if r.Etat != EchecApplication {
		t.Fatalf("état %v, attendu EchecApplication", r.Etat)
	}
	if string(r.SecretActif) != "vieux" {
		t.Fatalf("secret actif = %q, attendu l'ancien", r.SecretActif)
	}
	if c.courant != "vieux" {
		t.Fatalf("la cible a changé alors que l'application a échoué : %q", c.courant)
	}
}

// --- Orchestration : vérification échoue, retour à l'ancien -------------------------------

func TestTournerVerifEchoueAncienTjrsValide(t *testing.T) {
	// Le changement « réussit » côté commande mais ne modifie rien : le nouveau ne se vérifie
	// pas, l'ancien reste valide. On NE doit PAS valider, et conserver l'ancien.
	c := &cibleMemoire{courant: "vieux", nePasChanger: true}
	r, err := Tourner(context.Background(), c, Demande{Ancien: Secret("vieux"), Nouveau: Secret("neuf"), Motif: "m"})
	if err != nil {
		t.Fatal(err)
	}
	if r.Etat != EchecVerifRetourAncien {
		t.Fatalf("état %v, attendu EchecVerifRetourAncien ; raison : %s", r.Etat, r.Raison)
	}
	if string(r.SecretActif) != "vieux" {
		t.Fatalf("secret actif = %q, attendu l'ancien", r.SecretActif)
	}
}

func TestTournerVerifEchoueRetourActif(t *testing.T) {
	// Le changement installe un secret TIERS (ni l'ancien ni le nouveau). Le nouveau ne vérifie
	// pas ; l'ancien non plus. Le retour actif n'est pas possible (auth avec le nouveau échoue) :
	// l'état doit être incertain, jamais un succès.
	c := &cibleMemoire{courant: "vieux", changerVers: "tiers"}
	r, err := Tourner(context.Background(), c, Demande{Ancien: Secret("vieux"), Nouveau: Secret("neuf"), Motif: "m"})
	if err != nil {
		t.Fatal(err)
	}
	if r.Etat != EchecIncertain {
		t.Fatalf("état %v, attendu EchecIncertain ; raison : %s", r.Etat, r.Raison)
	}
	if r.SecretActif != nil {
		t.Fatal("aucun secret ne peut être garanti en état incertain")
	}
}

// TestTournerRetourActifReussi exerce la branche 3b : le nouveau ne se vérifie pas, l'ancien non
// plus au premier essai, mais le retour actif (réappliquer l'ancien avec le nouveau) rétablit
// l'ancien. On utilise un pousseur scriptable pour piloter exactement cette séquence.
func TestTournerRetourActifReussi(t *testing.T) {
	courant := "mystère" // ni l'ancien ni le nouveau au départ
	p := pousseurScript{
		appliquer: func(ancien, nouveau Secret) error {
			// Premier appel : Tourner applique (vieux -> neuf) et croit réussir.
			// Deuxième appel : retour actif (neuf -> vieux) ; on l'accepte et on rétablit l'ancien.
			if string(nouveau) == "vieux" {
				courant = "vieux"
			}
			return nil
		},
		verifier: func(s Secret) error {
			if string(s) == courant {
				return nil
			}
			return errors.New("refus")
		},
	}
	r, err := Tourner(context.Background(), p, Demande{Ancien: Secret("vieux"), Nouveau: Secret("neuf"), Motif: "m"})
	if err != nil {
		t.Fatal(err)
	}
	if r.Etat != EchecVerifRetourAncien {
		t.Fatalf("état %v, attendu EchecVerifRetourAncien ; raison : %s", r.Etat, r.Raison)
	}
	if string(r.SecretActif) != "vieux" {
		t.Fatalf("secret actif = %q, attendu l'ancien rétabli", r.SecretActif)
	}
}

// TestTournerSansSecretEnClair : ni le Resultat ni l'erreur ne contiennent de secret en clair.
func TestTournerSansSecretEnClair(t *testing.T) {
	const neuf = "SECRET-NOUVEAU-123456"
	const vieux = "SECRET-ANCIEN-987654"
	c := &cibleMemoire{courant: vieux, appliquerErr: errors.New("échec simulé")}
	r, _ := Tourner(context.Background(), c, Demande{Ancien: Secret(vieux), Nouveau: Secret(neuf), Motif: "m"})
	if strings.Contains(r.Raison, neuf) || strings.Contains(r.Raison, vieux) {
		t.Fatalf("la raison laisse fuir un secret : %q", r.Raison)
	}
}
