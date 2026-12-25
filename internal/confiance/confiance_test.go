package confiance

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"
)

// certTest fabrique un certificat auto-signé jetable (comme ceux des BMC) pour les tests.
func certTest(t *testing.T, cn string) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestCalculer(t *testing.T) {
	c := certTest(t, "bmc")
	got := Calculer(c)
	want := sha256.Sum256(c.Raw)
	if Empreinte(want) != got {
		t.Fatalf("Calculer = %x, attendu %x", got, want)
	}
	// Deux certificats distincts ont des empreintes distinctes.
	if Calculer(certTest(t, "bmc")) == got {
		t.Fatal("deux certificats différents ont la même empreinte")
	}
}

func TestEmpreinteString(t *testing.T) {
	var e Empreinte
	for i := range e {
		e[i] = byte(i)
	}
	s := e.String()
	// Affichage lisible : hexadécimal majuscule, groupes séparés par « : » (comme openssl/navigateur).
	if n := strings.Count(s, ":"); n != 31 {
		t.Fatalf("%d séparateurs, attendu 31 : %q", n, s)
	}
	if s != strings.ToUpper(s) {
		t.Fatalf("affichage non majuscule : %q", s)
	}
	if !strings.HasPrefix(s, "00:01:02:03:") {
		t.Fatalf("préfixe inattendu : %q", s)
	}
}

func TestParseEmpreinte(t *testing.T) {
	var ref Empreinte
	for i := range ref {
		ref[i] = byte(i * 7)
	}
	plat := hex.EncodeToString(ref[:]) // 64 caractères sans séparateur

	bons := []string{
		plat,
		strings.ToUpper(plat),
		ref.String(),                      // majuscule avec « : »
		strings.ReplaceAll(plat, "", ""),  // identique, garde-fou
		" " + strings.ToUpper(plat) + " ", // espaces de bord
		strings.Join(split2(plat), " "),   // séparé par espaces
	}
	for _, s := range bons {
		got, err := ParseEmpreinte(s)
		if err != nil {
			t.Fatalf("ParseEmpreinte(%q) a échoué : %v", s, err)
		}
		if got != ref {
			t.Fatalf("ParseEmpreinte(%q) = %x, attendu %x", s, got, ref)
		}
	}

	mauvais := []string{
		"",
		"zz" + plat[2:], // non hexadécimal
		plat[:62],       // trop court
		plat + "00",     // trop long
		plat[:63] + "g", // caractère invalide
	}
	for _, s := range mauvais {
		if _, err := ParseEmpreinte(s); err == nil {
			t.Fatalf("ParseEmpreinte(%q) aurait dû échouer", s)
		}
	}
}

func split2(s string) []string {
	var out []string
	for i := 0; i < len(s); i += 2 {
		out = append(out, s[i:i+2])
	}
	return out
}

func TestMagasinVerifier(t *testing.T) {
	leaf := certTest(t, "bmc-a")
	autre := certTest(t, "bmc-b")
	ancien := certTest(t, "bmc-a-ancien")

	cases := []struct {
		nom    string
		mag    *Magasin
		chaine []*x509.Certificate
		veut   error
	}{
		{"magasin vide refuse", New(), []*x509.Certificate{leaf}, ErrVide},
		{"aucun certificat présenté", New(Calculer(leaf)), nil, ErrSansCert},
		{"empreinte reconnue", New(Calculer(leaf)), []*x509.Certificate{leaf}, nil},
		{"empreinte inconnue", New(Calculer(autre)), []*x509.Certificate{leaf}, ErrInconnu},
		{"rotation : ancien accepté", New(Calculer(ancien), Calculer(leaf)), []*x509.Certificate{ancien}, nil},
		{"rotation : nouveau accepté", New(Calculer(ancien), Calculer(leaf)), []*x509.Certificate{leaf}, nil},
		// Seule la feuille (chaîne[0]) est épinglée : épingler un certificat plus haut dans la
		// chaîne ne suffit pas à accepter une autre feuille.
		{"seule la feuille compte", New(Calculer(autre)), []*x509.Certificate{leaf, autre}, ErrInconnu},
	}
	for _, c := range cases {
		t.Run(c.nom, func(t *testing.T) {
			err := c.mag.Verifier(c.chaine)
			if !errors.Is(err, c.veut) {
				t.Fatalf("Verifier = %v, attendu %v", err, c.veut)
			}
		})
	}
}

func TestMagasinVideEtContient(t *testing.T) {
	if !New().Vide() {
		t.Fatal("New() devrait être vide")
	}
	leaf := certTest(t, "bmc")
	m := New(Calculer(leaf))
	if m.Vide() {
		t.Fatal("magasin avec une empreinte ne devrait pas être vide")
	}
	if !m.Contient(Calculer(leaf)) {
		t.Fatal("Contient devrait reconnaître l'empreinte stockée")
	}
	if m.Contient(Calculer(certTest(t, "autre"))) {
		t.Fatal("Contient a reconnu une empreinte absente")
	}
}
