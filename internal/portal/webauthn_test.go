package portal

import (
	"context"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/vigilium-project/vigilium/internal/auth"
	"github.com/vigilium-project/vigilium/internal/fido"
)

// testFido construit un service WebAuthn pour l'hôte de test. Aucune dépendance réseau : il ne
// sert qu'à préparer et vérifier des cérémonies liées à l'origine du portail.
func testFido(t *testing.T) *fido.Service {
	t.Helper()
	fs, err := fido.New(fido.Config{RPID: "bastion.test", Nom: "Bastion", Origines: []string{"https://bastion.test"}})
	if err != nil {
		t.Fatal(err)
	}
	return fs
}

// cle enrôle une clé minimale (identifiant seul, suffisant pour préparer une cérémonie et pour
// l'affichage ; une vérification réelle exigerait un authentificateur, hors de portée d'un test).
func (s *site) cle(uid int64, id, nom string) {
	s.t.Helper()
	b, err := fido.SerialiserCle(webauthn.Credential{ID: []byte(id)})
	if err != nil {
		s.t.Fatal(err)
	}
	s.exec(`INSERT INTO webauthn_creds(user_id,cred_id,cred_json,name,created) VALUES(?,?,?,?,0)`, uid, []byte(id), b, nom)
}

// handleWA est stable et code l'id du compte sur 8 octets big-endian.
func TestHandleWA(t *testing.T) {
	if h := handleWA(1); len(h) != 8 || h[7] != 1 || h[0] != 0 {
		t.Fatalf("handle inattendu : %v", h)
	}
	if string(handleWA(258)) != string([]byte{0, 0, 0, 0, 0, 0, 1, 2}) {
		t.Fatalf("encodage big-endian incorrect")
	}
}

// Le magasin de cérémonies est à usage unique et respecte l'expiration.
func TestCeremonieStore(t *testing.T) {
	p := &Portal{}
	p.deposer("h1", []byte("defi"))
	if d, ok := p.retirer("h1"); !ok || string(d) != "defi" {
		t.Fatalf("retrait : %q %v", d, ok)
	}
	if _, ok := p.retirer("h1"); ok {
		t.Fatal("la cérémonie doit être à usage unique")
	}
	p.waSess["h2"] = ceremonie{data: []byte("x"), exp: time.Now().Add(-time.Minute)}
	if _, ok := p.retirer("h2"); ok {
		t.Fatal("une cérémonie expirée ne doit pas être rendue")
	}
}

// aDesCles reflète la présence d'une clé ET l'activation de la fonctionnalité.
func TestADesCles(t *testing.T) {
	s := setup(t)
	s.user(1, 0, auth.StageMFA)
	if s.p.aDesCles(context.Background(), 1) {
		t.Fatal("sans service Fido, aucune clé ne doit être signalée")
	}
	s.p.Fido = testFido(t)
	if s.p.aDesCles(context.Background(), 1) {
		t.Fatal("sans clé enrôlée : faux attendu")
	}
	s.cle(1, "cle-1", "Ma clé")
	if !s.p.aDesCles(context.Background(), 1) {
		t.Fatal("avec une clé enrôlée : vrai attendu")
	}
}

// La page MFA ne propose la clé que si le compte en a une et si le service est actif.
func TestMfaPageProposeLaCle(t *testing.T) {
	s := setup(t)
	s.p.Fido = testFido(t)
	tok := s.user(1, 0, auth.StageMFA)
	if w := s.do(tok, "GET", "/totp", ""); strings.Contains(w.Body.String(), "wa-mfa") {
		t.Fatal("sans clé, le bouton ne doit pas apparaître")
	}
	s.cle(1, "cle-1", "Ma clé")
	w := s.do(tok, "GET", "/totp", "")
	if !strings.Contains(w.Body.String(), "wa-mfa") || !strings.Contains(w.Body.String(), "webauthn.js") {
		t.Fatalf("avec une clé, le bouton et le script doivent apparaître : %s", w.Body.String())
	}
}

// Début de connexion par clé : options liées à l'origine quand une clé existe ; refus propre
// sinon ; fonctionnalité absente si le service n'est pas configuré.
func TestMfaWebauthnBegin(t *testing.T) {
	s := setup(t)
	mfa := s.user(1, 0, auth.StageMFA)

	if w := s.do(mfa, "POST", "/mfa/webauthn/begin", ""); w.Code != 404 {
		t.Fatalf("sans service Fido : 404 attendu, obtenu %d", w.Code)
	}
	s.p.Fido = testFido(t)
	if w := s.do(mfa, "POST", "/mfa/webauthn/begin", ""); w.Code != 400 {
		t.Fatalf("sans clé enrôlée : 400 attendu, obtenu %d", w.Code)
	}
	s.cle(1, "cle-1", "Ma clé")
	w := s.do(mfa, "POST", "/mfa/webauthn/begin", "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "publicKey") || !strings.Contains(w.Body.String(), "challenge") {
		t.Fatalf("options de connexion attendues : %d %s", w.Code, w.Body.String())
	}
	// La donnée de session de la cérémonie a été conservée pour cette session.
	if _, ok := s.p.retirer(auth.Hash(mfa)); !ok {
		t.Fatal("la cérémonie devrait être en attente")
	}
}

// Enrôlement : la page profil liste les clés, et /begin prépare une attestation.
func TestProfilEtEnrolement(t *testing.T) {
	s := setup(t)
	s.p.Fido = testFido(t)
	tok := s.user(1, 0, auth.StageFull)
	s.cle(1, "cle-1", "YubiKey bureau")

	w := s.do(tok, "GET", "/profil", "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "YubiKey bureau") {
		t.Fatalf("la page profil doit lister la clé : %d %s", w.Code, w.Body.String())
	}
	b := s.do(tok, "POST", "/profil/webauthn/begin", "")
	if b.Code != 200 || !strings.Contains(b.Body.String(), "publicKey") || !strings.Contains(b.Body.String(), "challenge") {
		t.Fatalf("options d'enrôlement attendues : %d %s", b.Code, b.Body.String())
	}
}

// Retrait d'une clé : la ligne disparaît et seule la clé du compte est touchée.
func TestProfilSupprCle(t *testing.T) {
	s := setup(t)
	s.p.Fido = testFido(t)
	tok := s.user(1, 0, auth.StageFull)
	s.user(2, 0, auth.StageFull)
	s.cle(1, "cle-1", "A")
	s.cle(2, "cle-2", "B")

	var id int64
	if err := s.d.QueryRow(`SELECT id FROM webauthn_creds WHERE user_id=1`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	if w := s.do(tok, "POST", "/profil/webauthn/suppr", "id="+strconv.FormatInt(id, 10)); w.Code != 303 {
		t.Fatalf("retrait : redirection attendue, obtenu %d", w.Code)
	}
	var n int
	s.d.QueryRow(`SELECT count(*) FROM webauthn_creds WHERE user_id=1`).Scan(&n)
	if n != 0 {
		t.Fatalf("la clé du compte 1 aurait dû être retirée (reste %d)", n)
	}
	s.d.QueryRow(`SELECT count(*) FROM webauthn_creds WHERE user_id=2`).Scan(&n)
	if n != 1 {
		t.Fatal("la clé d'un autre compte ne doit pas être touchée")
	}
}
