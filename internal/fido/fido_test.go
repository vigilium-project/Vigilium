package fido

import (
	"encoding/json"
	"testing"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

func cfgTest() Config {
	return Config{RPID: "bastion.local", Nom: "Bastion", Origines: []string{"https://bastion.local"}}
}

func TestNewValide(t *testing.T) {
	if _, err := New(Config{RPID: "", Origines: []string{"https://b"}}); err == nil {
		t.Fatal("un RPID vide devrait être refusé")
	}
	if _, err := New(Config{RPID: "bastion.local", Origines: nil}); err == nil {
		t.Fatal("des origines vides devraient être refusées")
	}
	if _, err := New(cfgTest()); err != nil {
		t.Fatalf("config valide refusée : %v", err)
	}
}

func TestUtilisateurAdaptateur(t *testing.T) {
	cle := webauthn.Credential{ID: []byte{1, 2, 3}}
	u := NouvelUtilisateur([]byte("h"), "nom", "Affiche", []webauthn.Credential{cle})
	if string(u.WebAuthnID()) != "h" {
		t.Fatal("handle inattendu")
	}
	if u.WebAuthnName() != "nom" {
		t.Fatal("nom inattendu")
	}
	if u.WebAuthnDisplayName() != "Affiche" {
		t.Fatal("nom affiché inattendu")
	}
	if len(u.WebAuthnCredentials()) != 1 {
		t.Fatal("clés inattendues")
	}
}

func TestSerialisationCle(t *testing.T) {
	c := webauthn.Credential{ID: []byte{9, 8, 7}, PublicKey: []byte{1, 1}}
	b, err := SerialiserCle(c)
	if err != nil {
		t.Fatal(err)
	}
	got, err := DeserialiserCle(b)
	if err != nil {
		t.Fatal(err)
	}
	if string(got.ID) != string(c.ID) || string(got.PublicKey) != string(c.PublicKey) {
		t.Fatalf("aller-retour : %+v", got)
	}
}

func TestDebutConnexionSansCle(t *testing.T) {
	s, err := New(cfgTest())
	if err != nil {
		t.Fatal(err)
	}
	u := NouvelUtilisateur([]byte("h"), "n", "A", nil)
	if _, _, err := s.DebutConnexion(u); err == nil {
		t.Fatal("une connexion sans clé enrôlée devrait être refusée")
	}
}

// L'enrôlement doit produire des options liées à une vérification utilisateur requise (MFA
// fort) et un défi non vide.
func TestDebutEnrolementForceVerification(t *testing.T) {
	s, err := New(cfgTest())
	if err != nil {
		t.Fatal(err)
	}
	u := NouvelUtilisateur([]byte("handle-stable"), "alice", "Alice Martin", nil)
	options, session, err := s.DebutEnrolement(u)
	if err != nil {
		t.Fatal(err)
	}
	var cc protocol.CredentialCreation
	if err := json.Unmarshal(options, &cc); err != nil {
		t.Fatalf("options non décodables : %v", err)
	}
	if cc.Response.AuthenticatorSelection.UserVerification != protocol.VerificationRequired {
		t.Fatalf("vérification utilisateur %q, attendu \"required\"", cc.Response.AuthenticatorSelection.UserVerification)
	}
	if len(cc.Response.Challenge) == 0 {
		t.Fatal("options sans défi")
	}
	var sd webauthn.SessionData
	if err := json.Unmarshal(session, &sd); err != nil {
		t.Fatalf("session non décodable : %v", err)
	}
	if sd.Challenge == "" {
		t.Fatal("session sans défi")
	}
}
