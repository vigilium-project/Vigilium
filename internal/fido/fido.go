// Package fido enveloppe la bibliothèque go-webauthn pour le MFA fort (FIDO2/WebAuthn) du
// bastion. Il n'expose au portail que le strict nécessaire : préparer une cérémonie
// d'enrôlement ou de connexion, et vérifier la réponse du navigateur. Les données conservées
// (identifiant de clé, clé publique COSE, compteur) ne sont pas des secrets.
package fido

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

// ErrRefus signale l'échec d'une cérémonie (clé inconnue, signature invalide, vérification
// utilisateur absente, compteur anti-clone déclenché). Le détail reste au journal, jamais
// renvoyé au client : on ne renseigne pas un attaquant sur la raison exacte du refus.
var ErrRefus = errors.New("fido : vérification refusée")

// Config décrit la partie de confiance (Relying Party), c'est-à-dire le bastion lui-même.
type Config struct {
	RPID     string   // identifiant RP : le domaine du portail, sans schéma ni port (ex. bastion.local)
	Nom      string   // nom affiché de la partie de confiance
	Origines []string // origines autorisées, schéma compris (ex. https://bastion.local)
}

// Service enveloppe une instance go-webauthn déjà validée.
type Service struct {
	w *webauthn.WebAuthn
}

// New valide la configuration et construit le service. Refuse une RP sans identifiant ou sans
// origine : sans elles, aucune cérémonie ne peut être liée à l'origine du portail, ce qui est
// précisément la protection anti-hameçonnage de WebAuthn.
func New(cfg Config) (*Service, error) {
	if cfg.RPID == "" {
		return nil, errors.New("fido : identifiant RP (RPID) vide")
	}
	if len(cfg.Origines) == 0 {
		return nil, errors.New("fido : aucune origine autorisée")
	}
	w, err := webauthn.New(&webauthn.Config{
		RPID:          cfg.RPID,
		RPDisplayName: cfg.Nom,
		RPOrigins:     cfg.Origines,
	})
	if err != nil {
		return nil, fmt.Errorf("fido : configuration invalide : %w", err)
	}
	return &Service{w: w}, nil
}

// Utilisateur adapte un compte du bastion à l'interface attendue par go-webauthn. handle est
// l'identifiant opaque du compte (jamais affiché ; les décisions reposent dessus, RFC 8266),
// nom et affiche ne servent qu'à l'affichage, cles sont les clés déjà enrôlées.
type Utilisateur struct {
	handle  []byte
	nom     string
	affiche string
	cles    []webauthn.Credential
}

// NouvelUtilisateur construit l'adaptateur. handle doit être stable et propre au compte.
func NouvelUtilisateur(handle []byte, nom, affiche string, cles []webauthn.Credential) *Utilisateur {
	return &Utilisateur{handle: handle, nom: nom, affiche: affiche, cles: cles}
}

func (u *Utilisateur) WebAuthnID() []byte                         { return u.handle }
func (u *Utilisateur) WebAuthnName() string                       { return u.nom }
func (u *Utilisateur) WebAuthnDisplayName() string                { return u.affiche }
func (u *Utilisateur) WebAuthnCredentials() []webauthn.Credential { return u.cles }

// selectionForte exige la vérification de l'utilisateur (code PIN ou biométrie de la clé) :
// c'est ce qui fait d'une clé FIDO2 un second facteur « fort » et non une simple présence. On
// ne demande pas de clé résidente (discoverable) : ici la clé est un second facteur lié à un
// compte déjà identifié par mot de passe, pas un identifiant à elle seule.
var selectionForte = protocol.AuthenticatorSelection{
	ResidentKey:      protocol.ResidentKeyRequirementDiscouraged,
	UserVerification: protocol.VerificationRequired,
}

// DebutEnrolement prépare une cérémonie d'enrôlement d'une nouvelle clé. Renvoie les options à
// transmettre au navigateur (JSON) et la donnée de session à conserver côté serveur jusqu'à
// FinEnrolement.
func (s *Service) DebutEnrolement(u *Utilisateur) (options, session []byte, err error) {
	creation, sd, err := s.w.BeginRegistration(u, webauthn.WithAuthenticatorSelection(selectionForte))
	if err != nil {
		return nil, nil, err
	}
	if options, err = json.Marshal(creation); err != nil {
		return nil, nil, err
	}
	if session, err = json.Marshal(sd); err != nil {
		return nil, nil, err
	}
	return options, session, nil
}

// FinEnrolement vérifie la réponse d'enrôlement du navigateur et renvoie la clé à persister.
// session est la donnée rendue par DebutEnrolement.
func (s *Service) FinEnrolement(u *Utilisateur, session []byte, r *http.Request) (webauthn.Credential, error) {
	var sd webauthn.SessionData
	if err := json.Unmarshal(session, &sd); err != nil {
		return webauthn.Credential{}, err
	}
	c, err := s.w.FinishRegistration(u, sd, r)
	if err != nil {
		return webauthn.Credential{}, fmt.Errorf("%w: %v", ErrRefus, err)
	}
	return *c, nil
}

// DebutConnexion prépare une cérémonie d'authentification. L'utilisateur doit avoir au moins
// une clé enrôlée. Renvoie les options (JSON) et la donnée de session.
func (s *Service) DebutConnexion(u *Utilisateur) (options, session []byte, err error) {
	if len(u.cles) == 0 {
		return nil, nil, ErrRefus
	}
	assertion, sd, err := s.w.BeginLogin(u, webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return nil, nil, err
	}
	if options, err = json.Marshal(assertion); err != nil {
		return nil, nil, err
	}
	if session, err = json.Marshal(sd); err != nil {
		return nil, nil, err
	}
	return options, session, nil
}

// FinConnexion vérifie la réponse d'authentification. En cas de succès, renvoie la clé mise à
// jour (compteur incrémenté) à re-persister. Un signal de clonage (compteur en recul) est
// traité comme un refus dur : la clé a peut-être été dupliquée.
func (s *Service) FinConnexion(u *Utilisateur, session []byte, r *http.Request) (webauthn.Credential, error) {
	var sd webauthn.SessionData
	if err := json.Unmarshal(session, &sd); err != nil {
		return webauthn.Credential{}, err
	}
	c, err := s.w.FinishLogin(u, sd, r)
	if err != nil {
		return webauthn.Credential{}, fmt.Errorf("%w: %v", ErrRefus, err)
	}
	if c.Authenticator.CloneWarning {
		return webauthn.Credential{}, fmt.Errorf("%w: compteur anti-clone déclenché", ErrRefus)
	}
	return *c, nil
}

// SerialiserCle encode une clé enrôlée pour la base (colonne cred_json). Ce n'est pas un
// secret : la clé publique et le compteur permettent de vérifier, jamais d'usurper.
func SerialiserCle(c webauthn.Credential) ([]byte, error) { return json.Marshal(c) }

// DeserialiserCle relit une clé depuis la base.
func DeserialiserCle(b []byte) (webauthn.Credential, error) {
	var c webauthn.Credential
	err := json.Unmarshal(b, &c)
	return c, err
}
