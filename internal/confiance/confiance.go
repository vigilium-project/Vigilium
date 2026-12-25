// Package confiance porte le magasin des certificats de confiance par cible, pour l'accès web
// HTTPS à travers le bastion (lot 5).
//
// Les interfaces web des cibles internes (consoles iRMC/BMC, UI d'équipements) présentent très
// souvent un certificat AUTO-SIGNÉ : aucune autorité publique ne le valide, et son nom (SAN) ou
// sa date de validité ne correspondent pas toujours à l'hôte joint. La désactivation de la
// vérification (InsecureSkipVerify au sens « on accepte tout ») est donc exclue : elle ouvrirait
// la porte à un homme du milieu.
//
// Le choix retenu est l'ÉPINGLAGE par cible : pour chaque machine, on mémorise l'empreinte
// SHA-256 du certificat exact que l'administrateur a vérifié et approuvé (modèle « confiance à la
// première vue » puis épinglage). À la connexion, le certificat présenté par la cible n'est
// accepté QUE si son empreinte figure dans le magasin de CETTE cible. C'est une vérification plus
// STRICTE qu'une chaîne d'autorité : on ne fait pas confiance à une autorité, on fait confiance à
// un certificat précis, et à lui seul. Rien n'est accepté par défaut (magasin vide = refus).
//
// Ce paquet ne contient que la logique d'épinglage, indépendante du câblage TLS : il se branche
// aussi bien dans un rappel tls.Config.VerifyConnection que derrière une vérification de chaîne.
package confiance

import (
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// Empreinte est l'empreinte SHA-256 du certificat (de son DER brut), comme l'affichent openssl
// (-fingerprint -sha256) et les navigateurs. C'est l'identité que l'administrateur compare à l'œil.
type Empreinte [32]byte

// Calculer rend l'empreinte SHA-256 du certificat tel qu'il a été reçu (octets DER bruts).
func Calculer(c *x509.Certificate) Empreinte {
	return Empreinte(sha256.Sum256(c.Raw))
}

// String affiche l'empreinte en hexadécimal majuscule, octets séparés par « : », format commun
// à openssl et aux navigateurs, pour une comparaison visuelle sans ambiguïté.
func (e Empreinte) String() string {
	var b strings.Builder
	b.Grow(len(e)*3 - 1)
	for i, x := range e {
		if i > 0 {
			b.WriteByte(':')
		}
		fmt.Fprintf(&b, "%02X", x)
	}
	return b.String()
}

// ParseEmpreinte lit une empreinte SHA-256 saisie ou stockée. Elle tolère la casse, les « : » et
// les espaces (donc l'affichage de String comme la sortie brute d'openssl), et exige exactement
// 32 octets. Toute autre forme est refusée : une empreinte mal lue ne doit jamais passer pour
// valide.
func ParseEmpreinte(s string) (Empreinte, error) {
	clean := strings.Map(func(r rune) rune {
		switch r {
		case ':', ' ', '\t', '\n', '\r':
			return -1
		}
		return r
	}, s)
	var e Empreinte
	b, err := hex.DecodeString(clean)
	if err != nil {
		return e, fmt.Errorf("empreinte invalide : %w", err)
	}
	if len(b) != len(e) {
		return e, fmt.Errorf("empreinte invalide : %d octets, 32 attendus (SHA-256)", len(b))
	}
	copy(e[:], b)
	return e, nil
}

var (
	// ErrVide : aucune empreinte n'est épinglée pour cette cible. Le défaut est le refus ;
	// l'administrateur doit d'abord vérifier puis épingler le certificat de la cible.
	ErrVide = errors.New("aucun certificat de confiance épinglé pour cette cible")
	// ErrSansCert : la cible n'a présenté aucun certificat.
	ErrSansCert = errors.New("la cible n'a présenté aucun certificat")
	// ErrInconnu : le certificat présenté ne correspond à aucune empreinte épinglée. Possible
	// changement légitime (renouvellement) ou tentative d'interception : à trancher par un humain.
	ErrInconnu = errors.New("certificat de la cible non reconnu (empreinte non épinglée)")
)

// Magasin est l'ensemble des empreintes de confiance d'UNE cible. Zéro, une ou plusieurs (pour
// couvrir un renouvellement sans coupure : on épingle le nouveau certificat avant de retirer
// l'ancien).
type Magasin struct {
	empreintes []Empreinte
}

// New construit un magasin à partir d'empreintes déjà épinglées (typiquement lues en base pour
// la machine concernée).
func New(empreintes ...Empreinte) *Magasin {
	return &Magasin{empreintes: empreintes}
}

// Vide indique qu'aucune empreinte n'est épinglée : la vérification refusera tout.
func (m *Magasin) Vide() bool { return len(m.empreintes) == 0 }

// Contient teste l'appartenance d'une empreinte au magasin, en temps constant vis-à-vis de la
// valeur comparée : on parcourt tout le magasin sans court-circuit, par hygiène, et sans révéler
// par le temps laquelle a correspondu.
func (m *Magasin) Contient(e Empreinte) bool {
	var ok int
	for i := range m.empreintes {
		ok |= subtle.ConstantTimeCompare(m.empreintes[i][:], e[:])
	}
	return ok == 1
}

// Verifier accepte la chaîne présentée par la cible si, et seulement si, l'empreinte de sa FEUILLE
// (chaine[0], le certificat du serveur lui-même) est épinglée pour cette cible. On épingle un
// certificat précis, pas une autorité : les certificats intermédiaires éventuels ne sont pas
// considérés. Le magasin vide refuse (ErrVide), comme l'absence de certificat (ErrSansCert).
func (m *Magasin) Verifier(chaine []*x509.Certificate) error {
	if m.Vide() {
		return ErrVide
	}
	if len(chaine) == 0 || chaine[0] == nil {
		return ErrSansCert
	}
	if m.Contient(Calculer(chaine[0])) {
		return nil
	}
	return ErrInconnu
}
