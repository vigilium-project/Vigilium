// Package webproxy prépare l'accès web HTTPS aux cibles à travers le bastion (lot 5). Il n'expose
// pour l'instant qu'un unique POINT DE PASSAGE OBLIGÉ pour construire le tls.Config de la connexion
// SORTANTE de la passerelle vers la cible : ConfigTLS. Toute connexion TLS vers une cible doit
// passer par lui, afin qu'aucune configuration laxiste ne puisse être bâtie ailleurs par mégarde.
//
// Deux modes de confiance, et deux seulement :
//
//   - AC INTERNE (recommandé quand elle existe) : si une AC interne de l'entreprise est fournie et
//     non vide, on valide le certificat de la cible par cette ancre, en vérification de chaîne
//     classique (RootCAs renseigné, InsecureSkipVerify=false). C'est le cas d'une cible dont le
//     certificat est émis par l'AC maison : date et SAN sont alors exigés comme il se doit.
//
//   - ÉPINGLAGE PAR EMPREINTE (certificats vraiment auto-signés, p. ex. BMC/iRMC) : sinon, on
//     s'appuie sur le magasin d'empreintes de la cible. En Go, épingler un certificat précis (et
//     ignorer sa chaîne, sa date et son SAN souvent faux sur un BMC) passe par VerifyConnection,
//     qui n'est appelé QUE si InsecureSkipVerify=true. Ici, InsecureSkipVerify=true NE désactive
//     PAS la vérification : il la REMPLACE par une vérification PLUS STRICTE — l'empreinte SHA-256
//     de la feuille doit figurer dans le magasin de CETTE cible. Le drapeau n'est jamais seul.
//
// Règle verrouillée, imposée par verrou() sur tout tls.Config avant sa livraison : jamais
// d'InsecureSkipVerify=true sans VerifyConnection, et jamais de version TLS sous 1.2. On ne produit
// donc jamais une configuration qui accepte tout.
package webproxy

import (
	"crypto/tls"
	"crypto/x509"
	"errors"

	"github.com/vigilium-project/vigilium/internal/confiance"
)

// VersionTLSMin est la version TLS minimale acceptée pour joindre une cible. Les interfaces
// d'administration gèrent TLS 1.2 ; on refuse tout ce qui est en dessous.
const VersionTLSMin = tls.VersionTLS12

var (
	// ErrSansConfiance : ni AC interne (non vide) ni magasin d'empreintes n'a été fourni. Sans
	// ancre de confiance, on refuse de bâtir un tls.Config : le défaut n'accepte jamais rien.
	ErrSansConfiance = errors.New("aucune confiance fournie : ni AC interne ni empreinte épinglée")
	// ErrSansHote : la validation par AC interne vérifie le SAN contre le nom d'hôte attendu ;
	// sans ce nom, la vérification n'aurait pas d'ancre. On refuse de bâtir la configuration.
	ErrSansHote = errors.New("nom d'hôte requis pour la validation par AC interne")
	// ErrSkipSansVerif : tentative de livrer un tls.Config avec InsecureSkipVerify=true sans
	// VerifyConnection. C'est l'invariant central : le drapeau n'est jamais seul.
	ErrSkipSansVerif = errors.New("InsecureSkipVerify=true sans VerifyConnection : interdit")
	// ErrTLSFaible : version TLS minimale sous le seuil accepté.
	ErrTLSFaible = errors.New("version TLS minimale trop basse")
)

// ConfigTLS est le POINT DE PASSAGE OBLIGÉ : il construit le *tls.Config de la connexion sortante
// de la passerelle vers la cible nomHote.
//
//   - Si acInterne est fournie et non vide, elle PRIME : validation de chaîne par cette AC
//     (RootCAs=acInterne, InsecureSkipVerify=false), nomHote servant d'ancre au contrôle du SAN.
//     L'épinglage est alors sans objet et n'est pas consulté.
//   - Sinon, on épingle par empreinte : InsecureSkipVerify=true accompagné d'un VerifyConnection
//     qui délègue à magasin.Verifier la seule décision d'acceptation (magasin vide => refus).
//
// La configuration rendue est toujours passée par verrou() : aucune configuration laxiste n'en
// sort. magasin peut être nil uniquement si acInterne est fournie et non vide.
func ConfigTLS(nomHote string, magasin *confiance.Magasin, acInterne *x509.CertPool) (*tls.Config, error) {
	var cfg *tls.Config
	switch {
	case acInterneUtilisable(acInterne):
		if nomHote == "" {
			return nil, ErrSansHote
		}
		// Vérification de chaîne classique : le certificat doit descendre de l'AC interne, être
		// non expiré et porter un SAN correspondant à nomHote. Pas d'épinglage ici.
		cfg = &tls.Config{
			MinVersion: VersionTLSMin,
			ServerName: nomHote,
			RootCAs:    acInterne,
		}
	case magasin != nil:
		// Épinglage exact de la feuille. InsecureSkipVerify=true ne baisse pas la garde : il la
		// transfère à VerifyConnection, qui exige l'empreinte épinglée (plus strict qu'une chaîne).
		cfg = &tls.Config{
			MinVersion:         VersionTLSMin,
			ServerName:         nomHote, // SNI utile ; le SAN n'est pas vérifié en mode épinglage
			InsecureSkipVerify: true,
			VerifyConnection: func(cs tls.ConnectionState) error {
				return magasin.Verifier(cs.PeerCertificates)
			},
		}
	default:
		return nil, ErrSansConfiance
	}
	if err := verrou(cfg); err != nil {
		return nil, err
	}
	return cfg, nil
}

// ErrInspection est renvoyée par le tls.Config d'inspection APRÈS avoir capturé le certificat de la
// cible : le handshake échoue donc toujours, et AUCUNE connexion de données n'en sort. L'inspection
// ne sert qu'à lire l'empreinte à montrer à l'administrateur (première confiance), jamais à parler
// à une cible dont le certificat n'est pas encore épinglé.
var ErrInspection = errors.New("connexion d'inspection : handshake volontairement interrompu après lecture du certificat")

// Inspection reçoit le certificat feuille présenté par la cible lors d'un handshake d'inspection.
type Inspection struct {
	Feuille *x509.Certificate
}

// ConfigInspection bâtit un tls.Config qui capture le certificat feuille de la cible puis INTERROMPT
// le handshake (ErrInspection) : il ne produit jamais de connexion utilisable. C'est le seul moyen
// de lire l'empreinte d'une cible pas encore épinglée, sans jamais accepter de dialoguer avec un
// certificat non vérifié. Comme ConfigTLS, la configuration passe par verrou() avant livraison : son
// InsecureSkipVerify est toujours accompagné d'un VerifyConnection (ici, de capture-puis-refus).
func ConfigInspection(nomHote string) (*tls.Config, *Inspection) {
	insp := &Inspection{}
	cfg := &tls.Config{
		MinVersion:         VersionTLSMin,
		ServerName:         nomHote,
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) > 0 {
				insp.Feuille = cs.PeerCertificates[0]
			}
			return ErrInspection // jamais accepté : aucune donnée ne transite
		},
	}
	if err := verrou(cfg); err != nil {
		// Invariant interne : la forme ci-dessus est verrouillée par construction. Une erreur ici
		// signalerait un verrou cassé, pas une entrée externe : on refuse de livrer silencieusement.
		panic("webproxy: ConfigInspection a produit une configuration non conforme : " + err.Error())
	}
	return cfg, insp
}

// acInterneUtilisable indique qu'une AC interne a réellement été fournie et qu'elle contient au
// moins une ancre. Un pool nil ou vide ne vaut pas confiance : on retombe alors sur l'épinglage.
func acInterneUtilisable(pool *x509.CertPool) bool {
	return pool != nil && !pool.Equal(x509.NewCertPool())
}

// verrou applique l'invariant de sécurité à tout tls.Config AVANT sa livraison. C'est le garde-fou
// qui garantit que le drapeau InsecureSkipVerify n'est jamais seul (il est toujours remplacé par
// une vérification plus stricte via VerifyConnection) et que la version TLS reste saine.
func verrou(cfg *tls.Config) error {
	if cfg.InsecureSkipVerify && cfg.VerifyConnection == nil {
		return ErrSkipSansVerif
	}
	if cfg.MinVersion < VersionTLSMin {
		return ErrTLSFaible
	}
	return nil
}
