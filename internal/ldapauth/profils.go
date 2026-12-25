package ldapauth

import "crypto/x509"

// Profil regroupe ce qui change d'un type d'annuaire à l'autre : le filtre de
// recherche de l'utilisateur et les attributs qui portent ses groupes. Le reste
// du modèle de sécurité (LDAPS, bind-recherche-bind, échappement) est identique.
type Profil struct {
	Nom               string
	FiltreUtilisateur string
	AttributsGroupes  []string
}

var (
	// ProfilAD : Active Directory (Windows). L'utilisateur se connecte par son
	// sAMAccountName ; l'appartenance aux groupes est dans memberOf.
	ProfilAD = Profil{
		Nom:               "ad",
		FiltreUtilisateur: "(&(objectClass=user)(sAMAccountName=%s))",
		AttributsGroupes:  []string{"memberOf"},
	}

	// ProfilPosix : annuaire LDAP Linux (OpenLDAP, FreeIPA, 389-DS). L'utilisateur
	// se connecte par son uid. memberOf est renseigné par FreeIPA/389-DS et par
	// OpenLDAP quand l'overlay memberof est activé.
	//
	// LIMITE connue (à documenter, à traiter plus tard si besoin) : un OpenLDAP
	// SANS overlay memberof n'expose pas memberOf ; l'appartenance aux posixGroup
	// se lit alors par une recherche inverse (memberUid sur les groupes), non
	// faite ici. L'authentification elle-même n'en dépend pas, seulement la
	// correspondance de groupes.
	ProfilPosix = Profil{
		Nom:               "posix",
		FiltreUtilisateur: "(&(objectClass=posixAccount)(uid=%s))",
		AttributsGroupes:  []string{"memberOf"},
	}
)

// Profils donne les profils connus par nom, pour la configuration de l'exploitant.
var Profils = map[string]Profil{
	ProfilAD.Nom:    ProfilAD,
	ProfilPosix.Nom: ProfilPosix,
}

// Config bâtit une Config complète à partir du profil et des paramètres de
// connexion fournis par l'exploitant. Un filtre personnalisé reste possible en
// remplissant Config directement.
func (p Profil) Config(url, baseDN, dnService, mdpService string, ca *x509.CertPool) Config {
	return Config{
		URL:               url,
		BaseDN:            baseDN,
		FiltreUtilisateur: p.FiltreUtilisateur,
		DNService:         dnService,
		MotDePasseService: mdpService,
		AttributsGroupes:  p.AttributsGroupes,
		CA:                ca,
	}
}
