// Package echange dit, en clair, quel échange de clés protège une connexion, et si le réglage du serveur
// l'affaiblit.
//
// Un échange « hybride » combine une courbe elliptique et ML-KEM (FIPS 203) : un trafic enregistré aujourd'hui
// ne pourra pas être déchiffré plus tard avec un ordinateur quantique tant que l'un des deux tient. Il est
// proposé par défaut par Go et par golang.org/x/crypto/ssh ; l'équipement en face décide s'il l'accepte.
// Rien n'est donc promis : seul l'échange réellement obtenu est affiché.
package echange

import (
	"crypto/tls"
	"slices"
	"strings"
)

// Hybride dit si l'échange nommé, TLS ou SSH, est un hybride post-quantique.
func Hybride(nom string) bool { return strings.Contains(strings.ToLower(nom), "mlkem") }

// TLS décrit une connexion TLS établie : « TLS 1.3, X25519MLKEM768 ».
func TLS(cs tls.ConnectionState) string {
	if !cs.HandshakeComplete {
		return ""
	}
	nom := "échange RSA, sans secret éphémère"
	if cs.CurveID != 0 {
		nom = cs.CurveID.String()
	}
	return tls.VersionName(cs.Version) + ", " + nom
}

// Phrase ajoute à un échange ce qu'il faut en comprendre.
func Phrase(nom string) string {
	switch {
	case nom == "":
		return ""
	case Hybride(nom):
		return nom + " (hybride post-quantique)"
	}
	return nom + " (classique : l'autre côté n'a pas proposé d'échange post-quantique)"
}

// affaiblissants sont les réglages de GODEBUG qui retirent une protection de TLS. Aucun n'est posé par
// l'installation.
var affaiblissants = []string{"tlsmlkem=0", "tlssecpmlkem=0", "tls10server=1", "tls3des=1", "tlsrsakex=1", "tlssha1=1",
	"tlsunsafeekm=1", "x509sha1=1", "rsa1024min=0", "tlsmaxrsasize", "x509negativeserial=1"}

// Affaibli rend les réglages de la variable GODEBUG qui affaiblissent TLS, vide s'il n'y en a pas.
func Affaibli(godebug string) string {
	var l []string
	for _, r := range strings.Split(godebug, ",") {
		r = strings.TrimSpace(r)
		nom, _, _ := strings.Cut(r, "=")
		if slices.Contains(affaiblissants, r) || slices.Contains(affaiblissants, nom) {
			l = append(l, r)
		}
	}
	return strings.Join(l, ", ")
}
