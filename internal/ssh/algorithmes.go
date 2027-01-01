package ssh

import (
	"errors"
	"slices"
	"strings"

	gossh "golang.org/x/crypto/ssh"
)

// clesHote : algorithmes de clé d'hôte acceptés, dans l'ordre de la bibliothèque. L'ordre compte : il décide de
// la clé que présente un serveur qui en a plusieurs, donc de celle qui est épinglée. Ne pas le changer.
var clesHote = []string{
	gossh.CertAlgoRSASHA256v01, gossh.CertAlgoRSASHA512v01,
	gossh.CertAlgoECDSA256v01, gossh.CertAlgoECDSA384v01, gossh.CertAlgoECDSA521v01, gossh.CertAlgoED25519v01,
	gossh.KeyAlgoECDSA256, gossh.KeyAlgoECDSA384, gossh.KeyAlgoECDSA521,
	gossh.KeyAlgoRSASHA256, gossh.KeyAlgoRSASHA512,
	gossh.KeyAlgoED25519,
}

// Regler fixe les algorithmes d'une connexion vers une cible. Par défaut, aucun ne repose sur SHA-1.
//
// anciens rétablit ceux que la bibliothèque acceptait encore d'elle-même (échange de groupe 14, contrôle
// d'intégrité et signature RSA en SHA-1), en dernier choix, pour UN équipement qui ne sait rien faire d'autre.
// Les algorithmes réellement cassés (CBC, RC4, 3DES, groupe 1) ne reviennent jamais.
func Regler(cfg *gossh.ClientConfig, anciens bool) {
	a := gossh.SupportedAlgorithms()
	cfg.KeyExchanges = slices.DeleteFunc(a.KeyExchanges, sha1)
	cfg.MACs = slices.DeleteFunc(a.MACs, sha1)
	cfg.Ciphers = a.Ciphers
	cfg.HostKeyAlgorithms = slices.Clone(clesHote)
	if anciens {
		cfg.KeyExchanges = append(cfg.KeyExchanges, gossh.InsecureKeyExchangeDH14SHA1)
		cfg.MACs = append(cfg.MACs, gossh.HMACSHA1, gossh.InsecureHMACSHA196)
		cfg.HostKeyAlgorithms = append(cfg.HostKeyAlgorithms, gossh.KeyAlgoRSA)
	}
}

func sha1(nom string) bool { return strings.Contains(nom, "sha1") }

// EchangeDe rend l'échange de clés obtenu sur une connexion établie.
func EchangeDe(c gossh.ConnMetadata) string {
	if n, ok := c.(gossh.AlgorithmsConnMetadata); ok {
		return n.Algorithms().KeyExchange
	}
	return ""
}

// SansAccord rend le message à montrer quand la cible et le bastion n'ont aucun algorithme en commun, vide pour
// toute autre erreur.
func SansAccord(err error) string {
	var n *gossh.AlgorithmNegotiationError
	if !errors.As(err, &n) {
		return ""
	}
	anciens := []string{gossh.InsecureKeyExchangeDH14SHA1, gossh.HMACSHA1, gossh.InsecureHMACSHA196, gossh.KeyAlgoRSA}
	for _, a := range n.RequestedAlgorithms {
		if slices.Contains(anciens, a) && !slices.Contains(n.SupportedAlgorithms, a) {
			return "cet équipement ne propose que d'anciens algorithmes SSH (SHA-1) : le mettre à jour ou, à défaut, cocher « Anciens algorithmes SSH » sur sa fiche"
		}
	}
	return "aucun algorithme SSH commun avec cet équipement : son logiciel est trop ancien pour une connexion sûre"
}
