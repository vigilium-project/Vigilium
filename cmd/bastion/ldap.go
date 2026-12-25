package main

import (
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/vigilium-project/vigilium/internal/ldapauth"
)

// entreeAnnuaire décrit un annuaire AD/LDAP dans le fichier de configuration JSON désigné par
// BASTION_LDAP_CONFIG. Les SECRETS ne figurent pas dans ce fichier : le mot de passe du compte de
// service est lu depuis un fichier à part (ServiceMdpFichier), et l'AC de confiance depuis un
// fichier PEM. Le fichier de config peut donc rester lisible sans exposer de secret.
type entreeAnnuaire struct {
	Nom               string `json:"nom"`                 // nom de l'annuaire = valeur de users.auth_source
	URL               string `json:"url"`                 // ldaps://... (LDAPS obligatoire, vérifié par ldapauth)
	BaseDN            string `json:"base_dn"`             // base de recherche
	Profil            string `json:"profil"`              // "ad" (Windows) ou "posix" (Linux)
	ServiceDN         string `json:"service_dn"`          // compte de service (lecture) pour la recherche
	ServiceMdpFichier string `json:"service_mdp_fichier"` // chemin d'un fichier contenant le mot de passe de service
	CAFichier         string `json:"ca_fichier"`          // chemin d'un PEM d'AC ; vide = racines système
}

// chargerAnnuaires lit le fichier JSON de configuration des annuaires et construit le registre
// passé au portail. Un fichier absent ou un chemin vide n'est PAS une erreur (aucun annuaire : tous
// les comptes s'authentifient localement). Un fichier présent mais invalide EST une erreur, pour
// échouer au démarrage plutôt que de laisser une configuration d'authentification silencieusement
// cassée.
func chargerAnnuaires(path string) (map[string]ldapauth.Config, error) {
	if path == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("lecture config annuaires %s : %w", path, err)
	}
	var entrees []entreeAnnuaire
	if err := json.Unmarshal(raw, &entrees); err != nil {
		return nil, fmt.Errorf("config annuaires %s : JSON invalide : %w", path, err)
	}
	out := make(map[string]ldapauth.Config, len(entrees))
	for _, e := range entrees {
		if e.Nom == "" || strings.EqualFold(e.Nom, "local") {
			return nil, errors.New("annuaire : nom vide ou réservé (« local »)")
		}
		if _, dup := out[e.Nom]; dup {
			return nil, fmt.Errorf("annuaire %q : nom en double", e.Nom)
		}
		prof, ok := ldapauth.Profils[e.Profil]
		if !ok {
			return nil, fmt.Errorf("annuaire %q : profil inconnu %q (attendu : ad, posix)", e.Nom, e.Profil)
		}
		var mdp string
		if e.ServiceMdpFichier != "" {
			b, err := os.ReadFile(e.ServiceMdpFichier)
			if err != nil {
				return nil, fmt.Errorf("annuaire %q : mot de passe de service : %w", e.Nom, err)
			}
			mdp = strings.TrimRight(string(b), "\r\n")
		}
		var ca *x509.CertPool
		if e.CAFichier != "" {
			pem, err := os.ReadFile(e.CAFichier)
			if err != nil {
				return nil, fmt.Errorf("annuaire %q : AC : %w", e.Nom, err)
			}
			ca = x509.NewCertPool()
			if !ca.AppendCertsFromPEM(pem) {
				return nil, fmt.Errorf("annuaire %q : AC %s : aucun certificat PEM valide", e.Nom, e.CAFichier)
			}
		}
		out[e.Nom] = prof.Config(e.URL, e.BaseDN, e.ServiceDN, mdp, ca)
	}
	return out, nil
}
