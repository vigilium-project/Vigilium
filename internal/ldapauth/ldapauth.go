// Package ldapauth vérifie l'identité d'un utilisateur du portail contre un
// annuaire AD/LDAP, en LDAPS uniquement. Il n'implémente PAS le protocole LDAP
// lui-même : il s'appuie sur la bibliothèque reconnue github.com/go-ldap/ldap/v3
// (licence MIT). Le mot de passe AD ne remplace jamais le MFA du bastion : ce
// paquet ne fait qu'authentifier, le second facteur reste exigé par-dessus.
//
// Il prend en charge l'Active Directory (Windows) et les annuaires LDAP Linux
// (OpenLDAP, FreeIPA) via des profils configurables (voir profils.go) : seuls
// le filtre de recherche et les attributs de groupes changent.
//
// Modèle de sécurité (contrôles exigés) :
//   - LDAPS obligatoire (ldaps://) ; jamais de LDAP en clair ni de certificat
//     ignoré. Le certificat du serveur est vérifié (racines système ou AC
//     fournie), TLS 1.2 minimum.
//   - Schéma bind-recherche-bind : on se connecte avec un compte de service en
//     lecture seule, on CHERCHE l'utilisateur, puis on tente un bind avec le DN
//     trouvé et le mot de passe saisi. L'identifiant saisi est échappé
//     (ldap.EscapeFilter, RFC 4515) avant d'entrer dans le filtre : pas
//     d'injection LDAP possible.
//   - Mot de passe vide REFUSÉ : un bind LDAP avec mot de passe vide est un
//     « unauthenticated bind » que certains annuaires acceptent comme un succès
//     (classe de la CVE-2017-14623). On le rejette avant tout appel réseau.
//   - Échec fermé : toute erreur réseau, TLS ou de configuration refuse
//     l'authentification, elle ne la contourne jamais.
//   - Délai borné sur la connexion et les opérations.
package ldapauth

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
)

// ErrRefus indique un identifiant ou un mot de passe refusé par l'annuaire. Il
// est volontairement indistinct (ni « utilisateur inconnu » ni « mauvais mot de
// passe ») pour ne pas révéler quels comptes existent.
var ErrRefus = errors.New("ldapauth : identité refusée")

// Config décrit la liaison à un annuaire AD/LDAP. Les valeurs proviennent de la
// configuration de l'exploitant (réglée sur la VM), jamais de l'utilisateur.
type Config struct {
	URL               string         // doit commencer par ldaps://
	BaseDN            string         // base de recherche, ex. « DC=exemple,DC=local »
	FiltreUtilisateur string         // filtre avec exactement un %s, ex. « (&(objectClass=user)(sAMAccountName=%s)) »
	DNService         string         // DN du compte de service (lecture) pour la recherche
	MotDePasseService string         // mot de passe du compte de service
	AttributsGroupes  []string       // attributs de groupes à relire, ex. {"memberOf"} ; peut être vide
	Timeout           time.Duration  // délai des opérations ; défaut appliqué si <= 0
	CA                *x509.CertPool // racines de confiance ; nil => racines système
}

const timeoutDefaut = 10 * time.Second

// Resultat porte le DN de l'utilisateur authentifié et, si demandés, ses
// groupes. Il ne contient jamais de secret.
type Resultat struct {
	DN      string
	Groupes []string
}

// valider contrôle la cohérence et la sûreté de la configuration avant tout
// appel réseau. Une configuration invalide est une erreur, pas un refus
// d'identité : elle doit être corrigée par l'exploitant.
func (c Config) valider() error {
	if !strings.HasPrefix(strings.ToLower(c.URL), "ldaps://") {
		return fmt.Errorf("ldapauth : URL doit être en ldaps:// (reçu %q)", c.URL)
	}
	if strings.TrimSpace(c.BaseDN) == "" {
		return errors.New("ldapauth : BaseDN vide")
	}
	if strings.Count(c.FiltreUtilisateur, "%s") != 1 {
		return errors.New("ldapauth : FiltreUtilisateur doit contenir exactement un %s")
	}
	if strings.TrimSpace(c.DNService) == "" {
		return errors.New("ldapauth : DNService (compte de service) vide")
	}
	return nil
}

func (c Config) timeout() time.Duration {
	if c.Timeout <= 0 {
		return timeoutDefaut
	}
	return c.Timeout
}

// conn est le sous-ensemble des opérations LDAP utilisées. L'abstraction permet
// de tester l'orchestration (recherche échappée, échec fermé, mot de passe vide)
// contre une fausse connexion, sans serveur.
type conn interface {
	Bind(dn, motDePasse string) error
	Rechercher(baseDN, filtre string, attributs []string) ([]entree, error)
	Close()
}

type entree struct {
	DN        string
	Attributs map[string][]string
}

// ouvrir établit la connexion LDAPS. Remplaçable en test.
var ouvrir = ouvrirReel

// Authentifier vérifie (identifiant, motDePasse) contre l'annuaire et renvoie le
// DN et les groupes de l'utilisateur. Toute erreur de configuration est
// renvoyée telle quelle ; un identifiant ou mot de passe invalide renvoie
// ErrRefus.
func Authentifier(ctx context.Context, cfg Config, identifiant, motDePasse string) (Resultat, error) {
	if err := cfg.valider(); err != nil {
		return Resultat{}, err
	}
	// Refus AVANT tout appel réseau : un mot de passe vide ne doit jamais
	// déclencher un bind (unauthenticated bind accepté par certains annuaires).
	if motDePasse == "" {
		return Resultat{}, ErrRefus
	}
	if strings.TrimSpace(identifiant) == "" {
		return Resultat{}, ErrRefus
	}

	c, err := ouvrir(cfg)
	if err != nil {
		return Resultat{}, fmt.Errorf("ldapauth : connexion : %w", err)
	}
	defer c.Close()

	// 1) bind du compte de service (lecture).
	if err := c.Bind(cfg.DNService, cfg.MotDePasseService); err != nil {
		return Resultat{}, fmt.Errorf("ldapauth : bind du compte de service : %w", err)
	}

	// 2) recherche de l'utilisateur. L'identifiant est échappé (RFC 4515) :
	// aucun métacaractère de filtre ne peut être injecté.
	filtre := fmt.Sprintf(cfg.FiltreUtilisateur, ldap.EscapeFilter(identifiant))
	entrees, err := c.Rechercher(cfg.BaseDN, filtre, cfg.AttributsGroupes)
	if err != nil {
		return Resultat{}, fmt.Errorf("ldapauth : recherche : %w", err)
	}
	// Exactement une entrée attendue. Zéro = inconnu ; plusieurs = ambigu : les
	// deux refusent (échec fermé), sans dire lequel.
	if len(entrees) != 1 {
		return Resultat{}, ErrRefus
	}
	u := entrees[0]
	if strings.TrimSpace(u.DN) == "" {
		return Resultat{}, ErrRefus
	}

	// 3) bind avec le DN trouvé et le mot de passe saisi : c'est la preuve
	// d'identité. Un échec de bind = ErrRefus (mauvais mot de passe).
	if err := c.Bind(u.DN, motDePasse); err != nil {
		if estErreurIdentifiants(err) {
			return Resultat{}, ErrRefus
		}
		return Resultat{}, fmt.Errorf("ldapauth : bind utilisateur : %w", err)
	}

	res := Resultat{DN: u.DN}
	for _, attr := range cfg.AttributsGroupes {
		res.Groupes = append(res.Groupes, u.Attributs[attr]...)
	}
	return res, nil
}

// estErreurIdentifiants distingue « mot de passe refusé » (code LDAP 49,
// invalidCredentials) des autres erreurs, pour renvoyer ErrRefus plutôt qu'une
// erreur interne.
func estErreurIdentifiants(err error) bool {
	return ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials)
}

// ---- implémentation réelle (go-ldap, LDAPS) ----

type connReel struct {
	l       *ldap.Conn
	timeout time.Duration
}

func ouvrirReel(cfg Config) (conn, error) {
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		RootCAs:    cfg.CA, // nil => racines système
		// InsecureSkipVerify laissé à false : le certificat du serveur est vérifié.
	}
	l, err := ldap.DialURL(cfg.URL, ldap.DialWithTLSConfig(tlsCfg))
	if err != nil {
		return nil, err
	}
	l.SetTimeout(cfg.timeout())
	return &connReel{l: l, timeout: cfg.timeout()}, nil
}

func (c *connReel) Bind(dn, motDePasse string) error { return c.l.Bind(dn, motDePasse) }

func (c *connReel) Rechercher(baseDN, filtre string, attributs []string) ([]entree, error) {
	req := ldap.NewSearchRequest(
		baseDN,
		ldap.ScopeWholeSubtree, ldap.NeverDerefAliases,
		2,                          // sizeLimit : on n'attend qu'une entrée, borne la réponse
		int(c.timeout/time.Second), // timeLimit en secondes
		false,
		filtre,
		attributs,
		nil,
	)
	resp, err := c.l.Search(req)
	if err != nil {
		return nil, err
	}
	out := make([]entree, 0, len(resp.Entries))
	for _, e := range resp.Entries {
		at := make(map[string][]string, len(e.Attributes))
		for _, a := range e.Attributes {
			at[a.Name] = a.Values
		}
		out = append(out, entree{DN: e.DN, Attributs: at})
	}
	return out, nil
}

func (c *connReel) Close() { _ = c.l.Close() }
