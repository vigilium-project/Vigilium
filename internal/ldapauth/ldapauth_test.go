package ldapauth

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/go-ldap/ldap/v3"
)

// fausseConn est une fausse connexion LDAP pour tester l'orchestration sans
// serveur. Elle enregistre le dernier filtre reçu et joue des réponses scriptées.
type fausseConn struct {
	bindErr       map[string]error // par DN : erreur à renvoyer au bind (nil = succès)
	entrees       []entree         // réponse de la recherche
	rechercheErr  error
	dernierFiltre string
	ferme         bool
}

func (f *fausseConn) Bind(dn, mdp string) error { return f.bindErr[dn] }
func (f *fausseConn) Rechercher(baseDN, filtre string, attrs []string) ([]entree, error) {
	f.dernierFiltre = filtre
	return f.entrees, f.rechercheErr
}
func (f *fausseConn) Close() { f.ferme = true }

// avecFausse installe une fausse connexion et restaure l'ouverture réelle.
func avecFausse(t *testing.T, f *fausseConn) {
	t.Helper()
	prev := ouvrir
	ouvrir = func(Config) (conn, error) { return f, nil }
	t.Cleanup(func() { ouvrir = prev })
}

func cfgValide() Config {
	return ProfilAD.Config("ldaps://dc.exemple.local", "DC=exemple,DC=local", "CN=svc,DC=exemple,DC=local", "motdepasse-svc", nil)
}

func TestValiderRefuseConfigDangereuse(t *testing.T) {
	base := cfgValide()
	cas := map[string]func(*Config){
		"non-ldaps":      func(c *Config) { c.URL = "ldap://dc.exemple.local" },
		"base vide":      func(c *Config) { c.BaseDN = "  " },
		"filtre sans %s": func(c *Config) { c.FiltreUtilisateur = "(uid=jean)" },
		"filtre deux %s": func(c *Config) { c.FiltreUtilisateur = "(&(uid=%s)(cn=%s))" },
		"service vide":   func(c *Config) { c.DNService = "" },
	}
	for nom, muter := range cas {
		t.Run(nom, func(t *testing.T) {
			c := base
			muter(&c)
			if err := c.valider(); err == nil {
				t.Fatalf("config %q acceptée alors qu'elle devrait être refusée", nom)
			}
		})
	}
	if err := base.valider(); err != nil {
		t.Fatalf("config valide refusée : %v", err)
	}
}

func TestMotDePasseVideRefuseSansReseau(t *testing.T) {
	f := &fausseConn{}
	avecFausse(t, f)
	_, err := Authentifier(context.Background(), cfgValide(), "jean", "")
	if !errors.Is(err, ErrRefus) {
		t.Fatalf("mot de passe vide : attendu ErrRefus, obtenu %v", err)
	}
	if f.dernierFiltre != "" || f.ferme {
		t.Fatal("mot de passe vide : aucune opération réseau ne doit avoir lieu")
	}
}

func TestIdentifiantVideRefuse(t *testing.T) {
	f := &fausseConn{}
	avecFausse(t, f)
	if _, err := Authentifier(context.Background(), cfgValide(), "   ", "mdp"); !errors.Is(err, ErrRefus) {
		t.Fatalf("identifiant vide : attendu ErrRefus, obtenu %v", err)
	}
}

func TestFiltreEchappeInjection(t *testing.T) {
	f := &fausseConn{
		bindErr: map[string]error{"CN=svc,DC=exemple,DC=local": nil},
		entrees: nil,
	}
	avecFausse(t, f)
	// Tentative d'injection : des métacaractères de filtre LDAP.
	_, _ = Authentifier(context.Background(), cfgValide(), "jean)(uid=*", "mdp")
	if f.dernierFiltre == "" {
		t.Fatal("aucune recherche effectuée")
	}
	// Après échappement RFC 4515, '(' ')' '*' deviennent \28 \29 \2a : l'étoile
	// injectée ne doit plus apparaître nue, et les séquences échappées présentes.
	if !strings.Contains(f.dernierFiltre, `\28`) || !strings.Contains(f.dernierFiltre, `\2a`) {
		t.Fatalf("échappement RFC 4515 absent : %q", f.dernierFiltre)
	}
	if strings.Contains(f.dernierFiltre, "uid=*") {
		t.Fatalf("filtre non échappé, injection présente : %q", f.dernierFiltre)
	}
}

func TestAuthReussie(t *testing.T) {
	dnUser := "CN=Jean,DC=exemple,DC=local"
	f := &fausseConn{
		bindErr: map[string]error{"CN=svc,DC=exemple,DC=local": nil, dnUser: nil},
		entrees: []entree{{DN: dnUser, Attributs: map[string][]string{"memberOf": {"CN=Admins,DC=exemple,DC=local"}}}},
	}
	avecFausse(t, f)
	res, err := Authentifier(context.Background(), cfgValide(), "jean", "bonmdp")
	if err != nil {
		t.Fatalf("auth valide refusée : %v", err)
	}
	if res.DN != dnUser {
		t.Fatalf("DN attendu %q, obtenu %q", dnUser, res.DN)
	}
	if len(res.Groupes) != 1 || res.Groupes[0] != "CN=Admins,DC=exemple,DC=local" {
		t.Fatalf("groupes inattendus : %v", res.Groupes)
	}
	if !f.ferme {
		t.Fatal("la connexion doit être fermée")
	}
}

func TestInconnuEtAmbiguRefuses(t *testing.T) {
	for nom, entrees := range map[string][]entree{
		"inconnu": nil,
		"ambigu":  {{DN: "CN=A,DC=x"}, {DN: "CN=B,DC=x"}},
	} {
		t.Run(nom, func(t *testing.T) {
			f := &fausseConn{bindErr: map[string]error{"CN=svc,DC=exemple,DC=local": nil}, entrees: entrees}
			avecFausse(t, f)
			if _, err := Authentifier(context.Background(), cfgValide(), "jean", "mdp"); !errors.Is(err, ErrRefus) {
				t.Fatalf("%s : attendu ErrRefus, obtenu %v", nom, err)
			}
		})
	}
}

func TestMauvaisMotDePasseRefuse(t *testing.T) {
	dnUser := "CN=Jean,DC=exemple,DC=local"
	f := &fausseConn{
		bindErr: map[string]error{
			"CN=svc,DC=exemple,DC=local": nil,
			dnUser:                       ldap.NewError(ldap.LDAPResultInvalidCredentials, errors.New("49")),
		},
		entrees: []entree{{DN: dnUser}},
	}
	avecFausse(t, f)
	if _, err := Authentifier(context.Background(), cfgValide(), "jean", "mauvais"); !errors.Is(err, ErrRefus) {
		t.Fatalf("mauvais mot de passe : attendu ErrRefus, obtenu %v", err)
	}
}

func TestEchecCompteServiceNestPasUnRefus(t *testing.T) {
	// Un échec du compte de service est une erreur de configuration/exploitation,
	// pas un refus d'identité : il ne doit PAS être ErrRefus (sinon on masquerait
	// un annuaire mal configuré derrière « mot de passe refusé »).
	f := &fausseConn{bindErr: map[string]error{"CN=svc,DC=exemple,DC=local": errors.New("service indisponible")}}
	avecFausse(t, f)
	_, err := Authentifier(context.Background(), cfgValide(), "jean", "mdp")
	if err == nil || errors.Is(err, ErrRefus) {
		t.Fatalf("échec du compte de service : attendu une erreur non-ErrRefus, obtenu %v", err)
	}
}

func TestProfils(t *testing.T) {
	if !strings.Contains(ProfilAD.FiltreUtilisateur, "sAMAccountName=%s") {
		t.Errorf("profil AD : filtre inattendu %q", ProfilAD.FiltreUtilisateur)
	}
	if !strings.Contains(ProfilPosix.FiltreUtilisateur, "uid=%s") {
		t.Errorf("profil posix : filtre inattendu %q", ProfilPosix.FiltreUtilisateur)
	}
	if Profils["ad"].Nom != "ad" || Profils["posix"].Nom != "posix" {
		t.Error("table Profils incomplète")
	}
}
