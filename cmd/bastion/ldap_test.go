package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func ecrire(t *testing.T, nom, contenu string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), nom)
	if err := os.WriteFile(p, []byte(contenu), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestChargerAnnuairesVide(t *testing.T) {
	// Chemin vide ou fichier absent : aucun annuaire, pas d'erreur (tout en local).
	if m, err := chargerAnnuaires(""); err != nil || m != nil {
		t.Fatalf("chemin vide : m=%v err=%v", m, err)
	}
	if m, err := chargerAnnuaires(filepath.Join(t.TempDir(), "absent.json")); err != nil || m != nil {
		t.Fatalf("fichier absent : m=%v err=%v", m, err)
	}
}

func TestChargerAnnuairesValide(t *testing.T) {
	mdp := ecrire(t, "svc.pw", "motdepasse-svc\n")
	cfg := ecrire(t, "ldap.json", `[
		{"nom":"ad-interne","url":"ldaps://dc.exemple.local","base_dn":"DC=exemple,DC=local",
		 "profil":"ad","service_dn":"CN=svc,DC=exemple,DC=local","service_mdp_fichier":"`+mdp+`"},
		{"nom":"ldap-linux","url":"ldaps://ipa.exemple.local","base_dn":"dc=exemple,dc=local",
		 "profil":"posix","service_dn":"uid=svc,cn=users,dc=exemple,dc=local"}
	]`)
	m, err := chargerAnnuaires(cfg)
	if err != nil {
		t.Fatalf("config valide refusée : %v", err)
	}
	if len(m) != 2 {
		t.Fatalf("attendu 2 annuaires, obtenu %d", len(m))
	}
	ad := m["ad-interne"]
	if !strings.Contains(ad.FiltreUtilisateur, "sAMAccountName=%s") {
		t.Errorf("profil AD : filtre %q", ad.FiltreUtilisateur)
	}
	if ad.MotDePasseService != "motdepasse-svc" {
		t.Errorf("mot de passe de service mal lu : %q", ad.MotDePasseService)
	}
	if !strings.Contains(m["ldap-linux"].FiltreUtilisateur, "uid=%s") {
		t.Errorf("profil posix : filtre %q", m["ldap-linux"].FiltreUtilisateur)
	}
}

func TestChargerAnnuairesErreurs(t *testing.T) {
	cas := map[string]string{
		"profil inconnu": `[{"nom":"x","url":"ldaps://d","base_dn":"dc=x","profil":"kerberos","service_dn":"cn=s"}]`,
		"nom réservé":    `[{"nom":"local","url":"ldaps://d","base_dn":"dc=x","profil":"ad","service_dn":"cn=s"}]`,
		"nom vide":       `[{"nom":"","url":"ldaps://d","base_dn":"dc=x","profil":"ad","service_dn":"cn=s"}]`,
		"nom en double":  `[{"nom":"a","url":"ldaps://d","base_dn":"dc=x","profil":"ad","service_dn":"cn=s"},{"nom":"a","url":"ldaps://d","base_dn":"dc=x","profil":"posix","service_dn":"cn=s"}]`,
		"json invalide":  `pas du json`,
	}
	for nom, contenu := range cas {
		t.Run(nom, func(t *testing.T) {
			if _, err := chargerAnnuaires(ecrire(t, "c.json", contenu)); err == nil {
				t.Fatalf("%s : accepté alors qu'il devrait être refusé", nom)
			}
		})
	}
}

func TestChargerAnnuairesCAInvalide(t *testing.T) {
	ca := ecrire(t, "ca.pem", "ceci n'est pas un certificat PEM")
	cfg := ecrire(t, "ldap.json", `[{"nom":"x","url":"ldaps://d","base_dn":"dc=x","profil":"ad","service_dn":"cn=s","ca_fichier":"`+ca+`"}]`)
	if _, err := chargerAnnuaires(cfg); err == nil {
		t.Fatal("AC PEM invalide acceptée")
	}
}
