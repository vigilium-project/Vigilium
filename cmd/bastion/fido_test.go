package main

import "testing"

// TestFidoServiceHoteIP vérifie qu'un RPID en adresse IP désactive le FIDO2 sans erreur (le
// portail peut alors démarrer, le TOTP restant le second facteur), tandis qu'un nom de domaine
// construit bien le service. Reproduit le cas d'une installation joignable seulement par IP.
func TestFidoServiceHoteIP(t *testing.T) {
	cas := []struct {
		nom     string
		rpid    string
		origine string
		actif   bool // service attendu non nil
	}{
		{"IPv4", "10.0.0.5", "https://10.0.0.5", false},
		{"IPv6", "fe80::1", "https://[fe80::1]", false},
		{"domaine", "bastion.exemple.lan", "https://bastion.exemple.lan", true},
	}
	for _, c := range cas {
		t.Run(c.nom, func(t *testing.T) {
			s, err := fidoService(c.rpid, "Vigilium", []string{c.origine})
			if err != nil {
				t.Fatalf("%s : erreur inattendue : %v", c.rpid, err)
			}
			if c.actif && s == nil {
				t.Fatalf("%s : FIDO2 devrait être actif", c.rpid)
			}
			if !c.actif && s != nil {
				t.Fatalf("%s : FIDO2 devrait être désactivé (adresse IP)", c.rpid)
			}
		})
	}
}
