package main

import (
	"os"
	"strings"
	"testing"
)

// Le pare-feu livré ne doit accepter en entrée que 443 (portail) et 22 (SSH filtré par
// le jeu d'IP d'admin), bloquer tout le reste, et autoriser le bastion à joindre VNC et SSH
// sur les cibles (sorties ouvertes par le bastion lui-même, aucun nouveau port entrant).
// Garde-fou contre une modification qui ouvrirait le serveur par erreur.
func TestPareFeu(t *testing.T) {
	b, err := os.ReadFile("../../deploy/bastion.nft")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	must := []string{
		"ip saddr @admin_ssh tcp dport 22 accept",        // SSH d'administration limité aux postes d'admin
		"ip saddr $USERS tcp dport 443 accept",           // portail web
		"ip daddr $CIBLES tcp dport $VNC_PORT accept",    // VNC vers les cibles
		"ip daddr $CIBLES tcp dport $SSH_PORT accept",    // SSH vers les cibles
		"ip daddr $CIBLES tcp dport $WEB_PORT accept",    // console web HTTPS vers les cibles
		`meta skuid "_apt" tcp dport { 80, 443 } accept`, // correctifs Ubuntu : le seul compte d'apt
	}
	for _, m := range must {
		if !strings.Contains(s, m) {
			t.Errorf("pare-feu : règle manquante : %q", m)
		}
	}
	// La sortie 80/443 ne doit jamais être ouverte à tous les comptes, surtout pas à ceux du bastion.
	if strings.Contains(s, "\t\ttcp dport { 80, 443 } accept") {
		t.Error("pare-feu : sortie 80/443 ouverte à tous les comptes ; la limiter à celui d'apt (_apt)")
	}
	if strings.Contains(s, "policy accept") {
		t.Error("pare-feu : une chaîne est en policy accept, elle doit être en drop")
	}
	if n := strings.Count(s, "policy drop;"); n < 3 {
		t.Errorf("pare-feu : %d chaînes en policy drop, attendu au moins 3 (entree, sortie, transfert)", n)
	}
}
