package main

import (
	"os"
	"strings"
	"testing"
)

// TestUnitesSystemd garde-fou : vérifie que chaque unité systemd lance le bon service et
// porte ses propres réglages, pour qu'une unité ne puisse pas se retrouver copie de l'autre
// (symptôme : les deux services lancent la passerelle, rien n'écoute en HTTPS).
func TestUnitesSystemd(t *testing.T) {
	lire := func(nom string) string {
		b, err := os.ReadFile("../../deploy/systemd/" + nom)
		if err != nil {
			t.Fatalf("lecture %s : %v", nom, err)
		}
		return string(b)
	}
	gw := lire("bastion-gateway.service")
	po := lire("bastion-portal.service")

	doit := func(nom, contenu, attendu string) {
		if !strings.Contains(contenu, attendu) {
			t.Errorf("%s ne contient pas %q", nom, attendu)
		}
	}
	jamais := func(nom, contenu, interdit string) {
		if strings.Contains(contenu, interdit) {
			t.Errorf("%s contient %q alors qu'il ne devrait pas", nom, interdit)
		}
	}

	// La passerelle lance « gateway » et n'a pas le droit spécial du port 443.
	doit("gateway", gw, "Description=Vigilium : passerelle")
	doit("gateway", gw, "ExecStart=/opt/bastion/bastion gateway")
	jamais("gateway", gw, "ExecStart=/opt/bastion/bastion portal")
	jamais("gateway", gw, "CAP_NET_BIND_SERVICE")

	// Le portail lance « portal », écoute le 443, et n'est pas une copie de la passerelle.
	doit("portail", po, "Description=Vigilium : portail web")
	doit("portail", po, "ExecStart=/opt/bastion/bastion portal")
	doit("portail", po, "User=bastion-portal")
	doit("portail", po, "CAP_NET_BIND_SERVICE")
	jamais("portail", po, "ExecStart=/opt/bastion/bastion gateway")

	if gw == po {
		t.Error("les deux unités systemd sont identiques")
	}

	// Le comptage des mises à jour lance le script (jamais le binaire du bastion) et tourne chaque jour.
	maj := lire("bastion-maj.service")
	tmr := lire("bastion-maj.timer")
	doit("maj", maj, "ExecStart=/opt/bastion/maj-systeme.sh")
	jamais("maj", maj, "/opt/bastion/bastion")
	doit("timer", tmr, "OnCalendar=daily")
	doit("timer", tmr, "WantedBy=timers.target")
	if _, err := os.Stat("../../deploy/scripts/maj-systeme.sh"); err != nil {
		t.Errorf("script de comptage des mises à jour manquant : %v", err)
	}
}
