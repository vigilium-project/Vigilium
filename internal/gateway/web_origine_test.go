package gateway

import (
	"net/http"
	"strings"
	"testing"

	"github.com/vigilium-project/vigilium/internal/auth"
)

func TestHoteConsole(t *testing.T) {
	for hote, attendu := range map[string]int64{
		"console.bastion.test": 0, "CONSOLE.bastion.test:443": 0, "c3.console.bastion.test": 3, "C12.Console.bastion.test:8443": 12,
		"c0.console.bastion.test": -1, "c03.console.bastion.test": -1, "c-3.console.bastion.test": -1, "c+3.console.bastion.test": -1,
		"3.console.bastion.test": -1, "x.console.bastion.test": -1, "c3.x.console.bastion.test": -1, "c3.bastion.test": -1,
		"bastion.test": -1, "": -1, "c99999999999999999999.console.bastion.test": -1,
	} {
		n, ok := HoteConsole(hote)
		if !ok {
			n = -1
		}
		if n != attendu {
			t.Errorf("%q : %d, attendu %d", hote, n, attendu)
		}
	}
}

// Un jeton ne vaut que sur l'adresse où il a été posé, et cette adresse que pour sa cible.
func TestWebJetonLieALAdresse(t *testing.T) {
	g, commun, session := consoleEssai(t, page)
	for _, j := range []string{"c1.propre", "c5.voisin"} { // les deux ouvrent la cible n° 1
		g.exec(t, `INSERT INTO web_tokens(hash,web_hash,machine_id,grant_id,started,expires,kill,reason,mfa,hote)
			SELECT ?,?,machine_id,grant_id,started,expires,0,reason,mfa,? FROM web_tokens LIMIT 1`, auth.Hash(j), session, j[:2]+".console.bastion.test")
	}
	for _, c := range []struct {
		hote, jeton string
		code        int
	}{
		{"console.bastion.test", commun, 200},
		{"c1.console.bastion.test", "c1.propre", 200},
		{"c5.console.bastion.test", "c1.propre", 403},
		{"c5.console.bastion.test", "c5.voisin", 403},
		{"c1.console.bastion.test", "c5.voisin", 403},
		{"c1.console.bastion.test", commun, 403},
		{"console.bastion.test", "c1.propre", 403},
		{"autre.bastion.test", commun, 403},
		{"x.console.bastion.test", commun, 403},
		{"bastion.test", "c1.propre", 403},
	} {
		if w := g.envoieWeb(c.jeton, "GET", "/web/", "Host", c.hote); w.Code != c.code {
			t.Errorf("%s sur %s : %d %s, attendu %d", c.jeton, c.hote, w.Code, w.Body, c.code)
		}
	}
}

// Les consoles sont du même site pour le navigateur : la page d'un équipement ne doit rien pouvoir
// demander à la console d'un autre.
func TestWebIsolationConsoles(t *testing.T) {
	recues := 0
	g, _, session := consoleEssai(t, func(http.ResponseWriter, *http.Request) { recues++ })
	const jeton, moi = "c1.propre", "c1.console.bastion.test"
	g.exec(t, `INSERT INTO web_tokens(hash,web_hash,machine_id,grant_id,started,expires,kill,reason,mfa,hote)
		SELECT ?,?,machine_id,grant_id,started,expires,0,reason,mfa,? FROM web_tokens`, auth.Hash(jeton), session, moi)
	for _, c := range []struct {
		nom, methode string
		entetes      []string
		permis       bool
	}{
		{"page demandée par la console", "GET", []string{"Sec-Fetch-Site", "same-origin"}, true},
		{"adresse saisie", "GET", []string{"Sec-Fetch-Site", "none"}, true},
		{"navigateur ancien", "GET", nil, true},
		{"image chez un voisin", "GET", []string{"Sec-Fetch-Site", "same-site", "Sec-Fetch-Dest", "image"}, false},
		{"cadre chez un voisin", "GET", []string{"Sec-Fetch-Site", "same-site", "Sec-Fetch-Mode", "navigate", "Sec-Fetch-Dest", "iframe"}, false},
		{"lien depuis un voisin", "GET", []string{"Sec-Fetch-Site", "same-site", "Sec-Fetch-Mode", "navigate", "Sec-Fetch-Dest", "document"}, false},
		{"autre site", "GET", []string{"Sec-Fetch-Site", "cross-site"}, false},
		{"valeur inconnue", "GET", []string{"Sec-Fetch-Site", "x"}, false},
		{"envoi de la console", "POST", []string{"Origin", "https://" + moi, "Sec-Fetch-Site", "same-origin"}, true},
		{"envoi sans Sec-Fetch-Site", "POST", []string{"Origin", "https://" + moi}, true},
		{"envoi d'un voisin", "POST", []string{"Origin", "https://c5.console.bastion.test"}, false},
		{"envoi de l'adresse commune", "PUT", []string{"Origin", "https://console.bastion.test"}, false},
		{"envoi du portail", "DELETE", []string{"Origin", "https://bastion.test"}, false},
		{"envoi sans origine", "POST", []string{"Origin", ""}, false},
		{"envoi d'origine masquée", "PATCH", []string{"Origin", "null"}, false},
		{"même nom, en clair", "POST", []string{"Origin", "http://" + moi}, false},
		{"même nom, autre port", "POST", []string{"Origin", "https://" + moi + ":8443"}, false},
		{"websocket d'un voisin", "GET", []string{"Origin", "https://c5.console.bastion.test", "Upgrade", "websocket", "Connection", "Upgrade"}, false},
		{"websocket sans origine", "GET", []string{"Origin", "", "Upgrade", "websocket", "Connection", "Upgrade"}, false},
	} {
		recues = 0
		w := g.envoieWeb(jeton, c.methode, "/web/x", append([]string{"Host", moi}, c.entetes...)...)
		if c.permis != (recues == 1) || c.permis != (w.Code == 200) {
			t.Errorf("%s : %d, %d requête(s) reçue(s) par l'équipement", c.nom, w.Code, recues)
		}
		if !c.permis && !strings.Contains(w.Body.String(), RaisonAutreSite.Texte()) {
			t.Errorf("%s : %s", c.nom, w.Body)
		}
	}
	// Un refus ne prolonge pas la console.
	g.exec(t, `UPDATE web_tokens SET last_seen=1`)
	g.envoieWeb(jeton, "POST", "/web/x", "Host", moi, "Origin", "null")
	if n := g.compte(t, `SELECT count(*) FROM web_tokens WHERE last_seen>1`); n != 0 {
		t.Error("requête refusée comptée comme activité")
	}
}

// Une page qui masque son adresse enverrait ses formulaires sans origine : ils seraient refusés.
func TestWebOrigineDesFormulaires(t *testing.T) {
	politique := ""
	g, jeton, _ := consoleEssai(t, func(w http.ResponseWriter, _ *http.Request) { w.Header().Set("Referrer-Policy", politique) })
	for p, attendu := range map[string]string{"no-referrer": "same-origin", "strict-origin": "strict-origin"} {
		politique = p
		if v := g.envoieWeb(jeton, "GET", "/web/").Header().Get("Referrer-Policy"); v != attendu {
			t.Errorf("%s : %q", p, v)
		}
	}
}
