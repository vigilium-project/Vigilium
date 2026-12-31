package gateway

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/vigilium-project/vigilium/internal/access"
)

// terminalSSH ouvre un terminal, envoie une ligne et rend tout ce qui s'est affiché jusqu'à son écho.
func (e *env) terminalSSH() string {
	e.t.Helper()
	ws, _, err := e.dialSSH(e.ticket(1, nil))
	if err != nil {
		e.t.Fatal(err)
	}
	c := websocket.NetConn(context.Background(), ws, websocket.MessageBinary)
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	c.Write([]byte("bonjour\n"))
	var vu strings.Builder
	for b := make([]byte, 256); !strings.HasSuffix(vu.String(), "bonjour\n"); {
		n, err := c.Read(b)
		if err != nil {
			e.t.Fatalf("terminal : %v (affiché : %q)", err, vu.String())
		}
		vu.Write(b[:n])
	}
	return vu.String()
}

// attendre laisse cinq secondes au compte demandé : la fin d'une session s'inscrit un instant après.
func (e *env) attendre(t *testing.T, q string, attendu int) {
	t.Helper()
	n := e.g.compte(t, q)
	for fin := time.Now().Add(5 * time.Second); n != attendu && time.Now().Before(fin); n = e.g.compte(t, q) {
		time.Sleep(10 * time.Millisecond)
	}
	if n != attendu {
		t.Errorf("%s : %d, attendu %d", q, n, attendu)
	}
}

// Une clé jamais validée ne bloque pas : elle se voit et s'inscrit au journal. Validée par une personne qui
// l'a comparée, elle ne se signale plus. Une autre clé est refusée, jusqu'à son remplacement explicite.
func TestCleSSHValidation(t *testing.T) {
	const signalee = `SELECT count(*) FROM audit WHERE event='ssh.cle_non_validee'`
	e := setup(t)
	e.exec(`INSERT INTO role_perms VALUES(5,'targets',2)`)
	code := e.g.totpEssai(t)
	e.cibleSSH(sshEchoServeur(t, "svc", "mdp"), "svc", "mdp", "127.0.0.0/8", access.SSHShell|access.Input)
	e.exec(`UPDATE machines SET account_id=1 WHERE id=1`)
	lire := func() map[string]any {
		t.Helper()
		n, out := e.g.demander(t, e.tok, "/cible/cle-ssh", map[string]any{"Machine": 1})
		if n != 200 {
			t.Fatalf("inspection : %d %v", n, out)
		}
		return out
	}
	valider := func(attendu int, empreinte any, code string) {
		t.Helper()
		if n, out := e.g.demander(t, e.tok, "/cible/cle-ssh/valider", map[string]any{"Machine": 1, "Empreinte": empreinte, "Motif": "comparée", "Code": code}); n != attendu {
			t.Fatalf("validation : %d %v, attendu %d", n, out, attendu)
		}
	}

	if out := lire(); out["etat"] != "aucune" || out["identique"] != false {
		t.Fatalf("avant toute connexion : %v", out)
	}
	e.attendre(t, `SELECT count(*) FROM ssh_host_keys`, 0) // inspecter ne retient rien
	if vu := e.terminalSSH(); !strings.Contains(vu, "personne n'a encore validé") || !strings.Contains(vu, "SHA256:") {
		t.Fatalf("avertissement absent : %q", vu)
	}
	e.attendre(t, signalee, 1)

	cle := lire()
	if cle["etat"] != "jamais" || cle["identique"] != true {
		t.Fatalf("clé retenue : %v", cle)
	}
	valider(409, "SHA256:autre", code(0))
	valider(401, cle["presentee"], "000000")
	if vu := e.terminalSSH(); !strings.Contains(vu, "Attention") {
		t.Fatal("clé tenue pour validée après un refus")
	}
	e.g.oublierCodes(t)
	valider(200, cle["presentee"], code(0))
	if vu := e.terminalSSH(); vu != "bonjour\n" {
		t.Fatalf("clé validée : %q", vu)
	}
	e.attendre(t, signalee, 2)
	e.attendre(t, `SELECT count(*) FROM audit WHERE event='cible.cle_ssh_validee'`, 1)

	// La cible change de clé (autre serveur au même endroit) : refus, puis remplacement voulu.
	e.exec(`UPDATE machine_ssh SET port=?`, sshEchoServeur(t, "svc", "mdp"))
	e.refusedSSH(e.ticket(1, nil), "clé SSH différente")
	nouvelle := lire()
	if nouvelle["identique"] != false || nouvelle["retenue"] != cle["presentee"] {
		t.Fatalf("comparaison : %v", nouvelle)
	}
	e.g.oublierCodes(t)
	valider(200, nouvelle["presentee"], code(0))
	if vu := e.terminalSSH(); vu != "bonjour\n" {
		t.Fatalf("après remplacement : %q", vu)
	}
	e.attendre(t, `SELECT count(*) FROM audit WHERE event='cible.cle_ssh_remplacee'`, 1)

	// Une validation écrite ou changée en base, sans la passerelle, fait refuser la connexion.
	for _, q := range []string{`UPDATE ssh_host_keys SET valide_par='quelqu''un'`, `UPDATE ssh_host_keys SET sceau=NULL`} {
		if _, err := e.d.Exec(q); err != nil {
			t.Fatal(err)
		}
		e.refusedSSH(e.ticket(1, nil), "altérée")
	}
	if out := lire(); out["etat"] != "alteree" {
		t.Errorf("état : %v", out)
	}
	// Elle reste bornée aux réseaux du compte, et au droit d'éditer les cibles.
	e.exec(`UPDATE accounts SET networks='10.9.0.0/24'`)
	if n, out := e.g.demander(t, e.tok, "/cible/cle-ssh", map[string]any{"Machine": 1}); n != 409 || !strings.Contains(out["error"].(string), "interdite") {
		t.Errorf("hors des réseaux : %d %v", n, out)
	}
	e.exec(`UPDATE role_perms SET level=1 WHERE perm='targets'`)
	for _, chemin := range []string{"/cible/cle-ssh", "/cible/cle-ssh/valider"} {
		if n, _ := e.g.demander(t, e.tok, chemin, map[string]any{"Machine": 1}); n != 403 {
			t.Errorf("%s en lecture seule : %d", chemin, n)
		}
	}
}
