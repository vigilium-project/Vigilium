package gateway

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vigilium-project/vigilium/internal/access"
)

func TestStockageDetail(t *testing.T) {
	e := setup(t)
	e.exec(`INSERT INTO user_roles VALUES(1,4)`)
	ins := `INSERT INTO vnc_sessions(id,user_name,machine_name,account_name,grant_name,ip,features,reason,started,ended,recording) VALUES(?,'alex','m','a','g','10.0.0.1',0,'',0,?,?)`
	ecrireRec(t, e.g.RecDir, "vnc-1.rec")
	e.exec(ins, 1, 5, "vnc-1.rec")
	e.exec(ins, 2, 5, "vnc-2.rec") // disparu
	e.exec(ins, 3, 5, "")          // jamais enregistrée, ou purgée
	e.exec(ins, 4, nil, "vnc-4.rec")
	demande := func(in any) map[string]any {
		t.Helper()
		n, out := e.g.demander(t, e.tok, "/stockage", in)
		if n != 200 {
			t.Fatalf("%d %v", n, out)
		}
		return out
	}
	out := demande(map[string]any{"Sessions": []int{1, 2, 3, 999}})
	if out["manquants"] != 1.0 || out["sessions_manquantes"].([]any)[0] != 2.0 {
		t.Errorf("manquants : %v %v", out["manquants"], out["sessions_manquantes"])
	}
	if m := out["tailles"].(map[string]any); len(m) != 1 || m["1"] != float64(len("enregistrement")) {
		t.Errorf("tailles : %v", m)
	}
	libres, total := out["libres"].(float64), out["total"].(float64)
	if total <= 0 || libres < 0 || libres > total {
		t.Errorf("espace : %v libres sur %v", libres, total)
	}
	if b, _ := json.Marshal(out); strings.Contains(string(b), e.g.RecDir) || strings.Contains(string(b), ".rec") {
		t.Errorf("la réponse ne doit porter ni chemin ni nom de fichier : %s", b)
	}
	// Le relevé vaut trente secondes, sa date est donnée, et il est refait ensuite.
	ecrireRec(t, e.g.RecDir, "vnc-2.rec")
	if out := demande(map[string]any{}); out["manquants"] != 1.0 || out["nombre"] != 1.0 {
		t.Errorf("le relevé devait être gardé : %v", out)
	}
	e.g.releve.quand = time.Now().Add(-releveVie)
	if out := demande(map[string]any{}); out["manquants"] != 0.0 || out["nombre"] != 2.0 {
		t.Errorf("le relevé devait être refait : %v", out)
	}
	// Une purge ne laisse pas d'enregistrement « manquant ».
	if err := e.g.effacerEnregistrement(context.Background(), 1, "vnc-1.rec", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	e.g.releve = nil
	if out := demande(map[string]any{}); out["manquants"] != 0.0 {
		t.Errorf("purge vue comme une perte : %v", out)
	}
	if n, _ := e.g.demander(t, e.tok, "/stockage", map[string]any{"Sessions": make([]int, maxTailles+1)}); n != 400 {
		t.Errorf("trop de sessions demandées : %d, attendu 400", n)
	}
}

// Un nom de fichier fabriqué dans la base, que le portail peut écrire, ne fait pas lire hors du dossier.
func TestTaillesHorsDossier(t *testing.T) {
	e := setup(t)
	dehors := filepath.Join(filepath.Dir(e.g.RecDir), "secret")
	if err := os.WriteFile(dehors, []byte("abc"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(dehors, filepath.Join(e.g.RecDir, "lien.rec")); err != nil {
		t.Fatal(err)
	}
	ins := `INSERT INTO vnc_sessions(id,user_name,machine_name,account_name,grant_name,ip,features,reason,started,ended,recording) VALUES(?,'alex','m','a','g','10.0.0.1',0,'',0,5,?)`
	e.exec(ins, 1, "../secret")
	e.exec(ins, 2, "lien.rec")
	e.exec(ins, 3, "..")
	if m, err := e.g.tailles(context.Background(), []int64{1, 2, 3}); err != nil || len(m) != 0 {
		t.Errorf("%v %v", m, err)
	}
}

// La passerelle inscrit le protocole de chaque session qu'elle ouvre.
func TestProtocoleInscrit(t *testing.T) {
	verifier := func(t *testing.T, e *env, voulu string) {
		t.Helper()
		var p string
		if err := e.d.QueryRow(`SELECT protocole FROM vnc_sessions ORDER BY id DESC LIMIT 1`).Scan(&p); err != nil || p != voulu {
			t.Errorf("protocole %q (%v), attendu %q", p, err, voulu)
		}
	}
	t.Run("vnc", func(t *testing.T) {
		e := setup(t)
		c, _ := e.open(e.ticket(1, nil))
		defer c.Close()
		verifier(t, e, "vnc")
	})
	t.Run("ssh", func(t *testing.T) {
		e := setup(t)
		e.cibleSSH(sshEchoServeur(t, "svc", "mdp"), "svc", "mdp", "127.0.0.0/8", access.SSHShell|access.Input)
		e.terminalSSH()
		verifier(t, e, "ssh")
	})
	t.Run("web", func(t *testing.T) {
		e := setup(t)
		ouvrir := e.equipement(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) })
		e.web(ouvrir(e.tok), "/")
		verifier(t, e, "web")
	})
}
