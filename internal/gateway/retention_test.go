package gateway

import (
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func ecrireRec(t *testing.T, dir, nom string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, nom), []byte("enregistrement"), 0o600); err != nil {
		t.Fatal(err)
	}
}

// La purge efface les enregistrements des sessions terminées au-delà de la conservation,
// mais jamais une session gelée, en cours, ou récente. L'audit garde une trace.
func TestPurgeEnregistrements(t *testing.T) {
	e := setup(t)
	e.g.KeepDays = 30
	dir := e.g.RecDir
	for _, n := range []string{"vieux.rec", "gele.rec", "encours.rec", "recent.rec"} {
		ecrireRec(t, dir, n)
	}
	vieux := time.Now().AddDate(0, 0, -40).Unix()
	recent := time.Now().AddDate(0, 0, -5).Unix()
	ins := `INSERT INTO vnc_sessions(id,user_name,machine_name,account_name,grant_name,ip,features,reason,started,ended,recording,hold) VALUES(?,'alex','m','a','g','10.0.0.1',0,'',0,?,?,?)`
	e.exec(ins, 10, vieux, "vieux.rec", 0)                                                                                                                                                                     // terminé, vieux, non gelé → purgé
	e.exec(ins, 11, vieux, "gele.rec", 1)                                                                                                                                                                      // gelé → gardé
	e.exec(`INSERT INTO vnc_sessions(id,user_name,machine_name,account_name,grant_name,ip,features,reason,started,ended,recording,hold) VALUES(12,'alex','m','a','g','10.0.0.1',0,'',0,NULL,'encours.rec',0)`) // en cours → gardé
	e.exec(ins, 13, recent, "recent.rec", 0)                                                                                                                                                                   // récent → gardé

	// Une date de fin écrite dans la base par un autre que la passerelle : le fichier, lui, est récent.
	ecrireRec(t, dir, "fausse-date.rec")
	e.exec(ins, 14, vieux, "fausse-date.rec", 0)
	for _, n := range []string{"vieux.rec", "gele.rec", "encours.rec"} {
		if err := os.Chtimes(filepath.Join(dir, n), time.Time{}, time.Unix(vieux, 0)); err != nil {
			t.Fatal(err)
		}
	}

	e.g.purgeOnce(context.Background())

	if _, err := os.Stat(filepath.Join(dir, "vieux.rec")); !os.IsNotExist(err) {
		t.Error("l'enregistrement vieux et non gelé n'a pas été supprimé")
	}
	for _, n := range []string{"gele.rec", "encours.rec", "recent.rec", "fausse-date.rec"} {
		if _, err := os.Stat(filepath.Join(dir, n)); err != nil {
			t.Errorf("%s a été supprimé à tort", n)
		}
	}
	var rec string
	e.d.QueryRow(`SELECT recording FROM vnc_sessions WHERE id=10`).Scan(&rec)
	if rec != "" {
		t.Errorf("recording de la session purgée non vidé : %q", rec)
	}
	var n int
	e.d.QueryRow(`SELECT count(*) FROM audit WHERE event='enregistrement.supprime'`).Scan(&n)
	if n != 1 {
		t.Errorf("%d trace(s) d'audit de suppression, attendu 1", n)
	}
	e.d.QueryRow(`SELECT recording FROM vnc_sessions WHERE id=11`).Scan(&rec)
	if rec != "gele.rec" {
		t.Errorf("recording de la session gelée modifié : %q", rec)
	}
}

// KeepDays = 0 conserve tout, même très ancien.
func TestPurgeDesactivee(t *testing.T) {
	e := setup(t)
	e.g.KeepDays = 0
	ecrireRec(t, e.g.RecDir, "vieux.rec")
	e.exec(`INSERT INTO vnc_sessions(id,user_name,machine_name,account_name,grant_name,ip,features,reason,started,ended,recording,hold) VALUES(10,'alex','m','a','g','10.0.0.1',0,'',0,?,'vieux.rec',0)`, time.Now().AddDate(0, 0, -400).Unix())
	e.g.purgeOnce(context.Background())
	if _, err := os.Stat(filepath.Join(e.g.RecDir, "vieux.rec")); err != nil {
		t.Error("purge désactivée mais l'enregistrement a été supprimé")
	}
}

// /stockage renvoie la taille et le nombre d'enregistrements, pour un droit suffisant.
func TestStockage(t *testing.T) {
	e := setup(t)
	e.g.KeepDays = 30
	e.exec(`INSERT INTO user_roles VALUES(1,4)`) // Auditeur : droit « recordings »
	ecrireRec(t, e.g.RecDir, "a.rec")
	ecrireRec(t, e.g.RecDir, "b.rec")
	req, _ := http.NewRequest("POST", e.srv.URL+"/stockage", nil)
	req.AddCookie(&http.Cookie{Name: Cookie, Value: e.tok})
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("code %d", resp.StatusCode)
	}
	b, _ := io.ReadAll(resp.Body)
	body := string(b)
	for _, want := range []string{`"nombre":2`, `"jours":30`} {
		if !strings.Contains(body, want) {
			t.Errorf("réponse /stockage sans %s : %s", want, body)
		}
	}
	if strings.Contains(body, `"octets":0`) {
		t.Errorf("octets nul alors que deux fichiers existent : %s", body)
	}
}

// Sans droit « enregistrements » ni « sessions », /stockage est refusé.
func TestStockageRefuse(t *testing.T) {
	e := setup(t)
	req, _ := http.NewRequest("POST", e.srv.URL+"/stockage", nil)
	req.AddCookie(&http.Cookie{Name: Cookie, Value: e.tok})
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatalf("code %d, attendu 403", resp.StatusCode)
	}
}
