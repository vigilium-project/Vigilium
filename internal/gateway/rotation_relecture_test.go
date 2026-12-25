package gateway

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
)

// Reproductions de la relecture : chaque test décrit le comportement ATTENDU et échoue sur 0e005fb.

// Le portail coupe l'appel au bout de 15 s (http.Client.Timeout) et le contexte de la requête est
// alors annulé. Si la cible a déjà changé son mot de passe, le nouveau ne doit pas être perdu.
func TestRotationClientParti(t *testing.T) {
	e, cm, secret := prepRotation(t, "127.0.0.0/8")
	code, _ := totp.GenerateCode(secret, time.Now())
	ctx, cancel := context.WithCancel(context.Background())
	go func() { // l'appelant part dès que la cible a pris le nouveau mot de passe
		for cm.courant() == "ancien" {
			time.Sleep(50 * time.Microsecond)
		}
		cancel()
	}()
	req, _ := http.NewRequestWithContext(ctx, "POST", e.srv.URL+"/account/rotate",
		strings.NewReader(`{"Machine":1,"Code":"`+code+`","Motif":"x"}`))
	req.Header.Set("Cookie", Cookie+"="+e.tok)
	req.Header.Set("X-Bastion-Client", "10.0.0.1")
	if r, err := http.DefaultClient.Do(req); err == nil {
		r.Body.Close()
	}
	time.Sleep(2 * time.Second) // laisse la passerelle finir
	if got := e.coffre(1, "svc", "127.0.0.0/8"); got != cm.courant() {
		t.Fatalf("cible verrouillée : le coffre garde %q, la cible attend un mot de passe que personne n'a", got)
	}
}

// Un compte peut être relié à plusieurs cibles (la migration 12 reprend les anciens comptes partagés).
// Tourner sur une seule rend le coffre faux pour les autres.
func TestRotationComptePartage(t *testing.T) {
	e, cm, secret := prepRotation(t, "127.0.0.0/8")
	e.exec(`INSERT INTO machines(id,name,host,port,auth,kind,account_id) VALUES(99,'srv-partage','127.0.0.1',22,'vnc','ssh',1)`)
	code, _ := totp.GenerateCode(secret, time.Now())
	st, out := e.postRotate(`{"Machine":1,"Code":"` + code + `","Motif":"x"}`)
	if out["ok"] == true || cm.courant() != "ancien" {
		t.Fatalf("rotation acceptée (%d) alors que le compte sert aussi à une autre cible", st)
	}
}

// Le motif est exigé : il doit se retrouver dans le journal d'audit.
func TestRotationMotifJournalise(t *testing.T) {
	e, _, secret := prepRotation(t, "127.0.0.0/8")
	code, _ := totp.GenerateCode(secret, time.Now())
	e.postRotate(`{"Machine":1,"Code":"` + code + `","Motif":"motif-temoin"}`)
	var n int
	e.d.QueryRow(`SELECT count(*) FROM audit WHERE detail LIKE '%motif-temoin%'`).Scan(&n)
	if n == 0 {
		t.Fatal("motif absent du journal")
	}
}
