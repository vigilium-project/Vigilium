package portal

import (
	"strings"
	"testing"

	"github.com/vigilium-project/vigilium/internal/auth"
)

// L'exception « anciens algorithmes SSH » se pose sur la fiche, se voit dans la liste et au journal, et la fiche
// montre l'échange obtenu. Un échange affaibli est signalé dans les alertes.
func TestFicheEchange(t *testing.T) {
	s := setup(t)
	adm := s.user(70, 1, auth.StageFull)
	s.exec(`INSERT INTO machines(id,name,host,port,auth,kind) VALUES(70,'SRV-70','10.0.0.70',22,'none','ssh')`)
	if w := s.do(adm, "POST", "/targets/70", "kind=ssh&name=SRV-70&host=10.0.0.70&port=22&ssh_anciens=1"); w.Code != 303 {
		t.Fatal(w.Code, w.Body)
	}
	var a, n int
	s.d.QueryRow(`SELECT ssh_anciens FROM machines WHERE id=70`).Scan(&a)
	s.d.QueryRow(`SELECT count(*) FROM audit WHERE event='cible.modifiee' AND detail LIKE '%anciens algorithmes SSH acceptés%'`).Scan(&n)
	if a != 1 || n != 1 {
		t.Fatalf("exception : %d, au journal : %d", a, n)
	}
	s.exec(`UPDATE machines SET echange='curve25519-sha256',echange_le=1 WHERE id=70`)
	if b := s.do(adm, "GET", "/targets/70", "").Body.String(); !strings.Contains(b, "curve25519-sha256 (classique") || !strings.Contains(b, `name="ssh_anciens" value="1" checked`) {
		t.Error("fiche : échange ou exception absents")
	}
	if b := s.do(adm, "GET", "/targets", "").Body.String(); !strings.Contains(b, "Anciens algorithmes") {
		t.Error("liste : exception non signalée")
	}
	// Décochée, ou type sans SSH : l'exception disparaît.
	s.do(adm, "POST", "/targets/70", "kind=ssh&name=SRV-70&host=10.0.0.70&port=22")
	if s.d.QueryRow(`SELECT ssh_anciens FROM machines WHERE id=70`).Scan(&a); a != 0 {
		t.Error("exception restée après l'avoir décochée")
	}
	s.exec(`INSERT INTO audit(id,ts,actor,ip,event,detail,prev,hash) VALUES(9001,unixepoch(),'alex','','cible.echange_affaibli','SRV-70 : curve25519-sha256, avant : mlkem768x25519-sha256','a','b')`)
	if b := s.do(adm, "GET", "/alertes", "").Body.String(); !strings.Contains(b, "Échange de clés affaibli") {
		t.Error("alerte absente")
	}
}
