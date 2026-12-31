package portal

import (
	"strings"
	"testing"

	"github.com/vigilium-project/vigilium/internal/auth"
)

// La page Paramètres montre les réglages sans secret, le certificat lu avant de l'enregistrer, et ne relaie rien
// de la part d'une personne qui n'est pas administrateur complet.
func TestParametresCoffre(t *testing.T) {
	s := setup(t)
	admin, simple := s.user(1, 6, auth.StageFull), s.user(2, 5, auth.StageFull)
	s.repond(200, map[string]any{"url": "https://coffre.exemple", "login": "bastion", "regle": true, "altere": true})
	w := s.do(admin, "GET", "/parametres", "")
	for _, x := range []string{"Coffre TeamPass", `value="https://coffre.exemple"`, "modifiés hors du bastion", "Lancer l'essai"} {
		if !strings.Contains(w.Body.String(), x) {
			t.Errorf("absent de la page : %s", x)
		}
	}
	recus := s.repond(200, map[string]any{"empreinte": "ab:cd", "expire": 1900000000, "url": "https://coffre.exemple", "reseaux": "192.0.2.0/24"})
	w = s.do(admin, "POST", "/parametres/coffre", "do=inspecter&url=https://coffre.exemple&login=bastion&motdepasse=tres-secret&cle=ma-cle")
	if b := w.Body.String(); w.Code != 200 || !strings.Contains(b, `value="ab:cd"`) || !strings.Contains(b, "Comparez cette empreinte") || strings.Contains(b, "tres-secret") || strings.Contains(b, "ma-cle") {
		t.Errorf("inspection : %d", w.Code)
	}
	if strings.Contains(strings.Join(*recus, ""), "secret") {
		t.Errorf("mot de passe envoyé pour une simple inspection : %v", *recus)
	}
	recus = s.repond(200, map[string]any{"ok": true})
	for _, u := range []string{"/parametres/coffre", "/parametres/coffre/tester"} {
		if w := s.do(simple, "POST", u, "url=x&code=123456"); w.Code != 403 || len(*recus) != 0 {
			t.Errorf("%s sans droit complet : %d %v", u, w.Code, *recus)
		}
	}
	s.do(admin, "POST", "/parametres/coffre", "actif=1&url=https://coffre.exemple&empreinte=ab&login=bastion&motdepasse=+m+&cle=k&code=123456")
	if msg := s.flash(admin); !strings.Contains(msg, "enregistrés") || !strings.Contains((*recus)[0], `"MotDePasse":" m "`) || !strings.Contains((*recus)[0], `"Actif":true`) {
		t.Errorf("enregistrement : %q %v", msg, *recus)
	}
	s.repond(422, map[string]any{"error": "TeamPass refuse cette fiche au compte du bastion"})
	s.do(admin, "POST", "/parametres/coffre/tester", "fiche=12")
	if msg := s.flash(admin); !strings.Contains(msg, "refuse cette fiche") {
		t.Errorf("cause de l'échec : %q", msg)
	}
}

// Relier un équipement est réservé à un administrateur complet ; changer l'identifiant retire le lien.
func TestCibleCoffre(t *testing.T) {
	s := setup(t)
	admin, simple := s.user(1, 6, auth.StageFull), s.user(2, 5, auth.StageFull)
	s.exec(`INSERT INTO machines(id,name,host,port,auth,allow_weak,kind,scheme) VALUES(1,'srv','192.0.2.9',22,'none',0,'ssh','https'),(2,'poste','192.0.2.10',5900,'vnc',0,'vnc','https')`)
	s.exec(`UPDATE coffre SET actif=1`)
	recus := s.repond(200, map[string]any{"ok": true})
	if b := s.do(admin, "GET", "/targets/1", "").Body.String(); !strings.Contains(b, "Relier à cette fiche") {
		t.Error("formulaire absent pour l'administrateur complet")
	}
	if b := s.do(simple, "GET", "/targets/1", "").Body.String(); strings.Contains(b, "Relier à cette fiche") {
		t.Error("formulaire montré sans droit complet")
	}
	s.do(simple, "POST", "/targets/1", "do=coffre&fiche=12&code=123456")
	s.do(admin, "POST", "/targets/1", "do=coffre&fiche=12&code=123456") // SSH sans identifiant enregistré
	s.do(admin, "POST", "/targets/2", "do=coffre&fiche=0&code=123456")
	if len(*recus) != 0 {
		t.Fatalf("demande relayée à tort : %v", *recus)
	}
	s.do(admin, "POST", "/targets/2", "do=coffre&fiche=12&code=123456") // VNC à mot de passe seul : compte créé
	if len(*recus) != 1 || !strings.Contains((*recus)[0], `/coffre/lier`) || !strings.Contains((*recus)[0], `"Fiche":12`) {
		t.Fatalf("lien : %v", *recus)
	}
	var n int
	if s.d.QueryRow(`SELECT count(*) FROM machines m JOIN accounts a ON a.id=m.account_id WHERE m.id=2 AND a.networks='192.0.2.10/32'`).Scan(&n); n != 1 {
		t.Error("compte non créé pour l'équipement")
	}
	s.exec(`INSERT INTO accounts(id,name,username,networks,coffre_fiche,coffre_sceau) VALUES(50,'srv','svc','192.0.2.9/32',12,x'00')`)
	s.exec(`UPDATE machines SET account_id=50 WHERE id=1`)
	if b := s.do(admin, "GET", "/targets/1", "").Body.String(); !strings.Contains(b, "fiche TeamPass n° 12") || !strings.Contains(b, "Retirer le lien") || strings.Contains(b, "Faire tourner") {
		t.Error("lien mal affiché")
	}
	s.do(admin, "POST", "/targets/1", "do=coffre&sens=retirer&fiche=12&code=123456")
	if l := (*recus)[len(*recus)-1]; !strings.Contains(l, `"Fiche":0`) {
		t.Errorf("retrait : %s", l)
	}
	s.do(admin, "POST", "/targets/1", "do=creds&acc_user=root")
	if s.d.QueryRow(`SELECT count(*) FROM accounts WHERE id=50 AND username='root' AND coffre_fiche=0 AND coffre_sceau IS NULL`).Scan(&n); n != 1 {
		t.Error("le lien suit un autre identifiant")
	}
}
