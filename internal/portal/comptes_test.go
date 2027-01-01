package portal

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/vigilium-project/vigilium/internal/auth"
)

// passerelleFactice répond à la place de la passerelle et rend les demandes reçues.
func (s *site) passerelleFactice(rep func(chemin, corps string) (int, any)) *[]string {
	var vues []string
	s.p.gw = &http.Client{Transport: fausse(func(r *http.Request) (*http.Response, error) {
		b, _ := io.ReadAll(r.Body)
		vues = append(vues, r.URL.Path+" "+string(b))
		w := httptest.NewRecorder()
		code, v := rep(r.URL.Path, string(b))
		reply(w, code, v)
		return w.Result(), nil
	})}
	return &vues
}

// Un compte aux deux facteurs, sans TOTP inscrit, ne voit pas de QR code avant d'avoir donné le code e-mail.
func TestInscriptionTOTPApresCodeEmail(t *testing.T) {
	s := setup(t)
	tok := s.user(1, 5, auth.StageMFA)
	s.exec(`UPDATE users SET totp_ok=0,mfa_kind='both',email='u@test' WHERE id=1`)
	s.passerelleFactice(func(chemin, corps string) (int, any) {
		switch {
		case chemin == "/email-code/send":
			return 200, map[string]bool{"ok": true}
		case strings.Contains(corps, `"Code":"123456"`):
			return 200, map[string]string{"uri": "otpauth://totp/Bastion:u1?secret=ABCDEFGHIJKLMNOP&issuer=Bastion", "secret": "ABCDEFGHIJKLMNOP"}
		case strings.Contains(corps, `"Code":""`):
			return 428, map[string]string{"error": "code exigé"}
		}
		return 401, map[string]string{"error": "code refusé"}
	})
	w := s.do(tok, "GET", "/totp", "")
	if b := w.Body.String(); w.Code != 200 || strings.Contains(b, "ABCDEFGHIJKLMNOP") || !strings.Contains(b, `action="/totp/inscrire"`) {
		t.Fatalf("première page : %d %s", w.Code, b)
	}
	if b := s.do(tok, "POST", "/mfa/email/send", "inscrire=1").Body.String(); !strings.Contains(b, `action="/totp/inscrire"`) || !strings.Contains(b, "Code envoyé") {
		t.Fatalf("après l'envoi, la page doit rester celle de l'inscription : %s", b)
	}
	if w := s.do(tok, "POST", "/totp/inscrire", "code=000000"); w.Code != 401 || strings.Contains(w.Body.String(), "ABCDEFGHIJKLMNOP") {
		t.Fatalf("mauvais code : %d", w.Code)
	}
	if n := s.nombre(`SELECT count(*) FROM audit WHERE event='connexion.refusee'`); n != 1 {
		t.Fatalf("refus au journal : %d", n)
	}
	if w := s.do(tok, "POST", "/totp/inscrire", "code=123456"); w.Code != 200 || !strings.Contains(w.Body.String(), "ABCDEFGHIJKLMNOP") {
		t.Fatalf("bon code : %d", w.Code)
	}
	// Un compte déjà inscrit, ou à TOTP seul, n'a rien à faire ici.
	s.exec(`UPDATE users SET mfa_kind='totp' WHERE id=1`)
	if w := s.do(tok, "POST", "/totp/inscrire", "code=123456"); w.Code != 303 {
		t.Fatalf("compte à TOTP seul : %d", w.Code)
	}
}

// Des essais venus d'ailleurs bloquent les adresses inconnues, pas celle d'où la personne se connecte.
func TestBlocageCompteAdresseConnue(t *testing.T) {
	s := setup(t)
	s.user(1, 5, auth.StageFull)
	h, err := auth.HashPassword(t.Context(), "Correct-Cheval-7")
	if err != nil {
		t.Fatal(err)
	}
	s.exec(`UPDATE users SET pw_hash=? WHERE id=1`, h)
	entrer := func(ip, mdp string) int {
		r := httptest.NewRequest("POST", "https://bastion.test/login", strings.NewReader("name=u1&password="+mdp))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", "https://bastion.test")
		r.RemoteAddr = ip + ":1"
		w := httptest.NewRecorder()
		s.h.ServeHTTP(w, r)
		return w.Code
	}
	if c := entrer("10.0.0.1", "Correct-Cheval-7"); c != 303 {
		t.Fatalf("connexion : %d", c)
	}
	s.exec(`INSERT OR REPLACE INTO throttle VALUES('user|u1',60,unixepoch()+3600,unixepoch())`)
	if c := entrer("10.0.0.2", "Correct-Cheval-7"); c != 429 {
		t.Errorf("adresse inconnue : %d, attendu 429", c)
	}
	if c := entrer("10.0.0.1", "Correct-Cheval-7"); c != 303 {
		t.Errorf("adresse connue : %d, attendu 303", c)
	}
	for range 6 {
		entrer("10.0.0.1", "faux")
	}
	if c := entrer("10.0.0.1", "Correct-Cheval-7"); c != 429 {
		t.Errorf("les essais d'une adresse connue ne sont plus limités : %d", c)
	}
	s.exec(`UPDATE throttle SET last=unixepoch()-2*86400`)
	auth.Purge(t.Context(), s.d)
	if n := s.nombre(`SELECT count(*) FROM throttle`); n != 1 {
		t.Errorf("%d compteur(s) après deux jours, attendu la seule adresse connue", n)
	}
	s.exec(`UPDATE throttle SET last=unixepoch()-31*86400`)
	auth.Purge(t.Context(), s.d)
	if n := s.nombre(`SELECT count(*) FROM throttle`); n != 0 {
		t.Errorf("adresse connue gardée au-delà de trente jours")
	}
}

// Changer les facteurs déconnecte le compte et efface le facteur retiré ; ne rien changer ne fait rien.
func TestChangerFacteurs(t *testing.T) {
	s := setup(t)
	s.passerelleFactice(func(string, string) (int, any) { return 200, map[string]bool{"ok": true} })
	adm := s.user(1, 6, auth.StageFull)
	s.user(2, 5, auth.StageFull)
	s.exec(`UPDATE users SET totp_enc=x'01',email='a@test',mfa_kind='both' WHERE id=2`)
	s.exec(`INSERT INTO webauthn_creds(user_id,cred_id,cred_json,created) VALUES(2,x'01',x'01',0)`)
	sessions := func() int { return s.nombre(`SELECT count(*) FROM web_sessions WHERE user_id=2`) }
	poser := func(form string) {
		if w := s.do(adm, "POST", "/users/2", "do=facteur&"+form); w.Code != 303 {
			t.Fatalf("%s : %d %s", form, w.Code, s.flash(adm))
		}
	}
	poser("email=a@test&mfa_kind=both")
	if sessions() != 1 {
		t.Error("déconnecté sans changement")
	}
	poser("email=b@test&mfa_kind=both")
	if sessions() != 0 || s.nombre(`SELECT totp_ok FROM users WHERE id=2`) != 1 {
		t.Error("nouvelle adresse : déconnexion attendue, TOTP conservé")
	}
	poser("email=b@test&mfa_kind=email")
	if s.nombre(`SELECT totp_ok+(totp_enc IS NOT NULL)+(SELECT count(*) FROM webauthn_creds) FROM users WHERE id=2`) != 0 {
		t.Error("facteur retiré encore utilisable")
	}
}

// L'ancien mot de passe local ne revit pas quand un compte d'annuaire redevient local.
func TestRetourLocalMotDePasse(t *testing.T) {
	s := setup(t)
	s.exec(`INSERT INTO users(id,name,display,pw_hash,totp_ok,must_change,created) VALUES(9,'u9','U','ancien',1,0,0)`)
	tx, err := s.d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if err := changerSource(t.Context(), tx, 9, "ad", ""); err != nil {
		t.Fatal(err)
	}
	if err := changerSource(t.Context(), tx, 9, "local", "provisoire"); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if n := s.nombre(`SELECT count(*) FROM users WHERE id=9 AND pw_hash='provisoire' AND must_change=1 AND pw_expires>unixepoch()`); n != 1 {
		t.Error("mot de passe provisoire attendu")
	}
}

// Personne ne se donne un groupe ; changer son nom affiché reste possible.
func TestSesPropresGroupes(t *testing.T) {
	s := setup(t)
	adm := s.user(1, 1, auth.StageFull)
	s.exec(`INSERT INTO ugroups VALUES(1,'a'),(2,'b')`)
	s.exec(`INSERT INTO ugroup_members VALUES(1,1)`)
	for form, veut := range map[string]string{"group=1&group=2": "Ada", "group=2": "Ada", "": "Ada"} {
		s.do(adm, "POST", "/users/1", "do=profile&display=Autre&"+form)
		if msg := s.flash(adm); !strings.Contains(msg, "propres groupes") {
			t.Errorf("%q accepté (%s) : %q", form, veut, msg)
		}
	}
	s.do(adm, "POST", "/users/1", "do=profile&display=Ada&group=1")
	if n := s.nombre(`SELECT count(*) FROM users WHERE id=1 AND display='Ada'`); n != 1 || s.nombre(`SELECT count(*) FROM ugroup_members`) != 1 {
		t.Error("nom affiché non enregistré, ou groupes changés")
	}
}

// Un équipement relié à des identifiants garde son type : le web servait de détour pour changer l'adresse.
func TestTypeEquipementRelie(t *testing.T) {
	s := setup(t)
	adm := s.user(1, 1, auth.StageFull)
	s.exec(`INSERT INTO accounts(id,name,networks) VALUES(1,'c','10.0.0.0/24')`)
	s.exec(`INSERT INTO machines(id,name,host,port,auth,kind,account_id) VALUES(1,'poste','10.0.0.5',5900,'vnc','vnc',1)`)
	s.do(adm, "POST", "/targets/1", "name=poste&kind=web&host=10.0.0.5&port=443&scheme=https")
	if msg := s.flash(adm); !strings.Contains(msg, "Le type d'un équipement") || s.nombre(`SELECT count(*) FROM machines WHERE kind='vnc'`) != 1 {
		t.Errorf("type changé : %q", msg)
	}
	s.do(adm, "POST", "/targets/1", "name=renomme&kind=vnc&host=10.0.0.5&port=5900&auth=vnc")
	if s.nombre(`SELECT count(*) FROM machines WHERE name='renomme'`) != 1 {
		t.Errorf("même type : %q", s.flash(adm))
	}
}

// Enregistrer un rôle garde son droit sur les identifiants des équipements, et le montre.
func TestRoleGardeIdentifiants(t *testing.T) {
	s := setup(t)
	adm := s.user(1, 6, auth.StageFull)
	if b := s.do(adm, "GET", "/roles", "").Body.String(); !strings.Contains(b, `name="p-accounts"`) {
		t.Fatal("droit absent de la page")
	}
	s.exec(`INSERT INTO roles(id,name) VALUES(20,'r')`)
	s.do(adm, "POST", "/roles", "id=20&p-targets=2&p-accounts=2")
	if n := s.nombre(`SELECT count(*) FROM role_perms WHERE role_id=20 AND perm='accounts' AND level=2`); n != 1 {
		t.Errorf("droit perdu à l'enregistrement : %q", s.flash(adm))
	}
}

// Le numéro d'un équipement supprimé n'est jamais redonné.
func TestNumeroEquipement(t *testing.T) {
	s := setup(t)
	adm := s.user(1, 1, auth.StageFull)
	creer := func(nom string) (id int) {
		s.do(adm, "POST", "/targets", "do=machine&kind=web&scheme=https&host=10.0.0.5&port=443&name="+nom)
		if err := s.d.QueryRow(`SELECT id FROM machines WHERE name=?`, nom).Scan(&id); err != nil {
			t.Fatalf("%s : %v %q", nom, err, s.flash(adm))
		}
		return id
	}
	a := creer("un")
	s.do(adm, "POST", fmt.Sprintf("/targets/%d", a), "do=delete")
	if b := creer("deux"); b == a {
		t.Errorf("numéro %d redonné", b)
	}
}
