package gateway

import (
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"

	"github.com/vigilium-project/vigilium/internal/courriel"
	"github.com/vigilium-project/vigilium/internal/vault"
)

// postJSON envoie un corps JSON à un handler de la passerelle et rend le code et la réponse.
func (e *env) postJSON(path, js string) (int, map[string]any) {
	e.t.Helper()
	req, err := http.NewRequest("POST", e.srv.URL+path, strings.NewReader(js))
	if err != nil {
		e.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Cookie", Cookie+"="+e.tok)
	req.Header.Set("X-Bastion-Client", "10.0.0.1")
	r, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer r.Body.Close()
	var out map[string]any
	json.NewDecoder(r.Body).Decode(&out)
	return r.StatusCode, out
}

// prepEmail active l'envoi e-mail avec un envoyeur simulé et donne une adresse à l'utilisateur 1.
func prepEmail(t *testing.T) (*env, *courriel.Memoire) {
	e := setup(t)
	mem := &courriel.Memoire{}
	e.g.fabriqueEnvoyeur = func(courriel.SMTP) courriel.Envoyeur { return mem }
	e.exec(`UPDATE smtp SET enabled=1,host='smtp.test',port=587,security='starttls',sender='bastion@test' WHERE id=1`)
	e.exec(`UPDATE users SET email='alex@test',mfa_kind='email' WHERE id=1`)
	return e, mem
}

func codeDe(t *testing.T, mem *courriel.Memoire) string {
	t.Helper()
	m, ok := mem.Dernier()
	if !ok {
		t.Fatal("aucun e-mail envoyé")
	}
	c := regexp.MustCompile(`\b\d{6}\b`).FindString(m.Corps)
	if c == "" {
		t.Fatalf("pas de code à 6 chiffres dans le corps : %q", m.Corps)
	}
	return c
}

func TestEmailCodeConnexion(t *testing.T) {
	t.Run("envoi puis vérification, à usage unique", func(t *testing.T) {
		e, mem := prepEmail(t)
		if st, out := e.postJSON("/email-code/send", `{"User":1}`); st != 200 || out["ok"] != true {
			t.Fatalf("envoi : %d %v", st, out)
		}
		if m, _ := mem.Dernier(); m.Dest != "alex@test" {
			t.Fatalf("destinataire %q, attendu alex@test", m.Dest)
		}
		code := codeDe(t, mem)
		if st, out := e.postJSON("/email-code/verify", `{"User":1,"Code":"`+code+`"}`); st != 200 || out["ok"] != true {
			t.Fatalf("vérification : %d %v", st, out)
		}
		// Le même code ne sert pas deux fois.
		if st, _ := e.postJSON("/email-code/verify", `{"User":1,"Code":"`+code+`"}`); st != 401 {
			t.Fatalf("rejeu du code : %d, attendu 401", st)
		}
		var n int
		e.d.QueryRow(`SELECT count(*) FROM audit WHERE event='connexion.code_envoye'`).Scan(&n)
		if n != 1 {
			t.Fatalf("envoi journalisé %d fois, attendu 1", n)
		}
	})

	t.Run("mauvais code : essais bornés puis invalidation", func(t *testing.T) {
		e, mem := prepEmail(t)
		e.postJSON("/email-code/send", `{"User":1}`)
		code := codeDe(t, mem)
		for i := 0; i < codeEssaisMax; i++ {
			if st, _ := e.postJSON("/email-code/verify", `{"User":1,"Code":"000000"}`); st != 401 {
				t.Fatalf("essai raté %d : %d, attendu 401", i, st)
			}
		}
		// Au-delà du plafond d'essais, même le bon code est refusé.
		if st, _ := e.postJSON("/email-code/verify", `{"User":1,"Code":"`+code+`"}`); st != 401 {
			t.Fatalf("bon code après épuisement : %d, attendu 401", st)
		}
	})

	t.Run("code expiré refusé", func(t *testing.T) {
		e, mem := prepEmail(t)
		e.postJSON("/email-code/send", `{"User":1}`)
		code := codeDe(t, mem)
		e.exec(`UPDATE email_codes SET expires=? WHERE user_id=1`, time.Now().Add(-time.Minute).Unix())
		if st, _ := e.postJSON("/email-code/verify", `{"User":1,"Code":"`+code+`"}`); st != 401 {
			t.Fatalf("code expiré : %d, attendu 401", st)
		}
	})

	t.Run("cadence : deux envois rapprochés refusés", func(t *testing.T) {
		e, _ := prepEmail(t)
		if st, _ := e.postJSON("/email-code/send", `{"User":1}`); st != 200 {
			t.Fatalf("premier envoi : %d", st)
		}
		if st, _ := e.postJSON("/email-code/send", `{"User":1}`); st != 429 {
			t.Fatalf("second envoi immédiat : %d, attendu 429", st)
		}
	})

	t.Run("plafond horaire", func(t *testing.T) {
		e, _ := prepEmail(t)
		// Fenêtre horaire déjà pleine, cadence respectée (dernier envoi il y a 2 min).
		e.exec(`INSERT INTO email_codes(user_id,code_hash,expires,tries,last_sent,win_start,win_count) VALUES(1,'x',?,0,?,?,?)`,
			time.Now().Add(time.Minute).Unix(), time.Now().Add(-2*time.Minute).Unix(), time.Now().Unix(), codeParHeure)
		if st, _ := e.postJSON("/email-code/send", `{"User":1}`); st != 429 {
			t.Fatalf("au-delà du plafond horaire : %d, attendu 429", st)
		}
	})

	t.Run("sans adresse ou SMTP désactivé", func(t *testing.T) {
		e, _ := prepEmail(t)
		e.exec(`UPDATE users SET email='' WHERE id=1`)
		if st, _ := e.postJSON("/email-code/send", `{"User":1}`); st != 409 {
			t.Fatalf("sans adresse : %d, attendu 409", st)
		}
		e.exec(`UPDATE users SET email='alex@test' WHERE id=1`)
		e.exec(`UPDATE smtp SET enabled=0 WHERE id=1`)
		if st, _ := e.postJSON("/email-code/send", `{"User":1}`); st != 409 {
			t.Fatalf("SMTP désactivé : %d, attendu 409", st)
		}
	})
}

func TestSMTPSave(t *testing.T) {
	t.Run("administrateur complet : réglages écrits, mot de passe scellé", func(t *testing.T) {
		e := setup(t)
		e.exec(`INSERT INTO role_perms VALUES(5,'full',2)`) // utilisateur 1 devient administrateur complet
		secret := e.enrolTOTP(1)
		code, _ := totp.GenerateCode(secret, time.Now())
		js := `{"Enabled":true,"Host":"smtp.test","Port":587,"Security":"starttls","Sender":"bastion@test","Username":"u","Password":"motdepasse","SetPassword":true,"Code":"` + code + `"}`
		if st, out := e.postJSON("/smtp/save", js); st != 200 || out["ok"] != true {
			t.Fatalf("enregistrement : %d %v", st, out)
		}
		var en int
		var host string
		var enc []byte
		e.d.QueryRow(`SELECT enabled,host,password_enc FROM smtp WHERE id=1`).Scan(&en, &host, &enc)
		if en != 1 || host != "smtp.test" {
			t.Fatalf("réglages non écrits : enabled=%d host=%q", en, host)
		}
		pw, err := e.g.Vault.Open(vault.SMTPContext("smtp.test", 587, "starttls", "u"), enc)
		if err != nil || string(pw) != "motdepasse" {
			t.Fatalf("mot de passe mal scellé : %q (%v)", pw, err)
		}
	})

	t.Run("non-administrateur refusé", func(t *testing.T) {
		e := setup(t) // utilisateur 1 : rôle « Utilisateur » (connect), pas administrateur complet
		if st, _ := e.postJSON("/smtp/save", `{"Enabled":false,"Port":587,"Security":"starttls","Code":"000000"}`); st != 403 {
			t.Fatalf("non-administrateur : %d, attendu 403", st)
		}
	})

	t.Run("TOTP faux refusé", func(t *testing.T) {
		e := setup(t)
		e.exec(`INSERT INTO role_perms VALUES(5,'full',2)`)
		e.enrolTOTP(1)
		if st, _ := e.postJSON("/smtp/save", `{"Enabled":true,"Host":"smtp.test","Port":587,"Security":"starttls","Sender":"b@test","SetPassword":false,"Code":"000000"}`); st != 401 {
			t.Fatalf("TOTP faux : %d, attendu 401", st)
		}
	})
}

// TestFacteurSensible couvre le choix du facteur pour une action sensible, décidé côté passerelle
// (facteurFrais) : code e-mail frais pour un compte 'email' autorisé, refus pour un compte 'email' non
// autorisé, TOTP pour un compte 'totp', et cloisonnement strict des usages (un code de connexion ne
// vaut pas pour une action). Le point d'appel /totp/verify est celui que le portail relaie.
func TestFacteurSensible(t *testing.T) {
	t.Run("compte e-mail autorisé : un code sensible valide une action, une seule fois", func(t *testing.T) {
		e, mem := prepEmail(t)
		e.exec(`UPDATE users SET mfa_kind='email',email_sensible=1 WHERE id=1`)
		if st, out := e.postJSON("/email-code/send-sensible", `{}`); st != 200 || out["ok"] != true {
			t.Fatalf("envoi sensible : %d %v", st, out)
		}
		code := codeDe(t, mem)
		if st, out := e.postJSON("/totp/verify", `{"User":1,"Code":"`+code+`"}`); st != 200 || out["ok"] != true {
			t.Fatalf("validation sensible : %d %v", st, out)
		}
		if st, _ := e.postJSON("/totp/verify", `{"User":1,"Code":"`+code+`"}`); st != 401 {
			t.Fatalf("rejeu du code sensible : %d, attendu 401", st)
		}
		var n int
		e.d.QueryRow(`SELECT count(*) FROM audit WHERE event='action.code_envoye'`).Scan(&n)
		if n != 1 {
			t.Fatalf("envoi sensible journalisé %d fois, attendu 1", n)
		}
	})

	t.Run("compte e-mail non autorisé au sensible : refusé (403)", func(t *testing.T) {
		e, _ := prepEmail(t)
		e.exec(`UPDATE users SET mfa_kind='email',email_sensible=0 WHERE id=1`)
		if st, _ := e.postJSON("/totp/verify", `{"User":1,"Code":"000000"}`); st != 403 {
			t.Fatalf("action sur compte non autorisé : %d, attendu 403", st)
		}
		if st, _ := e.postJSON("/email-code/send-sensible", `{}`); st != 403 {
			t.Fatalf("envoi sensible sur compte non autorisé : %d, attendu 403", st)
		}
	})

	t.Run("compte TOTP : l'action passe par le TOTP, pas par l'e-mail", func(t *testing.T) {
		e := setup(t)
		secret := e.enrolTOTP(1) // le compte reste mfa_kind='totp' (défaut)
		if st, _ := e.postJSON("/email-code/send-sensible", `{}`); st != 403 {
			t.Fatalf("envoi sensible sur compte TOTP : %d, attendu 403", st)
		}
		code, _ := totp.GenerateCode(secret, time.Now())
		if st, out := e.postJSON("/totp/verify", `{"User":1,"Code":"`+code+`"}`); st != 200 || out["ok"] != true {
			t.Fatalf("validation TOTP : %d %v", st, out)
		}
	})

	t.Run("un code de connexion ne vaut pas pour une action sensible", func(t *testing.T) {
		e, mem := prepEmail(t)
		e.exec(`UPDATE users SET mfa_kind='email',email_sensible=1 WHERE id=1`)
		if st, _ := e.postJSON("/email-code/send", `{"User":1}`); st != 200 {
			t.Fatalf("envoi connexion : %d", st)
		}
		code := codeDe(t, mem)
		if st, _ := e.postJSON("/totp/verify", `{"User":1,"Code":"`+code+`"}`); st != 401 {
			t.Fatalf("code de connexion accepté pour une action : %d, attendu 401", st)
		}
	})
}

// TestFacteurBoth couvre un compte à deux facteurs ('both') autorisé au sensible : la personne choisit
// lequel présenter, et c'est le portail qui l'indique (champ Facteur). Sans indication, la passerelle
// retient le TOTP (le plus fort), si bien qu'un code e-mail présenté sans indication ne passe pas.
func TestFacteurBoth(t *testing.T) {
	t.Run("TOTP sans indication, e-mail sur indication explicite", func(t *testing.T) {
		e, mem := prepEmail(t)
		secret := e.enrolTOTP(1)
		e.exec(`UPDATE users SET mfa_kind='both',email_sensible=1 WHERE id=1`)

		// Sans indication de facteur, la passerelle retient le TOTP : le code TOTP valide l'action.
		code, _ := totp.GenerateCode(secret, time.Now())
		if st, out := e.postJSON("/totp/verify", `{"User":1,"Code":"`+code+`"}`); st != 200 || out["ok"] != true {
			t.Fatalf("validation TOTP (sans indication) : %d %v", st, out)
		}

		// Avec l'indication "email", c'est le code e-mail frais à usage unique qui valide.
		if st, out := e.postJSON("/email-code/send-sensible", `{}`); st != 200 || out["ok"] != true {
			t.Fatalf("envoi sensible : %d %v", st, out)
		}
		ecode := codeDe(t, mem)
		if st, out := e.postJSON("/totp/verify", `{"User":1,"Code":"`+ecode+`","Facteur":"email"}`); st != 200 || out["ok"] != true {
			t.Fatalf("validation e-mail (indication) : %d %v", st, out)
		}
	})

	t.Run("un code e-mail sans indication ne passe pas par le TOTP", func(t *testing.T) {
		e, mem := prepEmail(t)
		e.enrolTOTP(1)
		e.exec(`UPDATE users SET mfa_kind='both',email_sensible=1 WHERE id=1`)
		if st, _ := e.postJSON("/email-code/send-sensible", `{}`); st != 200 {
			t.Fatalf("envoi sensible : %d", st)
		}
		ecode := codeDe(t, mem)
		// Sans Facteur, /totp/verify tente le TOTP : un code e-mail y est refusé.
		if st, _ := e.postJSON("/totp/verify", `{"User":1,"Code":"`+ecode+`"}`); st != 401 {
			t.Fatalf("code e-mail sans indication : %d, attendu 401", st)
		}
	})
}

// TestTOTPBeginAntiEscalade vérifie l'anti-escalade exigée côté passerelle : un compte en e-mail seul ne
// peut pas s'inscrire un TOTP de lui-même ; un compte 'both' qui n'a pas encore de TOTP le peut.
func TestTOTPBeginAntiEscalade(t *testing.T) {
	t.Run("compte e-mail seul : inscription TOTP refusée (409)", func(t *testing.T) {
		e := setup(t)
		e.exec(`UPDATE users SET mfa_kind='email' WHERE id=1`)
		if st, _ := e.postJSON("/totp/begin", `{"User":1}`); st != 409 {
			t.Fatalf("inscription TOTP sur compte e-mail seul : %d, attendu 409", st)
		}
	})

	t.Run("compte 'both' sans TOTP : le code reçu par e-mail d'abord", func(t *testing.T) {
		e, mem := prepEmail(t)
		e.exec(`UPDATE users SET mfa_kind='both' WHERE id=1`)
		if st, out := e.postJSON("/totp/begin", `{"User":1}`); st != 428 || out["secret"] != nil {
			t.Fatalf("sans code : %d %v", st, out)
		}
		if st, _ := e.postJSON("/email-code/send", `{"User":1}`); st != 200 {
			t.Fatalf("envoi : %d", st)
		}
		if st, _ := e.postJSON("/totp/begin", `{"User":1,"Code":"abcdef"}`); st != 401 {
			t.Fatalf("mauvais code : %d", st)
		}
		js := `{"User":1,"Code":"` + codeDe(t, mem) + `"}`
		if st, out := e.postJSON("/totp/begin", js); st != 200 || out["secret"] == nil {
			t.Fatalf("bon code : %d %v", st, out)
		}
		if st, _ := e.postJSON("/totp/begin", js); st != 401 {
			t.Fatalf("code resservi : %d", st)
		}
	})

	t.Run("compte 'both' sans TOTP, envoi d'e-mail non configuré : inscription autorisée", func(t *testing.T) {
		e := setup(t)
		e.exec(`UPDATE users SET mfa_kind='both' WHERE id=1`)
		if st, out := e.postJSON("/totp/begin", `{"User":1}`); st != 200 || out["secret"] == nil {
			t.Fatalf("inscription TOTP sur compte 'both' : %d %v", st, out)
		}
	})
}

// Message d'essai : il part à l'adresse du compte connecté et à elle seule, avec les réglages enregistrés
// même si l'envoi n'est pas activé, et la cause d'un échec est rendue.
func TestSMTPEssai(t *testing.T) {
	e, mem := prepEmail(t)
	if st, _ := e.postJSON("/smtp/tester", `{}`); st != 403 {
		t.Fatalf("sans le droit complet : %d, attendu 403", st)
	}
	e.exec(`INSERT OR IGNORE INTO user_roles VALUES(1,6)`)
	e.exec(`UPDATE smtp SET enabled=0 WHERE id=1`)
	if st, out := e.postJSON("/smtp/tester", `{"To":"autre@test"}`); st != 200 {
		t.Fatalf("essai : %d %v", st, out)
	}
	if m, _ := mem.Dernier(); m.Dest != "alex@test" || len(mem.Messages) != 1 {
		t.Fatalf("destinataire %q, %d message(s)", m.Dest, len(mem.Messages))
	}
	mem.Erreur = errors.New("authentification SMTP : refusée")
	st, out := e.postJSON("/smtp/tester", `{}`)
	if st != 422 || out["error"] != "authentification SMTP : refusée" {
		t.Fatalf("échec : %d %v", st, out)
	}
	var envoyes, echecs int
	e.g.DB.QueryRow(`SELECT count(*) FILTER(WHERE detail='envoyé'),count(*) FILTER(WHERE detail='échec') FROM audit WHERE event='smtp.essai'`).Scan(&envoyes, &echecs)
	if envoyes != 1 || echecs != 1 {
		t.Errorf("journal : %d envoyé(s), %d échec(s)", envoyes, echecs)
	}
	for range 12 {
		st, _ = e.postJSON("/smtp/tester", `{}`)
	}
	if st != 429 {
		t.Errorf("essais répétés : %d, attendu 429", st)
	}
	e.exec(`UPDATE users SET email='' WHERE id=1`)
	if st, _ := e.postJSON("/smtp/tester", `{}`); st != 400 {
		t.Errorf("compte sans adresse : %d, attendu 400", st)
	}
}
