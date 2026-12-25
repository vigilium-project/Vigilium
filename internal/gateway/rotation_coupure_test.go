package gateway

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
)

// attente dit si le compte 1 garde un secret en attente.
func (e *env) attente() bool {
	e.t.Helper()
	var n int
	if err := e.d.QueryRow(`SELECT count(*) FROM accounts WHERE id=1 AND secret_pending_enc IS NOT NULL`).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n == 1
}

// La connexion tombe APRÈS l'envoi de la commande et avant son code de sortie. L'ancien mot de passe
// ouvre encore la cible, mais la commande peut aboutir ensuite : l'attente doit être conservée, sinon
// le nouveau mot de passe serait perdu.
func TestRotationCoupureGardeLAttente(t *testing.T) {
	e, cm, secret := prepRotation(t, "127.0.0.0/8")
	cm.regler(func() { cm.coupure = true })
	code, _ := totp.GenerateCode(secret, time.Now())
	st, out := e.postRotate(`{"Machine":1,"Code":"` + code + `","Motif":"x"}`)
	if st != 200 || out["ok"] != false {
		t.Fatalf("attendu 200 ok:false, reçu %d %v", st, out)
	}
	if !e.attente() {
		t.Fatal("attente vidée alors que l'issue de la commande est inconnue")
	}
	// La commande aboutit après coup : la rotation suivante retrouve l'accès par l'attente.
	cm.regler(func() { cm.coupure, cm.pass = false, cm.recu })
	e.exec(`UPDATE users SET totp_step=0`)
	code, _ = totp.GenerateCode(secret, time.Now())
	if st, out = e.postRotate(`{"Machine":1,"Code":"` + code + `","Motif":"reprise"}`); st != 200 || out["ok"] != true {
		t.Fatalf("reprise attendue réussie, reçu %d %v", st, out)
	}
	if e.coffre(1, "svc", "127.0.0.0/8") != cm.courant() || e.attente() {
		t.Fatal("coffre incohérent après la reprise")
	}
}

// Un refus net de la cible (code de sortie non nul) ne laisse aucune attente.
func TestRotationRefusVideLAttente(t *testing.T) {
	e, cm, secret := prepRotation(t, "127.0.0.0/8")
	cm.regler(func() { cm.refus = true })
	code, _ := totp.GenerateCode(secret, time.Now())
	st, out := e.postRotate(`{"Machine":1,"Code":"` + code + `","Motif":"x"}`)
	if st != 200 || out["ok"] != false || e.attente() {
		t.Fatalf("attendu un échec sans attente, reçu %d %v (attente %v)", st, out, e.attente())
	}
}

// Une cible muette après l'envoi ne doit pas empêcher d'écrire l'issue : le délai du réseau est
// dépassé, la base et le journal restent joignables.
func TestRotationCibleMuette(t *testing.T) {
	e, cm, secret := prepRotation(t, "127.0.0.0/8")
	muet := make(chan struct{})
	cm.regler(func() { cm.muet = muet })
	t.Cleanup(func() { close(muet) })
	defer func(d time.Duration) { delaiRotation = d }(delaiRotation)
	delaiRotation = 700 * time.Millisecond
	code, _ := totp.GenerateCode(secret, time.Now())
	st, out := e.postRotate(`{"Machine":1,"Code":"` + code + `","Motif":"x"}`)
	if st != 200 || out["ok"] != false {
		t.Fatalf("attendu 200 ok:false, reçu %d %v", st, out)
	}
	if !e.attente() {
		t.Error("attente perdue après un délai dépassé")
	}
	if e.compte("secret.rotation.echec") != 1 {
		t.Error("échec absent du journal après un délai dépassé")
	}
}

// Une rotation en cours fait refuser la suivante au lieu de la faire patienter.
func TestRotationSimultanee(t *testing.T) {
	e, _, secret := prepRotation(t, "127.0.0.0/8")
	v := e.g.compteVerrou(1)
	v.Lock()
	defer v.Unlock()
	code, _ := totp.GenerateCode(secret, time.Now())
	if st, out := e.postRotate(`{"Machine":1,"Code":"` + code + `","Motif":"x"}`); st != 409 {
		t.Fatalf("attendu 409, reçu %d %v", st, out)
	}
}

// Si le journal refuse l'écriture, rien ne part vers la cible.
func TestRotationSansJournal(t *testing.T) {
	e, cm, secret := prepRotation(t, "127.0.0.0/8")
	e.exec(`CREATE TRIGGER panne BEFORE INSERT ON audit WHEN NEW.event LIKE 'secret.rotation%' BEGIN SELECT RAISE(ABORT,'panne'); END`)
	code, _ := totp.GenerateCode(secret, time.Now())
	if st, _ := e.postRotate(`{"Machine":1,"Code":"` + code + `","Motif":"x"}`); st != 500 || cm.courant() != "ancien" || e.attente() {
		t.Fatalf("rotation partie sans journal (%d, attente %v)", st, e.attente())
	}
}

// Un résultat qui ne peut pas être journalisé n'est pas annoncé comme un succès ; le coffre, lui,
// suit la cible.
func TestRotationResultatNonJournalise(t *testing.T) {
	e, cm, secret := prepRotation(t, "127.0.0.0/8")
	e.exec(`CREATE TRIGGER panne BEFORE INSERT ON audit WHEN NEW.event='secret.rotation' BEGIN SELECT RAISE(ABORT,'panne'); END`)
	code, _ := totp.GenerateCode(secret, time.Now())
	st, _ := e.postRotate(`{"Machine":1,"Code":"` + code + `","Motif":"x"}`)
	if st != 500 {
		t.Fatalf("succès annoncé sans trace au journal : %d", st)
	}
	if e.coffre(1, "svc", "127.0.0.0/8") != cm.courant() {
		t.Fatal("le coffre ne suit plus la cible")
	}
}

// La saisie manuelle ne répond pas « ok » si elle n'a rien enregistré.
func TestSecretCompteInconnu(t *testing.T) {
	e, _, _ := prepRotation(t, "127.0.0.0/8")
	req := httptest.NewRequest("POST", "/account/secret", strings.NewReader(`{"Account":99,"Secret":"x"}`))
	req.Header.Set("Cookie", Cookie+"="+e.tok)
	req.Header.Set("X-Bastion-Client", "10.0.0.1")
	w := httptest.NewRecorder()
	e.g.Handler().ServeHTTP(w, req)
	b, _ := io.ReadAll(w.Result().Body)
	if w.Code != http.StatusNotFound {
		t.Fatalf("attendu 404, reçu %d %s", w.Code, b)
	}
}
