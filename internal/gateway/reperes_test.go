package gateway

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"

	"github.com/vigilium-project/vigilium/internal/access"
	"github.com/vigilium-project/vigilium/internal/audit"
	"github.com/vigilium-project/vigilium/internal/auth"
	"github.com/vigilium-project/vigilium/internal/vault"
)

// redemarrer rend une passerelle neuve sur la même base et le même dossier, repères relus.
func (e *env) redemarrer() (*Gateway, error) {
	g := &Gateway{DB: e.d, Vault: e.g.Vault, RecDir: e.g.RecDir, AllowLoopback: true}
	return g, g.PreparerReperes(e.t.Context())
}

func (e *env) lignes(event string) (n int) {
	e.t.Helper()
	if err := e.d.QueryRow(`SELECT count(*) FROM audit WHERE event=?`, event).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

// Un journal réécrit, chaîne recalculée comprise, est vu par la passerelle, même après son redémarrage.
func TestRepereJournal(t *testing.T) {
	e, ctx := setup(t), t.Context()
	noter := func(d string) {
		if err := audit.Log(ctx, e.d, "alex", "", "essai", d); err != nil {
			t.Fatal(err)
		}
	}
	noter("un")
	noter("deux")
	g, err := e.redemarrer()
	if err != nil {
		t.Fatal(err)
	}
	noter("trois")
	if err := g.controlerJournal(ctx); err != nil || e.lignes("journal.repere_different") != 0 {
		t.Fatalf("journal sain signalé : %v", err)
	}
	// Ce que peut faire qui écrit dans la base : tout effacer puis refaire une chaîne valable.
	e.exec(`DROP TRIGGER audit_no_delete`)
	e.exec(`DELETE FROM audit`)
	for _, d := range []string{"un", "autre", "trois", "quatre", "cinq"} {
		noter(d)
	}
	if _, err := audit.Verify(ctx, e.d); err != nil {
		t.Fatalf("la chaîne refaite devrait être valable : %v", err)
	}
	if _, err := e.redemarrer(); err != nil {
		t.Fatal(err)
	}
	if n := e.lignes("journal.repere_different"); n != 1 {
		t.Fatalf("réécriture signalée %d fois, attendu 1", n)
	}
	if _, err := e.redemarrer(); err != nil || e.lignes("journal.repere_different") != 1 {
		t.Fatalf("signalée de nouveau alors que rien n'a changé : %v", err)
	}
}

// Un fichier de repères abîmé arrête le démarrage ; absent, sa création se voit au journal.
func TestReperesFichier(t *testing.T) {
	e := setup(t)
	if _, err := e.redemarrer(); err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(e.g.RecDir, fichierReperes)
	i, err := os.Stat(f)
	if err != nil || i.Mode().Perm() != 0o600 {
		t.Fatalf("fichier : %v %v", i, err)
	}
	if err := os.WriteFile(f, []byte("autre chose"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := e.redemarrer(); err == nil {
		t.Fatal("repères illisibles acceptés")
	}
	os.Remove(f)
	if _, err := e.redemarrer(); err != nil || e.lignes("reperes.crees") != 2 {
		t.Fatalf("création : %v, %d ligne(s)", err, e.lignes("reperes.crees"))
	}
	if l, err := e.g.relever(t.Context()); err != nil || l.nombre != 0 {
		t.Fatalf("les repères ne sont pas un enregistrement : %+v %v", l, err)
	}
}

// Une clé validée ne revient ni à « jamais validée », ni à « jamais vue ».
func TestRepereCleSSH(t *testing.T) {
	e, ctx := setup(t), t.Context()
	poser := func(cle string, le int64) {
		e.exec(`DELETE FROM ssh_host_keys`)
		e.exec(`INSERT INTO ssh_host_keys(machine_id,algo,key,fingerprint,first_seen,valide_par,valide_le,sceau) VALUES(1,'x',?,'f',1,'alex',?,?)`,
			[]byte(cle), le, e.g.sceller(vault.CleSSHContext(1, []byte(cle), "alex", le)))
	}
	poser("bonne", 7)
	if c, err := e.g.cleSSH(ctx, 1); err != nil || !c.validee() {
		t.Fatalf("clé validée : %v", err)
	}
	for nom, f := range map[string]func(){
		"validation effacée":    func() { e.exec(`UPDATE ssh_host_keys SET valide_par='',valide_le=0,sceau=NULL`) },
		"clé oubliée":           func() { e.exec(`DELETE FROM ssh_host_keys`) },
		"validation antérieure": func() { poser("ancienne", 3) },
	} {
		f()
		if _, err := e.g.cleSSH(ctx, 1); !errors.Is(err, errCleAlteree) {
			t.Errorf("%s : %v", nom, err)
		}
		poser("bonne", 7)
	}
	if _, err := e.g.cleSSH(ctx, 1); err != nil {
		t.Errorf("clé d'origine : %v", err)
	}
	if _, err := e.g.cleSSH(ctx, 2); err != nil {
		t.Errorf("cible jamais validée : %v", err)
	}
}

// Le mot de passe SMTP ne part que vers le serveur pour lequel il a été saisi.
func TestSMTPLieAuServeur(t *testing.T) {
	e := setup(t)
	e.exec(`UPDATE smtp SET enabled=1,host='smtp.test',port=587,sender='b@test',username='u',password_enc=?`, e.g.Vault.Seal(vault.SMTPContextAncien(), []byte("mdp")))
	g, err := e.redemarrer()
	if err != nil {
		t.Fatal(err)
	}
	if c, err := g.reglagesSMTP(t.Context()); err != nil || c.MotDePasse != "mdp" {
		t.Fatalf("mot de passe d'avant la mise à jour : %v", err)
	}
	for _, q := range []string{`host='pirate.test'`, `port=25`, `username='autre'`, `security='tls'`} {
		e.exec(`UPDATE smtp SET ` + q)
		if c, err := g.reglagesSMTP(t.Context()); !errors.Is(err, errSMTPModifie) || c.MotDePasse != "" {
			t.Errorf("%s : %v", q, err)
		}
		e.exec(`UPDATE smtp SET host='smtp.test',port=587,username='u',security='starttls'`)
	}
	// L'ancien sceau, remis en base après coup, n'est plus relié à rien.
	e.exec(`UPDATE smtp SET host='pirate.test',password_enc=?`, e.g.Vault.Seal(vault.SMTPContextAncien(), []byte("mdp")))
	if g, err = e.redemarrer(); err != nil {
		t.Fatal(err)
	}
	if _, err := g.reglagesSMTP(t.Context()); !errors.Is(err, errSMTPModifie) {
		t.Errorf("ancien sceau accepté : %v", err)
	}
}

// Changer de serveur sans ressaisir le mot de passe est refusé, sans consommer de code.
func TestSMTPRessaisie(t *testing.T) {
	e := setup(t)
	e.exec(`INSERT INTO user_roles VALUES(1,6)`)
	secret := e.enrolTOTP(1)
	code, _ := totp.GenerateCode(secret, time.Now())
	e.exec(`UPDATE smtp SET host='smtp.test',username='u',password_enc=?`, e.g.Vault.Seal(vault.SMTPContext("smtp.test", 587, "starttls", "u"), []byte("mdp")))
	js := `{"Host":%q,"Port":587,"Security":"starttls","Sender":"b@test","Username":"u","Code":"` + code + `"}`
	if st, out := e.postJSON("/smtp/save", fmt.Sprintf(js, "autre.test")); st != 400 || !strings.Contains(fmt.Sprint(out["error"]), "ressaisissez") {
		t.Fatalf("autre serveur : %d %v", st, out)
	}
	if st, out := e.postJSON("/smtp/save", fmt.Sprintf(js, "smtp.test")); st != 200 {
		t.Fatalf("même serveur : %d %v", st, out)
	}
	if c, err := e.g.reglagesSMTP(t.Context()); err != nil || c.MotDePasse != "mdp" {
		t.Fatalf("mot de passe perdu : %v", err)
	}
}

// Un accès accordé à une personne ne vaut plus si sa session passe à une autre.
func TestAccesAttacheALaPersonne(t *testing.T) {
	e := setup(t)
	e.exec(`INSERT INTO ugroup_members VALUES(1,2)`) // sacha a la même autorisation
	st, out := e.postJSON("/acces/ouvrir", `{"Machine":1,"Grant":1}`)
	if st != 200 {
		t.Fatalf("ouverture : %d %v", st, out)
	}
	e.exec(`UPDATE web_sessions SET user_id=2 WHERE hash=?`, auth.Hash(e.tok))
	if _, err := e.g.prendre(t.Context(), "tickets", "ticket", fmt.Sprint(out["jeton"])); !errors.Is(err, access.ErrDenied) {
		t.Fatalf("ticket d'une session passée à une autre personne : %v", err)
	}
}

// Un code e-mail présenté plusieurs fois au même instant ne sert qu'une fois ; de même, un seul envoi passe.
func TestCodeEmailSimultane(t *testing.T) {
	e, mem := prepEmail(t)
	var admis, envoyes atomic.Int32
	enMemeTemps := func(f func()) {
		var fin sync.WaitGroup
		for range 8 {
			fin.Go(f)
		}
		fin.Wait()
	}
	enMemeTemps(func() {
		if st, _ := e.postJSON("/email-code/send", `{"User":1}`); st == 200 {
			envoyes.Add(1)
		}
	})
	if envoyes.Load() != 1 {
		t.Fatalf("%d envois au même instant", envoyes.Load())
	}
	code := codeDe(t, mem)
	enMemeTemps(func() {
		if ok, _, _, err := e.g.verifierCode(context.Background(), 1, usageConnexion, code); err == nil && ok {
			admis.Add(1)
		}
	})
	if admis.Load() != 1 {
		t.Fatalf("code admis %d fois", admis.Load())
	}
}

// Un dossier des enregistrements remplacé ou ouvert à d'autres : pas d'enregistrement, donc pas de session.
func TestDossierEnregistrements(t *testing.T) {
	e := setup(t)
	if f, err := e.g.creerEnregistrement(t.Context(), "a.rec"); err != nil {
		t.Fatal(err)
	} else {
		f.Close()
	}
	bon := e.g.RecDir
	lien := filepath.Join(t.TempDir(), "lien")
	if err := os.Symlink(bon, lien); err != nil {
		t.Fatal(err)
	}
	ouvert := t.TempDir()
	os.Chmod(ouvert, 0o770)
	for nom, dir := range map[string]string{"lien": lien, "ouvert": ouvert, "absent": filepath.Join(bon, "absent")} {
		e.g.RecDir = dir
		if _, err := e.g.creerEnregistrement(t.Context(), "b.rec"); err == nil {
			t.Errorf("%s accepté", nom)
		}
	}
	if n := e.lignes("enregistrement.dossier_refuse"); n != 3 {
		t.Errorf("%d ligne(s) au journal", n)
	}
	if os.Geteuid() == 0 {
		autre := t.TempDir()
		os.Chmod(autre, 0o700)
		if err := os.Chown(autre, 65534, 65534); err != nil {
			t.Fatal(err)
		}
		e.g.RecDir = autre
		if err := e.g.dossierSur(); err == nil {
			t.Error("dossier d'un autre compte accepté")
		}
	}
}

// Hors des réseaux actuels du compte, le mot de passe est à ressaisir ; il remplace alors l'ancien.
func TestRehomeRessaisie(t *testing.T) {
	e, secret := prepRehome(t)
	if st, out := e.rehome(secret, map[string]string{"Host": "10.0.0.5", "Nets": "10.0.0.0/24"}); st != 400 || !strings.Contains(fmt.Sprint(out["error"]), "ressaisissez") {
		t.Fatalf("sans mot de passe : %d %v", st, out)
	}
	if h, _, sec := e.etatCible(t); h != "127.0.0.1" || sec != "ancien" {
		t.Fatalf("modifié malgré le refus : %s %q", h, sec)
	}
	if st, out := e.rehome(secret, map[string]string{"Host": "10.0.0.5", "Nets": "10.0.0.0/24", "Secret": "nouveau"}); st != 200 {
		t.Fatalf("avec mot de passe : %d %v", st, out)
	}
	if _, _, sec := e.etatCible(t); sec != "nouveau" {
		t.Fatalf("secret : %q", sec)
	}
	// À l'intérieur des réseaux du compte, rien à ressaisir.
	if st, out := e.rehome(secret, map[string]string{"Host": "10.0.0.9"}); st != 200 {
		t.Fatalf("même réseau : %d %v", st, out)
	}
	if _, _, sec := e.etatCible(t); sec != "nouveau" {
		t.Fatalf("secret après un changement dans le même réseau : %q", sec)
	}
	for _, c := range []struct {
		nouveaux, actuels string
		veut              bool
	}{{"10.0.0.5/32", "10.0.0.0/24", true}, {"10.0.0.0/24", "10.0.0.5/32", false}, {"10.0.0.0/24 10.1.0.0/24", "10.0.0.0/24", false}, {"10.0.0.0/24", "", false}, {"10.1.0.0/24", "10.0.0.0/24, 10.1.0.0/16", true}} {
		if reseauxInclus(c.nouveaux, c.actuels) != c.veut {
			t.Errorf("%q dans %q : attendu %t", c.nouveaux, c.actuels, c.veut)
		}
	}
}

// Un poste VNC sans mot de passe n'a pas de compte : la plage réglée dans l'interface lui est opposée.
func TestVNCSansComptePlage(t *testing.T) {
	e := setup(t)
	essai := func() error {
		p := &plan{machine: 1, host: "127.0.0.1", port: e.port, mode: "none", kind: "vnc"}
		if err := e.g.reseauxSansCompte(t.Context(), p); err != nil {
			return err
		}
		c, err := e.g.dial(t.Context(), p)
		if err == nil {
			c.Close()
		}
		return err
	}
	if err := essai(); err != nil {
		t.Fatalf("plage jamais réglée : %v", err)
	}
	e.g.regler(t, "10.0.0.0/8")
	if err := essai(); err == nil || !strings.Contains(err.Error(), "hors de la plage") {
		t.Fatalf("hors de la plage : %v", err)
	}
	e.g.regler(t, "")
	if err := essai(); !errors.Is(err, RaisonPlageVide) {
		t.Fatalf("plage vidée : %v", err)
	}
	e.g.regler(t, "127.0.0.1/32")
	if err := essai(); err != nil {
		t.Fatalf("dans la plage : %v", err)
	}
	if e.g.allowedEx(netip.MustParseAddr("10.0.0.1"), &plan{plage: new(string), networks: "10.0.0.0/8"}, true) {
		t.Error("les réseaux du compte ont remplacé la plage")
	}
}

func TestReperesIllisiblesSansSecret(t *testing.T) {
	e := setup(t)
	if _, err := e.redemarrer(); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(e.g.RecDir, fichierReperes))
	if err != nil || bytes.Contains(b, []byte("Ligne")) {
		t.Fatalf("les repères ne sont pas scellés : %v", err)
	}
}
