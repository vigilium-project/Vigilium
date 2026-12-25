package gateway

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
	gossh "golang.org/x/crypto/ssh"

	bssh "github.com/vigilium-project/vigilium/internal/ssh"
	"github.com/vigilium-project/vigilium/internal/vault"
)

// cibleMutable est l'état d'une cible SSH simulée dont le mot de passe CHANGE : un verrou protège le
// mot de passe courant, lu par l'authentification et réécrit par la commande « chpasswd ».
type cibleMutable struct {
	mu   sync.Mutex
	user string
	pass string

	coupure bool          // coupe la connexion après avoir lu la commande, sans code de sortie
	refus   bool          // refuse le changement (code de sortie 1)
	muet    chan struct{} // non nil : ne répond plus après la commande, jusqu'à sa fermeture
	recu    string        // dernier mot de passe reçu, appliqué ou non
}

func (cm *cibleMutable) verifie(user string, p []byte) bool {
	cm.mu.Lock()
	defer cm.mu.Unlock()
	return user == cm.user && string(p) == cm.pass
}

// regler change le comportement de la cible sous son verrou.
func (cm *cibleMutable) regler(f func()) {
	cm.mu.Lock()
	defer cm.mu.Unlock()
	f()
}

func (cm *cibleMutable) definir(p string) {
	cm.mu.Lock()
	cm.pass = p
	cm.mu.Unlock()
}

func (cm *cibleMutable) courant() string {
	cm.mu.Lock()
	defer cm.mu.Unlock()
	return cm.pass
}

// serveurSSHMutable démarre une cible SSH simulée à mot de passe mutable : clé d'hôte éphémère,
// authentification par mot de passe (comparé à l'état courant), et un canal session qui, pour la
// commande « chpasswd », lit « user:nouveau\n » sur son entrée, met à jour le mot de passe courant
// et renvoie un code de sortie 0 ; toute autre commande rend un code non nul. C'est ce que vérifie
// rotation.Tourner : après le changement, une reconnexion avec le NOUVEAU mot de passe réussit.
func serveurSSHMutable(t *testing.T, cm *cibleMutable) (int, gossh.PublicKey) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := gossh.NewSignerFromSigner(priv)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &gossh.ServerConfig{
		PasswordCallback: func(c gossh.ConnMetadata, p []byte) (*gossh.Permissions, error) {
			if cm.verifie(c.User(), p) {
				return nil, nil
			}
			return nil, fmt.Errorf("identifiants refusés")
		},
	}
	cfg.AddHostKey(signer)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go serveSSHMutable(c, cfg, cm)
		}
	}()
	return l.Addr().(*net.TCPAddr).Port, signer.PublicKey()
}

func serveSSHMutable(nConn net.Conn, cfg *gossh.ServerConfig, cm *cibleMutable) {
	defer nConn.Close()
	conn, chans, reqs, err := gossh.NewServerConn(nConn, cfg)
	if err != nil {
		return
	}
	defer conn.Close()
	go gossh.DiscardRequests(reqs)
	for nc := range chans {
		if nc.ChannelType() != "session" {
			nc.Reject(gossh.UnknownChannelType, "seul le canal session est accepté")
			continue
		}
		ch, requests, err := nc.Accept()
		if err != nil {
			return
		}
		go func() {
			for req := range requests {
				if req.Type != "exec" {
					req.Reply(false, nil)
					continue
				}
				var charge struct{ Commande string }
				gossh.Unmarshal(req.Payload, &charge)
				req.Reply(true, nil)
				statut := uint32(1)
				if charge.Commande == "sudo -n chpasswd" { // « svc » n'est pas root
					data, _ := io.ReadAll(ch) // l'entrée « user:nouveau\n », fermée par le client
					_, recu, _ := strings.Cut(strings.TrimRight(string(data), "\n"), ":")
					var coupure, refus bool
					var muet chan struct{}
					cm.regler(func() { cm.recu, coupure, refus, muet = recu, cm.coupure, cm.refus, cm.muet })
					switch {
					case muet != nil:
						<-muet
						return
					case coupure:
						nConn.Close()
						return
					case !refus:
						cm.definir(recu)
						statut = 0
					}
				}
				ch.SendRequest("exit-status", false, gossh.Marshal(struct{ Code uint32 }{statut}))
				ch.Close()
			}
		}()
	}
}

// cibleRotation configure la cible 1 comme cible SSH reliée au compte 1 (identifiant, réseaux,
// secret scellé), avec son port SSH. Le compte est porté par la CIBLE (machines.account_id).
func (e *env) cibleRotation(port int, user, pass, networks string) {
	e.t.Helper()
	e.exec(`INSERT INTO accounts(id,name,username,networks) VALUES(1,'cible-ssh',?,?)`, user, networks)
	box := e.g.Vault.Seal(vault.AccountContext(1, user, networks), []byte(pass))
	e.exec(`UPDATE accounts SET secret_enc=? WHERE id=1`, box)
	e.exec(`UPDATE machines SET kind='ssh', account_id=1 WHERE id=1`)
	e.exec(`INSERT INTO machine_ssh(machine_id,port) VALUES(1,?)`, port)
}

// epinglerCle épingle la clé d'hôte de la cible (comme le ferait une première session SSH normale),
// car la rotation EXIGE une clé déjà épinglée : elle n'accepte pas la première confiance (TOFU) au
// moment d'envoyer un nouveau mot de passe.
func (e *env) epinglerCle(machineID int64, pub gossh.PublicKey) {
	e.t.Helper()
	st := bssh.DBStore{DB: e.d}
	if err := st.Pin(context.Background(), machineID, pub.Type(), pub.Marshal(), gossh.FingerprintSHA256(pub), time.Now()); err != nil {
		e.t.Fatal(err)
	}
}

// enrolTOTP inscrit un secret TOTP connu pour l'utilisateur uid et le rend, pour générer des codes
// valides dans le test.
func (e *env) enrolTOTP(uid int64) string {
	e.t.Helper()
	secret := "JBSWY3DPEHPK3PXP" // secret base32 de test
	box := e.g.Vault.Seal(vault.TOTPContext(uid), []byte(secret))
	e.exec(`UPDATE users SET totp_enc=?,totp_ok=1,totp_step=0 WHERE id=?`, box, uid)
	return secret
}

// postRotate envoie une rotation au point /account/rotate avec le cookie de session de l'env.
func (e *env) postRotate(js string) (int, map[string]any) {
	e.t.Helper()
	req, err := http.NewRequest("POST", e.srv.URL+"/account/rotate", strings.NewReader(js))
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

// coffre ouvre le secret scellé du compte acc et le rend en clair (pour vérifier le re-scellement).
func (e *env) coffre(acc int64, user, nets string) string {
	e.t.Helper()
	var box []byte
	if err := e.d.QueryRow(`SELECT secret_enc FROM accounts WHERE id=?`, acc).Scan(&box); err != nil {
		e.t.Fatal(err)
	}
	v, err := e.g.Vault.Open(vault.AccountContext(acc, user, nets), box)
	if err != nil {
		e.t.Fatal(err)
	}
	return string(v)
}

func (e *env) compte(event string) int {
	e.t.Helper()
	var n int
	e.d.QueryRow(`SELECT count(*) FROM audit WHERE event=?`, event).Scan(&n)
	return n
}

// prepRotation prépare un env prêt pour une rotation : fonction activée, droit « comptes » en
// édition, cible SSH simulée (réseaux donnés) et TOTP inscrit. Rend l'env, l'état de la cible et le
// secret TOTP.
func prepRotation(t *testing.T, networks string) (*env, *cibleMutable, string) {
	e := setup(t)
	e.g.Rotation = true
	e.exec(`INSERT INTO role_perms VALUES(5,'accounts',2)`)
	cm := &cibleMutable{user: "svc", pass: "ancien"}
	port, pub := serveurSSHMutable(t, cm)
	e.cibleRotation(port, "svc", "ancien", networks)
	e.epinglerCle(1, pub) // clé d'hôte déjà épinglée : exigée par la rotation durcie
	secret := e.enrolTOTP(1)
	return e, cm, secret
}

func TestRotation(t *testing.T) {
	t.Run("succès : coffre et cible changés, audité", func(t *testing.T) {
		e, cm, secret := prepRotation(t, "127.0.0.0/8")
		code, _ := totp.GenerateCode(secret, time.Now())
		st, out := e.postRotate(`{"Machine":1,"Code":"` + code + `","Motif":"rotation planifiée"}`)
		if st != 200 || out["ok"] != true {
			t.Fatalf("attendu 200 ok:true, reçu %d %v", st, out)
		}
		nouveau := cm.courant()
		if nouveau == "ancien" {
			t.Fatal("le mot de passe de la cible n'a pas changé")
		}
		if got := e.coffre(1, "svc", "127.0.0.0/8"); got != nouveau {
			t.Fatalf("le coffre n'ouvre pas le nouveau mot de passe : %q != %q", got, nouveau)
		}
		if e.compte("secret.rotation") != 1 {
			t.Error("événement secret.rotation absent")
		}
	})

	t.Run("verrou passerelle : rotation désactivée -> 403", func(t *testing.T) {
		e, _, secret := prepRotation(t, "127.0.0.0/8")
		e.g.Rotation = false // verrou côté passerelle, indépendant du portail
		code, _ := totp.GenerateCode(secret, time.Now())
		st, out := e.postRotate(`{"Machine":1,"Code":"` + code + `","Motif":"x"}`)
		if st != 403 || out["error"] != "rotation désactivée" {
			t.Fatalf("attendu 403 rotation désactivée, reçu %d %v", st, out)
		}
		if e.coffre(1, "svc", "127.0.0.0/8") != "ancien" {
			t.Error("le secret a changé malgré le verrou")
		}
	})

	t.Run("droit comptes requis : perm != Edit -> 403", func(t *testing.T) {
		e, _, secret := prepRotation(t, "127.0.0.0/8")
		e.exec(`DELETE FROM role_perms WHERE perm='accounts'`) // retire le droit « comptes »
		code, _ := totp.GenerateCode(secret, time.Now())
		st, out := e.postRotate(`{"Machine":1,"Code":"` + code + `","Motif":"x"}`)
		if st != 403 || out["error"] != "accès refusé" {
			t.Fatalf("attendu 403 accès refusé, reçu %d %v", st, out)
		}
	})

	t.Run("TOTP faux -> 401, aucun changement", func(t *testing.T) {
		e, cm, _ := prepRotation(t, "127.0.0.0/8")
		st, out := e.postRotate(`{"Machine":1,"Code":"000000","Motif":"x"}`)
		if st != 401 {
			t.Fatalf("attendu 401, reçu %d %v", st, out)
		}
		if cm.courant() != "ancien" || e.coffre(1, "svc", "127.0.0.0/8") != "ancien" {
			t.Error("un changement a eu lieu malgré le TOTP refusé")
		}
	})

	t.Run("TOTP rejoué -> 401", func(t *testing.T) {
		e, _, secret := prepRotation(t, "127.0.0.0/8")
		code, _ := totp.GenerateCode(secret, time.Now())
		if st, out := e.postRotate(`{"Machine":1,"Code":"` + code + `","Motif":"x"}`); st != 200 || out["ok"] != true {
			t.Fatalf("première rotation attendue 200 ok:true, reçu %d %v", st, out)
		}
		if st, _ := e.postRotate(`{"Machine":1,"Code":"` + code + `","Motif":"x"}`); st != 401 {
			t.Fatalf("code rejoué accepté : %d", st)
		}
	})

	t.Run("motif vide -> 400", func(t *testing.T) {
		e, _, secret := prepRotation(t, "127.0.0.0/8")
		code, _ := totp.GenerateCode(secret, time.Now())
		st, out := e.postRotate(`{"Machine":1,"Code":"` + code + `","Motif":"   "}`)
		if st != 400 || out["error"] != "motif requis" {
			t.Fatalf("attendu 400 motif requis, reçu %d %v", st, out)
		}
	})

	t.Run("cible sans machine_ssh -> 400", func(t *testing.T) {
		e := setup(t)
		e.g.Rotation = true
		e.exec(`INSERT INTO role_perms VALUES(5,'accounts',2)`)
		e.exec(`INSERT INTO accounts(id,name,username,networks) VALUES(1,'c','svc','127.0.0.0/8')`)
		e.exec(`UPDATE machines SET kind='ssh', account_id=1 WHERE id=1`) // pas de ligne machine_ssh
		secret := e.enrolTOTP(1)
		code, _ := totp.GenerateCode(secret, time.Now())
		st, out := e.postRotate(`{"Machine":1,"Code":"` + code + `","Motif":"x"}`)
		if st != 400 || out["error"] != "accès SSH non configuré pour cette machine" {
			t.Fatalf("attendu 400 accès SSH non configuré, reçu %d %v", st, out)
		}
	})

	t.Run("anti-SSRF : cible hors des réseaux -> pas de bascule", func(t *testing.T) {
		// Les réseaux du compte (10.0.0.0/8) n'incluent PAS 127.0.0.1 : dialPort refuse malgré
		// AllowLoopback, la rotation ne peut pas aboutir et rien n'est re-scellé.
		e, cm, secret := prepRotation(t, "10.0.0.0/8")
		code, _ := totp.GenerateCode(secret, time.Now())
		st, out := e.postRotate(`{"Machine":1,"Code":"` + code + `","Motif":"x"}`)
		if st != 200 {
			t.Fatalf("attendu 200, reçu %d %v", st, out)
		}
		if out["ok"] != false {
			t.Fatalf("rotation annoncée réussie alors que la cible est hors des réseaux : %v", out)
		}
		if cm.courant() != "ancien" || e.coffre(1, "svc", "10.0.0.0/8") != "ancien" {
			t.Error("un changement a eu lieu malgré le blocage anti-SSRF")
		}
		if e.compte("secret.rotation") != 0 {
			t.Error("un succès a été audité à tort")
		}
	})
}

// TestRotationCleNonEpinglee : sans clé d'hôte déjà épinglée, la rotation refuse AVANT de toucher la
// cible (pas de première confiance au moment d'envoyer un mot de passe) et ne crée aucune attente.
func TestRotationCleNonEpinglee(t *testing.T) {
	e := setup(t)
	e.g.Rotation = true
	e.exec(`INSERT INTO role_perms VALUES(5,'accounts',2)`)
	cm := &cibleMutable{user: "svc", pass: "ancien"}
	port, _ := serveurSSHMutable(t, cm) // clé NON épinglée volontairement
	e.cibleRotation(port, "svc", "ancien", "127.0.0.0/8")
	secret := e.enrolTOTP(1)
	code, _ := totp.GenerateCode(secret, time.Now())
	st, out := e.postRotate(`{"Machine":1,"Code":"` + code + `","Motif":"x"}`)
	if st != 409 {
		t.Fatalf("attendu 409 (clé non épinglée), reçu %d %v", st, out)
	}
	if cm.courant() != "ancien" {
		t.Error("la cible a changé malgré la clé non épinglée")
	}
	var pendN int
	e.d.QueryRow(`SELECT count(*) FROM accounts WHERE id=1 AND secret_pending_enc IS NOT NULL`).Scan(&pendN)
	if pendN != 0 {
		t.Error("une attente a été créée alors que la rotation était refusée en amont")
	}
}

// TestRotationReprise : après un arrêt brutal, la cible a déjà le nouveau mot de passe mais le coffre
// n'a pas pu le promouvoir (attente laissée). Une nouvelle rotation doit d'abord promouvoir l'attente
// (qui ouvre la cible), puis tourner, et finir cohérente, sans attente résiduelle.
func TestRotationReprise(t *testing.T) {
	e, cm, secret := prepRotation(t, "127.0.0.0/8")
	// État post-arrêt brutal : la cible a « nouveau-interrompu », le coffre garde « ancien » en
	// courant ET ce même « nouveau-interrompu » en attente.
	cm.definir("nouveau-interrompu")
	pend := e.g.Vault.Seal(vault.AccountContext(1, "svc", "127.0.0.0/8"), []byte("nouveau-interrompu"))
	e.exec(`UPDATE accounts SET secret_pending_enc=? WHERE id=1`, pend)
	code, _ := totp.GenerateCode(secret, time.Now())
	st, out := e.postRotate(`{"Machine":1,"Code":"` + code + `","Motif":"reprise"}`)
	if st != 200 || out["ok"] != true {
		t.Fatalf("reprise attendue réussie, reçu %d %v", st, out)
	}
	final := cm.courant()
	if final == "nouveau-interrompu" || final == "ancien" {
		t.Fatalf("le mot de passe n'a pas été renouvelé après reprise : %q", final)
	}
	if got := e.coffre(1, "svc", "127.0.0.0/8"); got != final {
		t.Fatalf("coffre incohérent après reprise : %q != %q", got, final)
	}
	var pendN int
	e.d.QueryRow(`SELECT count(*) FROM accounts WHERE id=1 AND secret_pending_enc IS NOT NULL`).Scan(&pendN)
	if pendN != 0 {
		t.Error("attente non vidée après reprise réussie")
	}
}
