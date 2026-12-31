package gateway

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	gossh "golang.org/x/crypto/ssh"

	"github.com/vigilium-project/vigilium/internal/access"
	"github.com/vigilium-project/vigilium/internal/vault"
)

// sshEchoServeur démarre une cible SSH simulée : clé d'hôte éphémère, authentification par mot de
// passe, un seul canal session (pty + shell acceptés) qui renvoie en écho tout ce qu'il reçoit.
// Tout autre type de canal est refusé, comme un vrai serveur durci le ferait.
func sshEchoServeur(t *testing.T, user, pass string) int { return sshServeur(t, user, pass, nil) }

// sshServeur fait de même et confie le sous-système SFTP, s'il est demandé, à la fonction donnée.
func sshServeur(t *testing.T, user, pass string, sftp func(io.ReadWriteCloser)) int {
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
			if c.User() == user && string(p) == pass {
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
			go serveSSHEcho(c, cfg, sftp)
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

func serveSSHEcho(nConn net.Conn, cfg *gossh.ServerConfig, sftp func(io.ReadWriteCloser)) {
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
				switch req.Type {
				case "pty-req", "window-change":
					req.Reply(true, nil)
				case "shell":
					req.Reply(true, nil)
					go func() {
						io.Copy(ch, ch) // écho : renvoie en sortie tout ce qui arrive en entrée
						ch.Close()
					}()
				case "subsystem":
					ok := sftp != nil && string(req.Payload[4:]) == "sftp"
					req.Reply(ok, nil)
					if ok {
						go func() { sftp(ch); ch.Close() }()
					}
				default:
					req.Reply(false, nil)
				}
			}
		}()
	}
}

func (e *env) dialSSH(ticket string) (*websocket.Conn, *http.Response, error) {
	h := http.Header{"Cookie": {Cookie + "=" + e.tok}, "X-Bastion-Client": {"10.0.0.1"}}
	return websocket.Dial(context.Background(), e.srv.URL+"/ws/ssh?ticket="+ticket, &websocket.DialOptions{HTTPHeader: h})
}

// cibleSSH configure l'autorisation 1 pour atteindre en SSH la cible simulée : un compte (secret
// scellé au coffre), le droit SSHShell et le port SSH de la machine 1.
func (e *env) cibleSSH(port int, user, pass, networks string, feats access.Features) {
	e.t.Helper()
	e.exec(`INSERT INTO accounts(id,name,username,networks) VALUES(1,'cible-ssh',?,?)`, user, networks)
	box := e.g.Vault.Seal(vault.AccountContext(1, user, networks), []byte(pass))
	e.exec(`UPDATE accounts SET secret_enc=? WHERE id=1`, box)
	e.exec(`UPDATE grants SET account_id=1, features=? WHERE id=1`, feats)
	e.exec(`UPDATE machines SET kind='ssh' WHERE id=1`)
	e.exec(`INSERT INTO machine_ssh(machine_id,port) VALUES(1,?)`, port)
}

func (e *env) refusedSSH(ticket, want string) {
	e.t.Helper()
	ws, _, err := e.dialSSH(ticket)
	if err != nil {
		if !strings.Contains(err.Error(), "403") { // refus avant l'upgrade, acceptable aussi
			e.t.Fatal(err)
		}
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, _, rerr := ws.Read(ctx)
	if rerr == nil || !strings.Contains(rerr.Error(), want) {
		e.t.Fatalf("attendu %q, reçu %v", want, rerr)
	}
}

func TestSSHEcho(t *testing.T) {
	e := setup(t)
	port := sshEchoServeur(t, "svc", "motdepasse")
	e.cibleSSH(port, "svc", "motdepasse", "127.0.0.0/8", access.SSHShell|access.Input)

	ws, _, err := e.dialSSH(e.ticket(1, nil))
	if err != nil {
		t.Fatal(err)
	}
	c := websocket.NetConn(context.Background(), ws, websocket.MessageBinary)
	c.SetDeadline(time.Now().Add(5 * time.Second))
	msg := []byte("ping-ssh\n")
	if _, err := c.Write(msg); err != nil {
		t.Fatal(err)
	}
	var buf []byte
	tmp := make([]byte, 64)
	for !bytes.HasSuffix(buf, msg) {
		n, err := c.Read(tmp)
		if err != nil {
			t.Fatalf("lecture de l'écho : %v (reçu %q)", err, buf)
		}
		buf = append(buf, tmp[:n]...)
	}
	// La clé n'a jamais été validée : l'avertissement précède la sortie de la cible.
	if avant := string(bytes.TrimSuffix(buf, msg)); !strings.HasPrefix(avant, "Attention :") || strings.Count(avant, "\n") != 2 {
		t.Fatalf("avertissement attendu avant l'écho : %q", avant)
	}
	c.Close()

	var n int
	e.d.QueryRow(`SELECT count(*) FROM audit WHERE event='session.ssh.ouverte'`).Scan(&n)
	if n != 1 {
		t.Errorf("session.ssh.ouverte = %d, attendu 1", n)
	}
	// La clé d'hôte a été épinglée à la première connexion (TOFU-then-pin).
	var k int
	e.d.QueryRow(`SELECT count(*) FROM ssh_host_keys WHERE machine_id=1`).Scan(&k)
	if k != 1 {
		t.Errorf("clé d'hôte épinglée = %d, attendu 1", k)
	}

	// Enregistrement de la sortie (droit record par défaut) : présent, chiffré, rejouable, et son
	// empreinte est au journal. La fermeture du fichier suit de peu la fin de session.
	recFile := "ssh-1.rec"
	path := filepath.Join(e.g.RecDir, recFile)
	var raw, all []byte
	add := func(b []byte) error { all = append(all, b...); return nil }
	ok := false
	for i := 0; i < 200 && !ok; i++ {
		raw, _ = os.ReadFile(path)
		all = nil
		if len(raw) > 0 && e.g.Vault.Replay(recFile, bytes.NewReader(raw), add) == nil {
			ok = true
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !ok {
		t.Fatal("enregistrement SSH absent ou illisible")
	}
	if bytes.Contains(raw, []byte("ping-ssh")) {
		t.Fatal("enregistrement en clair")
	}
	if !bytes.Contains(all, []byte("ping-ssh")) {
		t.Fatal("écho absent de l'enregistrement rejoué")
	}
	if e.g.Vault.Replay(recFile, bytes.NewReader(raw[:len(raw)-20]), add) == nil {
		t.Fatal("troncature non détectée")
	}
	if e.g.Vault.Replay("ssh-2.rec", bytes.NewReader(raw), add) == nil {
		t.Fatal("substitution non détectée")
	}
	var detail string
	for i := 0; i < 200; i++ { // l'empreinte est journalisée juste après la fermeture du fichier
		e.d.QueryRow(`SELECT detail FROM audit WHERE event='session.enregistrement'`).Scan(&detail)
		if strings.Contains(detail, recFile) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !strings.Contains(detail, recFile) {
		t.Errorf("empreinte d'enregistrement absente du journal : %q", detail)
	}
}

// Les identifiants peuvent être portés par la CIBLE (machines.account_id) plutôt que par
// l'autorisation : la session SSH s'ouvre alors via le compte relié à la cible, même quand
// l'autorisation n'a aucun compte. C'est le modèle « identifiants saisis sur la cible ».
func TestSSHCompteRelieACible(t *testing.T) {
	e := setup(t)
	port := sshEchoServeur(t, "svc", "motdepasse")
	e.cibleSSH(port, "svc", "motdepasse", "127.0.0.0/8", access.SSHShell|access.Input)
	// Le compte quitte l'autorisation et passe sur la cible (lien 1 pour 1).
	e.exec(`UPDATE grants SET account_id=NULL WHERE id=1`)
	e.exec(`UPDATE machines SET account_id=1 WHERE id=1`)

	ws, _, err := e.dialSSH(e.ticket(1, nil))
	if err != nil {
		t.Fatal(err)
	}
	c := websocket.NetConn(context.Background(), ws, websocket.MessageBinary)
	c.SetDeadline(time.Now().Add(5 * time.Second))
	msg := []byte("ping-lie\n")
	if _, err := c.Write(msg); err != nil {
		t.Fatal(err)
	}
	var buf []byte
	tmp := make([]byte, 64)
	for !bytes.HasSuffix(buf, msg) {
		n, err := c.Read(tmp)
		if err != nil {
			t.Fatalf("lecture de l'écho : %v (reçu %q)", err, buf)
		}
		buf = append(buf, tmp[:n]...)
	}
	// La clé n'a jamais été validée : l'avertissement précède la sortie de la cible.
	if avant := string(bytes.TrimSuffix(buf, msg)); !strings.HasPrefix(avant, "Attention :") || strings.Count(avant, "\n") != 2 {
		t.Fatalf("avertissement attendu avant l'écho : %q", avant)
	}
	c.Close()
	var n int
	e.d.QueryRow(`SELECT count(*) FROM audit WHERE event='session.ssh.ouverte'`).Scan(&n)
	if n != 1 {
		t.Errorf("session.ssh.ouverte = %d, attendu 1 (compte relié à la cible)", n)
	}
	// Le navigateur a fermé le websocket, mais la goroutine serveur finalise encore la session en
	// différé (fermeture de l'enregistrement, journal, UPDATE en base, détachés par context.WithoutCancel).
	// On attend l'événement TERMINAL « session.ssh.fermee », écrit en tout dernier, avant de rendre la
	// main : sinon ces écritures tardives recréent les fichiers WAL dans le TempDir que t.Cleanup
	// supprime au même instant, d'où un « directory not empty » intermittent. Même attente par sondage
	// que TestSSHEcho.
	for i := 0; i < 200; i++ {
		var f int
		e.d.QueryRow(`SELECT count(*) FROM audit WHERE event='session.ssh.fermee'`).Scan(&f)
		if f == 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestSSHKill vérifie qu'un administrateur coupe une session SSH en cours (vnc_sessions.kill=1),
// comme pour le VNC : la surveillance la ferme et le motif parvient au navigateur.
func TestSSHKill(t *testing.T) {
	e := setup(t)
	port := sshEchoServeur(t, "svc", "motdepasse")
	e.cibleSSH(port, "svc", "motdepasse", "127.0.0.0/8", access.SSHShell)
	ws, _, err := e.dialSSH(e.ticket(1, nil))
	if err != nil {
		t.Fatal(err)
	}
	c := websocket.NetConn(context.Background(), ws, websocket.MessageBinary)
	// Attendre que la ligne de session soit créée (après la poignée SSH).
	deadline := time.Now().Add(3 * time.Second)
	for {
		var n int
		e.d.QueryRow(`SELECT count(*) FROM vnc_sessions`).Scan(&n)
		if n == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("session SSH non créée")
		}
		time.Sleep(10 * time.Millisecond)
	}
	e.exec(`UPDATE vnc_sessions SET kill=1`)
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if err := e.closed(c, "administrateur"); !strings.Contains(err.Error(), "administrateur") {
		t.Fatalf("motif de coupure non transmis au navigateur : %v", err)
	}
}

func TestSSHRefus(t *testing.T) {
	t.Run("cible non SSH refusée", func(t *testing.T) {
		e := setup(t)
		port := sshEchoServeur(t, "svc", "motdepasse")
		e.cibleSSH(port, "svc", "motdepasse", "127.0.0.0/8", access.SSHShell)
		e.exec(`UPDATE machines SET kind='vnc' WHERE id=1`) // le terminal SSH n'est servi que pour une cible SSH
		e.refusedSSH(e.ticket(1, nil), "cible SSH")
	})
	t.Run("cible hors des réseaux du compte (anti-SSRF)", func(t *testing.T) {
		e := setup(t)
		port := sshEchoServeur(t, "svc", "motdepasse")
		// Le droit est présent mais la cible 127.0.0.1 n'est pas dans 10.0.0.0/8.
		e.cibleSSH(port, "svc", "motdepasse", "10.0.0.0/8", access.SSHShell)
		e.refusedSSH(e.ticket(1, nil), "interdite")
	})
}

// TestSSHRelecture vérifie la relecture d'un enregistrement SSH : /ws/replay diffuse directement la
// sortie du terminal, sans préambule RFB (contrairement au VNC), et la relecture est journalisée.
func TestSSHRelecture(t *testing.T) {
	e := setup(t)
	e.exec(`INSERT INTO role_perms VALUES(5,'recordings',1)`) // l'utilisateur peut relire

	// Enregistrement SSH fabriqué comme le fait relaySSH : blocs [horodatage 4 o][sortie].
	recFile := "ssh-7.rec"
	f, err := os.OpenFile(filepath.Join(e.g.RecDir, recFile), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	rec := e.g.Vault.NewRecorder(recFile, f)
	bloc := func(ms uint32, s string) {
		b := make([]byte, 4+len(s))
		binary.BigEndian.PutUint32(b, ms)
		copy(b[4:], s)
		if _, err := rec.Write(b); err != nil {
			t.Fatal(err)
		}
	}
	bloc(0, "Bienvenue\r\n")
	bloc(40, "$ whoami\r\nsvc\r\n")
	if err := rec.Close(); err != nil {
		t.Fatal(err)
	}
	e.exec(`INSERT INTO vnc_sessions(id,user_name,machine_name,account_name,grant_name,ip,features,reason,started,ended,recording,hold) VALUES(7,'alex','POSTE','svc','g','10.0.0.1',0,'',0,100,?,0)`, recFile)

	h := http.Header{"Cookie": {Cookie + "=" + e.tok}, "X-Bastion-Client": {"10.0.0.1"}}
	ws, _, err := websocket.Dial(context.Background(), e.srv.URL+"/ws/replay?id=7&speed=16", &websocket.DialOptions{HTTPHeader: h})
	if err != nil {
		t.Fatalf("dial relecture : %v", err)
	}
	c := websocket.NetConn(context.Background(), ws, websocket.MessageBinary)
	c.SetDeadline(time.Now().Add(5 * time.Second))
	var got []byte
	tmp := make([]byte, 128)
	for !bytes.Contains(got, []byte("whoami")) {
		n, err := c.Read(tmp)
		got = append(got, tmp[:n]...)
		if err != nil {
			break
		}
	}
	if bytes.HasPrefix(got, []byte("RFB ")) {
		t.Fatal("préambule RFB envoyé pour une relecture SSH")
	}
	if !bytes.Contains(got, []byte("Bienvenue")) || !bytes.Contains(got, []byte("whoami")) {
		t.Fatalf("flux de relecture inattendu : %q", got)
	}
	c.Close()

	var n int
	for i := 0; i < 200 && n == 0; i++ {
		e.d.QueryRow(`SELECT count(*) FROM audit WHERE event='enregistrement.relu'`).Scan(&n)
		time.Sleep(10 * time.Millisecond)
	}
	if n != 1 {
		t.Errorf("relecture journalisée = %d, attendu 1", n)
	}
}

// Une autorisation « lecture seule » (sans access.Input) ouvre bien la session SSH, mais la passerelle
// jette toute frappe du navigateur : rien n'atteint la cible, donc le serveur d'écho ne renvoie rien.
func TestSSHLectureSeule(t *testing.T) {
	e := setup(t)
	port := sshEchoServeur(t, "svc", "motdepasse")
	e.cibleSSH(port, "svc", "motdepasse", "127.0.0.0/8", access.SSHShell) // sans access.Input

	ws, _, err := e.dialSSH(e.ticket(1, nil))
	if err != nil {
		t.Fatal(err)
	}
	c := websocket.NetConn(context.Background(), ws, websocket.MessageBinary)
	if _, err := c.Write([]byte("rm -rf /\n")); err != nil {
		t.Fatal(err)
	}
	// La frappe ne doit jamais revenir en écho : la cible ne l'a pas reçue. Fenêtre d'attente courte.
	c.SetDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 64)
	if n, rerr := c.Read(buf); rerr == nil && bytes.Contains(buf[:n], []byte("rm -rf")) {
		t.Fatalf("frappe relayée en lecture seule : %q", buf[:n])
	}
	c.Close()

	// La session s'est pourtant ouverte (lecture seule, pas refus) ; on attend sa fin complète pour que
	// les écritures tardives ne courent pas contre le nettoyage du TempDir.
	deadline := time.Now().Add(5 * time.Second)
	for {
		var f int
		e.d.QueryRow(`SELECT count(*) FROM audit WHERE event='session.ssh.fermee'`).Scan(&f)
		if f == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("session SSH en lecture seule non terminée")
		}
		time.Sleep(10 * time.Millisecond)
	}
	var o int
	e.d.QueryRow(`SELECT count(*) FROM audit WHERE event='session.ssh.ouverte'`).Scan(&o)
	if o != 1 {
		t.Errorf("session.ssh.ouverte = %d, attendu 1 (lecture seule : la session s'ouvre)", o)
	}
}
