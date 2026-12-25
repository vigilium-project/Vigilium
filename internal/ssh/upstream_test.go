package ssh

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	gossh "golang.org/x/crypto/ssh"
)

// signeurHote génère une paire de clés d'hôte SSH en mémoire et rend le signer serveur
// ainsi que la clé publique correspondante.
func signeurHote(t *testing.T) (gossh.Signer, gossh.PublicKey) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := gossh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s, s.PublicKey()
}

// cleAdminTest génère une clé privée cliente (PEM) pour l'authentification par clé, et rend
// le PEM ainsi que la clé publique autorisée côté serveur.
func cleAdminTest(t *testing.T) (clePEM []byte, pub gossh.PublicKey) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	blk, err := gossh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	signer, err := gossh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(blk), signer.PublicKey()
}

// serveurTest monte un serveur SSH de test en mémoire sur conn. Il n'accepte que le canal
// « session » (pty-req, shell, window-change) et fait l'écho de tout ce qu'il reçoit. Chaque
// type de canal ouvert par le client est transmis à onCanal (pour vérifier qu'aucun
// direct-tcpip n'est jamais ouvert). auth décide de l'authentification.
func serveurTest(t *testing.T, conn net.Conn, hote gossh.Signer, autorisee gossh.PublicKey, motDePasse string, onCanal func(string)) {
	t.Helper()
	cfg := &gossh.ServerConfig{
		PasswordCallback: func(c gossh.ConnMetadata, pass []byte) (*gossh.Permissions, error) {
			if motDePasse != "" && c.User() == "admin" && string(pass) == motDePasse {
				return &gossh.Permissions{}, nil
			}
			return nil, errors.New("mot de passe refusé")
		},
		PublicKeyCallback: func(c gossh.ConnMetadata, key gossh.PublicKey) (*gossh.Permissions, error) {
			if autorisee != nil && c.User() == "admin" &&
				bytes.Equal(key.Marshal(), autorisee.Marshal()) {
				return &gossh.Permissions{}, nil
			}
			return nil, errors.New("clé refusée")
		},
	}
	cfg.AddHostKey(hote)
	go func() {
		sConn, chans, reqs, err := gossh.NewServerConn(conn, cfg)
		if err != nil {
			return
		}
		defer sConn.Close()
		go gossh.DiscardRequests(reqs)
		for nc := range chans {
			if onCanal != nil {
				onCanal(nc.ChannelType())
			}
			if nc.ChannelType() != "session" {
				nc.Reject(gossh.UnknownChannelType, "seul le canal session est accepté")
				continue
			}
			ch, creqs, err := nc.Accept()
			if err != nil {
				continue
			}
			go func() {
				for req := range creqs {
					switch req.Type {
					case "pty-req", "shell", "window-change", "env":
						req.Reply(true, nil)
					default:
						req.Reply(false, nil)
					}
				}
			}()
			go func() { io.Copy(ch, ch); ch.Close() }() // écho octet pour octet
		}
	}()
}

// paire crée une paire de connexions reliées par une boucle locale (client, serveur). On
// n'utilise pas net.Pipe : non tamponné, il interbloque l'échange de versions SSH (les deux
// pairs écrivent leur version avant de lire).
func paire(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	type res struct {
		c   net.Conn
		err error
	}
	ch := make(chan res, 1)
	go func() {
		c, err := l.Accept()
		ch <- res{c, err}
	}()
	cli, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	r := <-ch
	if r.err != nil {
		t.Fatal(r.err)
	}
	t.Cleanup(func() { cli.Close(); r.c.Close() })
	return cli, r.c
}

// Première connexion : clé d'hôte non épinglée => épinglée puis connexion acceptée, et un
// écho simple fait l'aller-retour par le shell.
func TestConnexionEpinglageEtEcho(t *testing.T) {
	cli, srv := paire(t)
	hote, _ := signeurHote(t)
	var mu sync.Mutex
	var canaux []string
	serveurTest(t, srv, hote, nil, "secret", func(ct string) {
		mu.Lock()
		canaux = append(canaux, ct)
		mu.Unlock()
	})

	st := newMem()
	a := &auditRec{}
	c, err := Connecter(context.Background(), Config{
		Conn: cli, Adresse: "cible:22", Nom: "cible", MachineID: 5,
		Store: st, User: "admin", MotDePasse: "secret", Audit: a.log,
	})
	if err != nil {
		t.Fatalf("Connecter : %v", err)
	}
	defer c.Fermer()

	if !a.has("ssh.cle_epinglee") {
		t.Fatal("la clé d'hôte n'a pas été épinglée au journal")
	}
	if _, ok, _ := st.Known(context.Background(), 5); !ok {
		t.Fatal("la clé d'hôte n'a pas été épinglée dans le magasin")
	}

	// Écho aller-retour.
	if _, err := io.WriteString(c.Entree, "coucou\n"); err != nil {
		t.Fatalf("écriture : %v", err)
	}
	if got := lire(t, c.Sortie, len("coucou\n")); got != "coucou\n" {
		t.Fatalf("écho = %q, attendu %q", got, "coucou\n")
	}

	// Le client n'a ouvert que le canal session : aucun direct-tcpip, aucun autre canal.
	mu.Lock()
	defer mu.Unlock()
	if len(canaux) != 1 || canaux[0] != "session" {
		t.Fatalf("canaux ouverts par le client = %v, attendu [session] uniquement", canaux)
	}
}

// Authentification par clé privée (méthode alternative au mot de passe).
func TestConnexionParCle(t *testing.T) {
	cli, srv := paire(t)
	hote, _ := signeurHote(t)
	pem, pub := cleAdminTest(t)
	serveurTest(t, srv, hote, pub, "", nil)

	st := newMem()
	c, err := Connecter(context.Background(), Config{
		Conn: cli, Adresse: "cible:22", Nom: "cible", MachineID: 9,
		Store: st, User: "admin", ClePrivee: pem,
	})
	if err != nil {
		t.Fatalf("Connecter par clé : %v", err)
	}
	defer c.Fermer()
	if _, err := io.WriteString(c.Entree, "ping\n"); err != nil {
		t.Fatalf("écriture : %v", err)
	}
	if got := lire(t, c.Sortie, len("ping\n")); got != "ping\n" {
		t.Fatalf("écho = %q, attendu %q", got, "ping\n")
	}
}

// Clé d'hôte changée : une clé serveur différente de la clé épinglée refuse la connexion
// (ErrCleChangee), et le magasin reste inchangé.
func TestConnexionCleChangee(t *testing.T) {
	st := newMem()
	// Première connexion : épinglage de la clé A.
	cli1, srv1 := paire(t)
	hoteA, _ := signeurHote(t)
	serveurTest(t, srv1, hoteA, nil, "secret", nil)
	c1, err := Connecter(context.Background(), Config{
		Conn: cli1, Adresse: "cible:22", Nom: "cible", MachineID: 3,
		Store: st, User: "admin", MotDePasse: "secret",
	})
	if err != nil {
		t.Fatalf("première connexion : %v", err)
	}
	epinglee, _, _ := st.Known(context.Background(), 3)
	c1.Fermer()

	// Seconde connexion : le serveur présente une clé d'hôte différente.
	cli2, srv2 := paire(t)
	hoteB, _ := signeurHote(t)
	a := &auditRec{}
	serveurTest(t, srv2, hoteB, nil, "secret", nil)
	_, err = Connecter(context.Background(), Config{
		Conn: cli2, Adresse: "cible:22", Nom: "cible", MachineID: 3,
		Store: st, User: "admin", MotDePasse: "secret", Audit: a.log,
	})
	if err == nil {
		t.Fatal("une clé d'hôte changée a été acceptée")
	}
	if !errors.Is(err, ErrCleChangee) {
		t.Fatalf("erreur = %v, attendu ErrCleChangee", err)
	}
	if !a.has("ssh.cle_refusee") {
		t.Fatal("le refus de clé changée n'a pas été journalisé")
	}
	apres, _, _ := st.Known(context.Background(), 3)
	if string(apres) != string(epinglee) {
		t.Fatal("le magasin a été modifié par une clé refusée")
	}
}

// Sans aucune méthode d'authentification, Connecter refuse avant tout contact réseau.
func TestConnexionSansAuth(t *testing.T) {
	cli, srv := paire(t)
	srv.Close()
	_, err := Connecter(context.Background(), Config{
		Conn: cli, Adresse: "cible:22", Nom: "cible", MachineID: 1,
		Store: newMem(), User: "admin",
	})
	if err == nil {
		t.Fatal("connexion sans méthode d'authentification acceptée")
	}
}

// Le redimensionnement du terminal est accepté par le serveur (requête window-change).
func TestRedimensionner(t *testing.T) {
	cli, srv := paire(t)
	hote, _ := signeurHote(t)
	serveurTest(t, srv, hote, nil, "secret", nil)
	c, err := Connecter(context.Background(), Config{
		Conn: cli, Adresse: "cible:22", Nom: "cible", MachineID: 2,
		Store: newMem(), User: "admin", MotDePasse: "secret",
	})
	if err != nil {
		t.Fatalf("Connecter : %v", err)
	}
	defer c.Fermer()
	if err := c.Redimensionner(132, 43); err != nil {
		t.Fatalf("Redimensionner : %v", err)
	}
}

// lire lit exactement n octets (ou échoue au bout d'un délai) depuis r.
func lire(t *testing.T, r io.Reader, n int) string {
	t.Helper()
	buf := make([]byte, n)
	done := make(chan error, 1)
	go func() {
		_, err := io.ReadFull(r, buf)
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("lecture : %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("lecture : délai dépassé")
	}
	return string(buf)
}
