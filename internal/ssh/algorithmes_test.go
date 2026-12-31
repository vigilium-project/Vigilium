package ssh

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"net"
	"strings"
	"testing"

	gossh "golang.org/x/crypto/ssh"
)

// serveurAlgos sert une poignée de main avec les algorithmes donnés et rend le côté client.
func serveurAlgos(t *testing.T, regler func(*gossh.ServerConfig), cle any) net.Conn {
	t.Helper()
	sc := &gossh.ServerConfig{PasswordCallback: func(gossh.ConnMetadata, []byte) (*gossh.Permissions, error) { return nil, nil }}
	regler(sc)
	s, err := gossh.NewSignerFromKey(cle)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := cle.(*rsa.PrivateKey); ok && len(sc.Config.KeyExchanges) > 0 {
		// Vieil équipement : il ne signe qu'en ssh-rsa, donc en SHA-1.
		if s, err = gossh.NewSignerWithAlgorithms(s.(gossh.AlgorithmSigner), []string{gossh.KeyAlgoRSA}); err != nil {
			t.Fatal(err)
		}
	}
	sc.AddHostKey(s)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		if _, ch, rq, err := gossh.NewServerConn(c, sc); err == nil {
			go gossh.DiscardRequests(rq)
			for range ch {
			}
		}
	}()
	c, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func essai(c net.Conn, anciens bool, obtenu *string) error {
	cl, err := connecter(context.Background(), Config{Conn: c, Adresse: "x:22", Nom: "X", Store: newMem(), User: "u", MotDePasse: "p",
		Anciens: anciens, Echange: func(e string) { *obtenu = e }})
	if err == nil {
		cl.Close()
	}
	return err
}

func TestAlgorithmesSSH(t *testing.T) {
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	vieille, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var obtenu string

	// Un serveur à jour : échange hybride post-quantique, sans rien régler.
	if err := essai(serveurAlgos(t, func(*gossh.ServerConfig) {}, ed), false, &obtenu); err != nil || obtenu != gossh.KeyExchangeMLKEM768X25519 {
		t.Fatalf("serveur à jour : %q %v", obtenu, err)
	}

	ancien := func(sc *gossh.ServerConfig) {
		sc.KeyExchanges = []string{gossh.InsecureKeyExchangeDH14SHA1}
		sc.MACs = []string{gossh.HMACSHA1}
		sc.Ciphers = []string{gossh.CipherAES128CTR}
	}
	// Un équipement ancien : refusé avec la marche à suivre, accepté seulement par l'exception de sa fiche.
	obtenu = ""
	if err := essai(serveurAlgos(t, ancien, vieille), false, &obtenu); err == nil || !strings.Contains(SansAccord(err), "Anciens algorithmes SSH") || obtenu != "" {
		t.Fatalf("équipement ancien : %v (%s)", err, obtenu)
	}
	if err := essai(serveurAlgos(t, ancien, vieille), true, &obtenu); err != nil || obtenu != gossh.InsecureKeyExchangeDH14SHA1 {
		t.Fatalf("exception : %q %v", obtenu, err)
	}
	if _, err := LireCle(serveurAlgos(t, ancien, vieille), "x:22", false); err == nil || SansAccord(err) == "" {
		t.Fatalf("lecture de clé sans exception : %v", err)
	}
	if k, err := LireCle(serveurAlgos(t, ancien, vieille), "x:22", true); err != nil || k.Type() != gossh.KeyAlgoRSA {
		t.Fatalf("lecture de clé avec exception : %v", err)
	}

	// Un algorithme cassé ne revient pas, même avec l'exception.
	casse := func(sc *gossh.ServerConfig) {
		ancien(sc)
		sc.Ciphers = []string{gossh.InsecureCipherAES128CBC}
	}
	if err := essai(serveurAlgos(t, casse, vieille), true, &obtenu); err == nil || !strings.Contains(SansAccord(err), "trop ancien") {
		t.Fatalf("chiffrement cassé : %v", err)
	}
}

// Un retour en arrière, par une mise à jour de la bibliothèque ou une retouche, se voit ici.
func TestListesSSHSansSHA1(t *testing.T) {
	var c gossh.ClientConfig
	Regler(&c, false)
	if c.KeyExchanges[0] != gossh.KeyExchangeMLKEM768X25519 {
		t.Errorf("premier échange proposé : %s", c.KeyExchanges[0])
	}
	mauvais := gossh.InsecureAlgorithms()
	for _, l := range [][2][]string{{c.KeyExchanges, mauvais.KeyExchanges}, {c.Ciphers, mauvais.Ciphers}, {c.MACs, mauvais.MACs}, {c.HostKeyAlgorithms, mauvais.HostKeys}} {
		if len(l[0]) == 0 {
			t.Fatal("liste vide : la bibliothèque reprendrait la sienne")
		}
		for _, a := range l[0] {
			for _, m := range l[1] {
				if a == m || sha1(a) {
					t.Errorf("algorithme faible proposé : %s", a)
				}
			}
		}
	}
}
