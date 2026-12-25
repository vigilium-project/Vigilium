package courriel

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestGenererCode(t *testing.T) {
	c, err := GenererCode(6)
	if err != nil {
		t.Fatalf("GenererCode : %v", err)
	}
	if len(c) != 6 {
		t.Fatalf("longueur %d, voulu 6", len(c))
	}
	for _, r := range c {
		if r < '0' || r > '9' {
			t.Fatalf("caractère non numérique : %q", c)
		}
	}
	// Deux tirages successifs doivent (presque toujours) différer.
	autre, _ := GenererCode(6)
	if c == autre {
		t.Logf("collision improbable : %s", c) // pas fatal, mais à surveiller
	}
	if _, err := GenererCode(3); err == nil {
		t.Fatal("GenererCode(3) aurait dû refuser une longueur trop courte")
	}
	if _, err := GenererCode(11); err == nil {
		t.Fatal("GenererCode(11) aurait dû refuser une longueur trop longue")
	}
}

func TestHacherCorrespond(t *testing.T) {
	h := Hacher("123456")
	if h == "123456" || len(h) != 64 {
		t.Fatalf("empreinte inattendue : %q", h)
	}
	if !Correspond(h, "123456") {
		t.Fatal("Correspond aurait dû accepter le bon code")
	}
	if Correspond(h, "123457") {
		t.Fatal("Correspond aurait dû refuser un mauvais code")
	}
	if Correspond("pas-hexa", "123456") {
		t.Fatal("Correspond aurait dû refuser une empreinte invalide")
	}
}

func TestConstruireMessageInjection(t *testing.T) {
	maintenant := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	msg, err := construireMessage("bastion@exemple.test", "u@exemple.test", "Votre code", "Code : 123456", maintenant)
	if err != nil {
		t.Fatalf("construireMessage : %v", err)
	}
	s := string(msg)
	for _, att := range []string{"From: bastion@exemple.test\r\n", "To: u@exemple.test\r\n", "Subject: Votre code\r\n", "Code : 123456"} {
		if !strings.Contains(s, att) {
			t.Fatalf("message sans %q :\n%s", att, s)
		}
	}
	if !strings.Contains(s, "\r\n\r\n") {
		t.Fatal("en-têtes et corps non séparés par une ligne vide")
	}
	// Injection d'en-têtes : un saut de ligne dans le destinataire ou le sujet doit être refusé.
	if _, err := construireMessage("bastion@exemple.test", "u@exemple.test\r\nBcc: pirate@exemple.test", "x", "y", maintenant); err == nil {
		t.Fatal("un saut de ligne dans le destinataire aurait dû être refusé")
	}
	if _, err := construireMessage("bastion@exemple.test", "u@exemple.test", "x\r\nBcc: pirate", "y", maintenant); err == nil {
		t.Fatal("un saut de ligne dans le sujet aurait dû être refusé")
	}
}

func TestMemoire(t *testing.T) {
	var m Memoire
	if _, ok := m.Dernier(); ok {
		t.Fatal("Memoire vide : Dernier devrait renvoyer false")
	}
	if err := m.Envoyer(context.Background(), "u@exemple.test", "sujet", "corps"); err != nil {
		t.Fatalf("Envoyer : %v", err)
	}
	d, ok := m.Dernier()
	if !ok || d.Dest != "u@exemple.test" || d.Corps != "corps" {
		t.Fatalf("message non conservé : %+v", d)
	}
}

// certAuto fabrique un certificat auto-signé pour 127.0.0.1 et l'autorité qui le valide.
func certAuto(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	cle, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	modele := x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, &modele, &modele, &cle.PublicKey, cle)
	if err != nil {
		t.Fatal(err)
	}
	feuille, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(feuille)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: cle, Leaf: feuille}, pool
}

type recu struct {
	mu             sync.Mutex
	from, to, data string
	auth           bool
}

// serveurSMTP ouvre un faux serveur SMTP sur la boucle locale, qui sert UNE connexion.
func serveurSMTP(t *testing.T, cert tls.Certificate, offrirStartTLS bool) (string, int, *recu) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := &recu{}
	go func() {
		conn, err := ln.Accept()
		ln.Close()
		if err != nil {
			return
		}
		defer conn.Close()
		servirUn(conn, cert, offrirStartTLS, r)
	}()
	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	return "127.0.0.1", port, r
}

func servirUn(conn net.Conn, cert tls.Certificate, offrirStartTLS bool, r *recu) {
	br := bufio.NewReader(conn)
	ecrire := func(s string) { conn.Write([]byte(s)) }
	ecrire("220 test ESMTP\r\n")
	enTLS := false
	for {
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		ligne, err := br.ReadString('\n')
		if err != nil {
			return
		}
		ligne = strings.TrimRight(ligne, "\r\n")
		cmd := strings.ToUpper(ligne)
		switch {
		case strings.HasPrefix(cmd, "EHLO"), strings.HasPrefix(cmd, "HELO"):
			if offrirStartTLS && !enTLS {
				ecrire("250-test\r\n250 STARTTLS\r\n")
			} else {
				ecrire("250-test\r\n250 AUTH PLAIN\r\n")
			}
		case cmd == "STARTTLS":
			if !offrirStartTLS {
				ecrire("502 refusé\r\n")
				continue
			}
			ecrire("220 go ahead\r\n")
			tc := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{cert}})
			if err := tc.Handshake(); err != nil {
				return
			}
			conn = tc
			br = bufio.NewReader(conn)
			enTLS = true
		case strings.HasPrefix(cmd, "AUTH"):
			r.mu.Lock()
			r.auth = true
			r.mu.Unlock()
			ecrire("235 ok\r\n")
		case strings.HasPrefix(cmd, "MAIL FROM"):
			r.mu.Lock()
			r.from = ligne
			r.mu.Unlock()
			ecrire("250 ok\r\n")
		case strings.HasPrefix(cmd, "RCPT TO"):
			r.mu.Lock()
			r.to = ligne
			r.mu.Unlock()
			ecrire("250 ok\r\n")
		case cmd == "DATA":
			ecrire("354 envoyez, terminez par un point\r\n")
			var corps strings.Builder
			for {
				l, err := br.ReadString('\n')
				if err != nil {
					return
				}
				if l == ".\r\n" || l == ".\n" {
					break
				}
				corps.WriteString(l)
			}
			r.mu.Lock()
			r.data = corps.String()
			r.mu.Unlock()
			ecrire("250 ok\r\n")
		case cmd == "QUIT":
			ecrire("221 au revoir\r\n")
			return
		default:
			ecrire("250 ok\r\n")
		}
	}
}

func TestEnvoyerStartTLS(t *testing.T) {
	cert, pool := certAuto(t)
	hote, port, r := serveurSMTP(t, cert, true)
	s := SMTP{
		Hote:               hote,
		Port:               port,
		Securite:           STARTTLS,
		Expediteur:         "bastion@exemple.test",
		Utilisateur:        "bastion",
		MotDePasse:         "secret",
		RacinesDeConfiance: pool,
		Delai:              5 * time.Second,
	}
	ctx, annule := context.WithTimeout(context.Background(), 5*time.Second)
	defer annule()
	if err := s.Envoyer(ctx, "u@exemple.test", "Votre code", "Code : 424242"); err != nil {
		t.Fatalf("Envoyer : %v", err)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.auth {
		t.Error("le serveur n'a pas vu d'authentification")
	}
	if !strings.Contains(r.from, "bastion@exemple.test") {
		t.Errorf("MAIL FROM inattendu : %q", r.from)
	}
	if !strings.Contains(r.to, "u@exemple.test") {
		t.Errorf("RCPT TO inattendu : %q", r.to)
	}
	if !strings.Contains(r.data, "424242") || !strings.Contains(r.data, "Subject: Votre code") {
		t.Errorf("corps reçu inattendu :\n%s", r.data)
	}
}

func TestEnvoyerRefuseSansTLS(t *testing.T) {
	cert, pool := certAuto(t)
	hote, port, r := serveurSMTP(t, cert, false) // serveur sans STARTTLS
	s := SMTP{
		Hote:               hote,
		Port:               port,
		Securite:           STARTTLS,
		Expediteur:         "bastion@exemple.test",
		RacinesDeConfiance: pool,
		Delai:              5 * time.Second,
	}
	ctx, annule := context.WithTimeout(context.Background(), 5*time.Second)
	defer annule()
	err := s.Envoyer(ctx, "u@exemple.test", "sujet", "corps")
	if err == nil {
		t.Fatal("l'envoi aurait dû échouer faute de TLS")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.data != "" {
		t.Fatalf("un corps a été transmis en clair : %q", r.data)
	}
}
