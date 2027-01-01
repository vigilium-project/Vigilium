package gateway

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/vigilium-project/vigilium/internal/audit"
	"github.com/vigilium-project/vigilium/internal/db"
	"github.com/vigilium-project/vigilium/internal/vault"
)

// certTestLocal fabrique un certificat auto-signé pour 127.0.0.1, rendu comme certificat TLS et comme PEM
// à épingler côté client.
func certTestLocal(t *testing.T) (tls.Certificate, string) {
	t.Helper()
	cle, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	modele := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "collecteur-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, &modele, &modele, &cle.PublicKey, cle)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	clePEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: mustMarshalEC(t, cle)})
	paire, err := tls.X509KeyPair(certPEM, clePEM)
	if err != nil {
		t.Fatal(err)
	}
	return paire, string(certPEM)
}

func mustMarshalEC(t *testing.T, cle *ecdsa.PrivateKey) []byte {
	t.Helper()
	b, err := x509.MarshalECPrivateKey(cle)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// messageSyslog : cadre par compte d'octets (RFC 5425) exact, priorité d'un refus = avertissement, corps
// JSON portant le numéro et l'empreinte.
func TestMessageSyslog(t *testing.T) {
	e := audit.Entry{ID: 7, TS: 1700000000, Actor: "alex", IP: "10.0.0.1", Event: "acces.refuse", Detail: "x", Prev: "p", Hash: "h"}
	m := string(messageSyslog("hote", e))
	sp := strings.IndexByte(m, ' ')
	if sp < 1 {
		t.Fatalf("pas de cadre : %q", m)
	}
	n, err := strconv.Atoi(m[:sp])
	if err != nil || n != len(m)-sp-1 {
		t.Errorf("compte d'octets %s, corps réel %d octets", m[:sp], len(m)-sp-1)
	}
	if !strings.HasPrefix(m[sp+1:], "<108>1 ") { // facility 13*8 + avertissement 4
		t.Errorf("priorité inattendue : %q", m[sp+1:sp+10])
	}
	for _, x := range []string{"acces.refuse", `"hash":"h"`, `"id":7`} {
		if !strings.Contains(m, x) {
			t.Errorf("corps sans %q : %q", x, m)
		}
	}
}

// dialSyslog refuse une adresse de collecteur non routable (boucle locale hors essais, lien-local,
// multicast) et laisse passer une adresse routable (qui échoue ensuite à se connecter, mais pas avec le
// motif « refusée »). Empêche un repointage du collecteur vers une adresse interne non routable.
func TestDialSyslogAdresse(t *testing.T) {
	ctx := context.Background()
	stub := func(g *Gateway, ips ...string) {
		g.resoudre = func(context.Context, string, string) ([]netip.Addr, error) {
			var out []netip.Addr
			for _, s := range ips {
				out = append(out, netip.MustParseAddr(s))
			}
			return out, nil
		}
	}
	refusee := func(t *testing.T, g *Gateway, ip string) {
		t.Helper()
		stub(g, ip)
		_, err := g.dialSyslog(ctx, syslogCfg{host: "collecteur", port: 6514})
		if err == nil || !strings.Contains(err.Error(), "refusée") {
			t.Errorf("%s devrait être refusée, err=%v", ip, err)
		}
	}
	g := &Gateway{} // AllowLoopback=false : la boucle locale est refusée
	refusee(t, g, "127.0.0.1")
	refusee(t, g, "169.254.1.1") // lien-local
	refusee(t, g, "ff02::1")     // multicast

	// Avec AllowLoopback (essais locaux), la boucle locale passe le filtre ; la connexion échoue ensuite
	// (personne n'écoute), mais pas avec le motif « refusée » : l'adresse n'est pas le point bloquant.
	gl := &Gateway{AllowLoopback: true}
	stub(gl, "127.0.0.1")
	if _, err := gl.dialSyslog(ctx, syslogCfg{host: "collecteur", port: 6514}); err != nil && strings.Contains(err.Error(), "refusée") {
		t.Errorf("boucle locale autorisée par le filtre avec AllowLoopback, err=%v", err)
	}
}

// pousserSyslog : recopie vers un collecteur TLS (certificat épinglé), avance envoye au dernier id envoyé,
// et n'envoie rien une seconde fois.
func TestPousserSyslog(t *testing.T) {
	ctx := context.Background()
	d, err := db.Open(filepath.Join(t.TempDir(), "b.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	v, _ := vault.FromKey(vault.NewKey())
	// Collecteur d'essai sur la boucle locale : AllowLoopback (essais locaux), comme en production la
	// boucle locale est refusée pour un collecteur.
	g := &Gateway{DB: d, Vault: v, AllowLoopback: true}

	if err := audit.Log(ctx, d, "alex", "10.0.0.1", "test.un", "detail un"); err != nil {
		t.Fatal(err)
	}
	if err := audit.Log(ctx, d, "sacha", "10.0.0.2", "acces.refuse", "detail deux"); err != nil {
		t.Fatal(err)
	}

	cert, caPEM := certTestLocal(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	recu := make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 8192)
		var acc []byte
		for {
			n, err := c.Read(buf)
			acc = append(acc, buf[:n]...)
			if err != nil || strings.Count(string(acc), "\ufeff") >= 2 {
				break
			}
		}
		recu <- string(acc)
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	if _, err := d.ExecContext(ctx, `UPDATE syslog SET enabled=1,host=?,port=?,ca_cert=? WHERE id=1`, host, port, caPEM); err != nil {
		t.Fatal(err)
	}

	if err := g.pousserSyslog(ctx); err != nil {
		t.Fatalf("pousserSyslog : %v", err)
	}
	select {
	case got := <-recu:
		if !strings.Contains(got, "test.un") || !strings.Contains(got, "acces.refuse") {
			t.Errorf("les deux lignes attendues, reçu : %q", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("aucune ligne reçue par le collecteur")
	}

	var envoye int64
	if err := d.QueryRow(`SELECT envoye FROM syslog WHERE id=1`).Scan(&envoye); err != nil {
		t.Fatal(err)
	}
	if envoye != 2 {
		t.Fatalf("envoye=%d, attendu 2", envoye)
	}

	// Deuxième tour : rien de nouveau, aucune connexion n'est même ouverte (le collecteur est fermé).
	ln.Close()
	if err := g.pousserSyslog(ctx); err != nil {
		t.Fatalf("deuxième tour sans nouvelle ligne devrait réussir : %v", err)
	}
}
