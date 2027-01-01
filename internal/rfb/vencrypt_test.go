package rfb

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"testing"
	"time"
)

// certAutoSigne fabrique un certificat de test et rend son empreinte SHA-256 (sur le DER), pour
// l'épinglage.
func certAutoSigne(t *testing.T) (tls.Certificate, [32]byte) {
	t.Helper()
	cle, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "cible-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &cle.PublicKey, cle)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: cle}, sha256.Sum256(der)
}

// configEpingle imite la politique de la passerelle : pas de PKI, on épingle nous-mêmes le
// certificat de la cible par son empreinte.
func configEpingle(pin [32]byte) *tls.Config {
	return &tls.Config{
		InsecureSkipVerify: true, // on ne valide pas par la PKI ; VerifyConnection épingle
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 || sha256.Sum256(cs.PeerCertificates[0].Raw) != pin {
				return errors.New("certificat de la cible non épinglé")
			}
			return nil
		},
	}
}

// serveurVeNCrypt joue le rôle d'un serveur VeNCrypt 0.2 pour les tests : il annonce la version
// versionMineure, propose sousTypes, puis (si le client a choisi) passe en TLS et renvoie en écho
// ce qu'il reçoit.
func serveurVeNCrypt(conn net.Conn, sousTypes []uint32, cert tls.Certificate, ackSousType bool, versionMineure byte) {
	defer conn.Close()
	if _, err := conn.Write([]byte{0, versionMineure}); err != nil {
		return
	}
	var cv [2]byte
	if _, err := io.ReadFull(conn, cv[:]); err != nil {
		return
	}
	if versionMineure < 2 {
		return // le client abandonne (0.0)
	}
	if _, err := conn.Write([]byte{0}); err != nil { // acquittement de version : 0 = OK
		return
	}
	buf := []byte{byte(len(sousTypes))}
	for _, s := range sousTypes {
		buf = binary.BigEndian.AppendUint32(buf, s)
	}
	if _, err := conn.Write(buf); err != nil {
		return
	}
	var ch [4]byte
	if _, err := io.ReadFull(conn, ch[:]); err != nil {
		return
	}
	if ackSousType {
		if _, err := conn.Write([]byte{1}); err != nil { // acquittement du sous-type : non nul = OK
			return
		}
	}
	tc := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{cert}})
	if err := tc.Handshake(); err != nil {
		return
	}
	b := make([]byte, 64)
	n, err := tc.Read(b)
	if err != nil {
		return
	}
	tc.Write(b[:n])
}

func TestNegocierVeNCryptX509Vnc(t *testing.T) {
	cert, pin := certAutoSigne(t)
	cli, srv := net.Pipe()
	defer cli.Close()
	cli.SetDeadline(time.Now().Add(5 * time.Second))
	go serveurVeNCrypt(srv, []uint32{vncryptX509None, vncryptX509Vnc}, cert, true, 2)

	conn, interne, err := negocierVeNCrypt(cli, Options{Password: "motdepasse", TLS: configEpingle(pin)})
	if err != nil {
		t.Fatalf("négociation : %v", err)
	}
	if interne != secVNC {
		t.Fatalf("type interne = %d, voulu secVNC (%d)", interne, secVNC)
	}
	// Le canal doit être chiffré et fonctionner de bout en bout.
	if _, err := conn.Write([]byte("bonjour")); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 7)
	if _, err := io.ReadFull(conn, b); err != nil {
		t.Fatal(err)
	}
	if string(b) != "bonjour" {
		t.Fatalf("écho = %q", b)
	}
}

func TestNegocierVeNCryptX509NoneSansMotDePasse(t *testing.T) {
	cert, pin := certAutoSigne(t)
	cli, srv := net.Pipe()
	defer cli.Close()
	cli.SetDeadline(time.Now().Add(5 * time.Second))
	go serveurVeNCrypt(srv, []uint32{vncryptX509None, vncryptX509Vnc}, cert, true, 2)

	_, interne, err := negocierVeNCrypt(cli, Options{TLS: configEpingle(pin)})
	if err != nil {
		t.Fatalf("négociation : %v", err)
	}
	if interne != secNone {
		t.Fatalf("type interne = %d, voulu secNone (%d)", interne, secNone)
	}
}

func TestNegocierVeNCryptRefuseAnonyme(t *testing.T) {
	cert, pin := certAutoSigne(t)
	cli, srv := net.Pipe()
	defer cli.Close()
	cli.SetDeadline(time.Now().Add(5 * time.Second))
	// Sous-types « TLS » sans certificat X509 (cible non authentifiée) : doivent être refusés.
	go serveurVeNCrypt(srv, []uint32{257, 258}, cert, true, 2)

	_, _, err := negocierVeNCrypt(cli, Options{Password: "motdepasse", TLS: configEpingle(pin)})
	if err == nil {
		t.Fatal("un sous-type anonyme (sans certificat) a été accepté")
	}
	var r Refused
	if !errors.As(err, &r) {
		t.Fatalf("erreur = %v, voulu Refused", err)
	}
}

func TestNegocierVeNCryptCertNonEpingle(t *testing.T) {
	cert, _ := certAutoSigne(t)
	_, autrePin := certAutoSigne(t) // on épingle un AUTRE certificat
	cli, srv := net.Pipe()
	defer cli.Close()
	cli.SetDeadline(time.Now().Add(5 * time.Second))
	go serveurVeNCrypt(srv, []uint32{vncryptX509Vnc}, cert, true, 2)

	if _, _, err := negocierVeNCrypt(cli, Options{Password: "motdepasse", TLS: configEpingle(autrePin)}); err == nil {
		t.Fatal("un certificat non épinglé a été accepté")
	}
}

func TestNegocierVeNCryptVersionAncienne(t *testing.T) {
	cert, pin := certAutoSigne(t)
	cli, srv := net.Pipe()
	defer cli.Close()
	cli.SetDeadline(time.Now().Add(5 * time.Second))
	go serveurVeNCrypt(srv, []uint32{vncryptX509Vnc}, cert, true, 1) // version 0.1

	_, _, err := negocierVeNCrypt(cli, Options{Password: "motdepasse", TLS: configEpingle(pin)})
	var r Refused
	if !errors.As(err, &r) {
		t.Fatalf("erreur = %v, voulu Refused", err)
	}
}

func TestInspecterVeNCrypt(t *testing.T) {
	cert, pin := certAutoSigne(t)
	cli, srv := net.Pipe()
	defer cli.Close()
	cli.SetDeadline(time.Now().Add(5 * time.Second))
	go func() {
		srv.Write([]byte("RFB 003.008\n")) // version serveur
		var cv [12]byte
		io.ReadFull(srv, cv[:])           // version client
		srv.Write([]byte{1, secVeNCrypt}) // un seul type de sécurité proposé : VeNCrypt
		var pick [1]byte
		io.ReadFull(srv, pick[:]) // type retenu par le client
		serveurVeNCrypt(srv, []uint32{vncryptX509None}, cert, true, 2)
	}()

	var feuille *x509.Certificate
	capture := &tls.Config{
		InsecureSkipVerify: true, // test : capture du certificat présenté (fichier de test, non scanné)
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) > 0 {
				feuille = cs.PeerCertificates[0]
			}
			return nil
		},
	}
	if err := InspecterVeNCrypt(cli, capture); err != nil {
		t.Fatalf("inspection : %v", err)
	}
	if feuille == nil || sha256.Sum256(feuille.Raw) != pin {
		t.Fatal("le certificat inspecté ne correspond pas à celui présenté par la cible")
	}
}
