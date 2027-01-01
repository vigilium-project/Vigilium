package gateway

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/vigilium-project/vigilium/internal/auth"
	"github.com/vigilium-project/vigilium/internal/confiance"
	"github.com/vigilium-project/vigilium/internal/db"
)

// TestTLSVNC vérifie la politique d'épinglage du chiffrement VeNCrypt côté passerelle : rien sans
// activation, refus tant qu'aucun certificat n'est épinglé, configuration d'épinglage une fois le
// certificat approuvé.
func TestTLSVNC(t *testing.T) {
	d, err := db.Open(filepath.Join(t.TempDir(), "b.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if _, err := d.Exec(`INSERT INTO machines(id,name,host,port,auth,kind,vnc_chiffre) VALUES
		(1,'clair','10.0.0.1',5900,'vnc','vnc',0),
		(2,'chiffre','10.0.0.2',5900,'vnc','vnc',1)`); err != nil {
		t.Fatal(err)
	}
	g := &Gateway{DB: d}
	ctx := context.Background()

	// Cible sans chiffrement : aucune configuration TLS, comportement en clair.
	if cfg, err := g.tlsVNC(ctx, &plan{machine: 1, kind: "vnc", host: "10.0.0.1", vncChiffre: false}); err != nil || cfg != nil {
		t.Fatalf("cible en clair : cfg=%v err=%v, voulu nil/nil", cfg, err)
	}

	// Cible chiffrée mais sans certificat épinglé : refus (rien n'est accepté par défaut).
	if _, err := g.tlsVNC(ctx, &plan{machine: 2, kind: "vnc", host: "10.0.0.2", vncChiffre: true}); !errors.Is(err, confiance.ErrVide) {
		t.Fatalf("cible chiffrée sans certificat : err=%v, voulu confiance.ErrVide", err)
	}

	// Après épinglage du certificat, la configuration TLS d'épinglage est construite.
	if _, err := d.Exec(`INSERT INTO machine_certs(machine_id,fingerprint,pinned_at) VALUES(2,?,0)`,
		"AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99"); err != nil {
		t.Fatal(err)
	}
	cfg, err := g.tlsVNC(ctx, &plan{machine: 2, kind: "vnc", host: "10.0.0.2", vncChiffre: true})
	if err != nil || cfg == nil {
		t.Fatalf("cible chiffrée avec certificat : cfg=%v err=%v, voulu une config non nil", cfg, err)
	}
	if cfg.VerifyConnection == nil || !cfg.InsecureSkipVerify {
		t.Fatal("la configuration TLS VNC doit épingler (VerifyConnection + InsecureSkipVerify)")
	}
}

// serveurVeNCrypt démarre un serveur VeNCrypt 0.2 jetable sur le bouclage : poignée RFB 3.8, propose
// le seul type VeNCrypt (19), négocie le sous-type X509None (260), puis présente le certificat donné
// au début de la poignée TLS (l'inspection la capture et l'interrompt). Rend le port d'écoute. Suit
// le protocole vérifié (berrange.com/~dan/vencrypt.txt + rfbproto §6.2.19).
func serveurVeNCrypt(t *testing.T, cert tls.Certificate) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				var tmp [12]byte
				if _, err := c.Write([]byte("RFB 003.008\n")); err != nil { // version serveur
					return
				}
				if _, err := io.ReadFull(c, tmp[:]); err != nil { // version client
					return
				}
				if _, err := c.Write([]byte{1, 19}); err != nil { // un type : VeNCrypt
					return
				}
				if _, err := io.ReadFull(c, tmp[:1]); err != nil || tmp[0] != 19 {
					return
				}
				if _, err := c.Write([]byte{0, 2}); err != nil { // VeNCrypt 0.2
					return
				}
				if _, err := io.ReadFull(c, tmp[:2]); err != nil { // version choisie par le client
					return
				}
				if _, err := c.Write([]byte{0}); err != nil { // ack version = OK
					return
				}
				sous := []byte{1, 0, 0, 0, 0} // un sous-type : X509None (260)
				binary.BigEndian.PutUint32(sous[1:], 260)
				if _, err := c.Write(sous); err != nil {
					return
				}
				if _, err := io.ReadFull(c, tmp[:4]); err != nil || binary.BigEndian.Uint32(tmp[:4]) != 260 {
					return
				}
				if _, err := c.Write([]byte{1}); err != nil { // ack sous-type non nul = continuer
					return
				}
				tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
				_ = tc.Handshake() // l'inspection capture le certificat puis interrompt la poignée
			}(c)
		}
	}()
	_, ps, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(ps)
	return port
}

// TestVNCEmpreinte vérifie l'inspection passerelle du certificat VeNCrypt d'une cible VNC : empreinte
// renvoyée avec le droit targets, refus sans ce droit, refus sans compte relié (qui donne le réseau).
func TestVNCEmpreinte(t *testing.T) {
	g, _ := gwWeb(t) // bouclage autorisé ; j'ajoute une cible VNC
	cert, feuille := certAutoSigne(t)
	port := serveurVeNCrypt(t, cert)
	if _, err := g.DB.Exec(`INSERT INTO accounts(id,name,username,networks,secret_enc,secret_pending_enc) VALUES(2,'c','adm','127.0.0.1/32',NULL,NULL)`); err != nil {
		t.Fatal(err)
	}
	if _, err := g.DB.Exec(`INSERT INTO machines(id,name,host,port,auth,allow_weak,kind,vnc_chiffre,account_id) VALUES(2,'poste','127.0.0.1',?,'none',0,'vnc',1,2)`, port); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`INSERT INTO users(id,name,display,pw_hash,created) VALUES(1,'u','U','x',0)`,
		`INSERT INTO user_roles VALUES(1,1)`, // rôle 1 : targets=2 (édition)
		`INSERT INTO users(id,name,display,pw_hash,created) VALUES(2,'u2','U2','x',0)`,
		`INSERT INTO user_roles VALUES(2,5)`, // rôle 5 : connect seul, pas de targets
	} {
		if _, err := g.DB.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	admin, err := auth.NewSession(context.Background(), g.DB, 1, auth.StageFull, "10.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	lecteur, err := auth.NewSession(context.Background(), g.DB, 2, auth.StageFull, "10.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	call := func(tok, corps string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/cible/empreinte-vnc", strings.NewReader(corps))
		if tok != "" {
			r.AddCookie(&http.Cookie{Name: Cookie, Value: tok})
		}
		w := httptest.NewRecorder()
		g.vncEmpreinte(w, r)
		return w
	}

	// Avec le droit targets : l'empreinte présentée par le serveur VeNCrypt est renvoyée.
	w := call(admin, `{"Machine":2}`)
	if w.Code != 200 {
		t.Fatalf("inspection : code %d, corps %s", w.Code, w.Body)
	}
	if !strings.Contains(w.Body.String(), confiance.Calculer(feuille).String()) {
		t.Fatalf("empreinte attendue absente : %s", w.Body.String())
	}
	if !strings.Contains(w.Body.String(), fmt.Sprintf(`"expire":%d`, feuille.NotAfter.Unix())) {
		t.Fatalf("date d'expiration absente : %s", w.Body.String())
	}
	// Sans le droit targets : refus 403.
	if w := call(lecteur, `{"Machine":2}`); w.Code != 403 {
		t.Fatalf("sans droit targets : code %d, attendu 403", w.Code)
	}
	// Sans compte relié (pas de réseau opposable) : refus 400, échec fermé.
	if _, err := g.DB.Exec(`UPDATE machines SET account_id=NULL WHERE id=2`); err != nil {
		t.Fatal(err)
	}
	if w := call(admin, `{"Machine":2}`); w.Code != 400 {
		t.Fatalf("sans compte relié : code %d, attendu 400", w.Code)
	}
}
