package gateway

import (
	"bytes"
	"context"
	"database/sql"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/pquerna/otp/totp"

	"github.com/vigilium-project/vigilium/internal/access"
	"github.com/vigilium-project/vigilium/internal/audit"
	"github.com/vigilium-project/vigilium/internal/auth"
	"github.com/vigilium-project/vigilium/internal/db"
	"github.com/vigilium-project/vigilium/internal/vault"
)

type env struct {
	t    *testing.T
	d    *sql.DB
	g    *Gateway
	srv  *httptest.Server
	got  chan []byte // octets reçus par le poste simulé
	tok  string
	port int
}

func (e *env) exec(q string, a ...any) {
	e.t.Helper()
	if _, err := e.d.Exec(q, a...); err != nil {
		e.t.Fatal(q, err)
	}
}

// Poste simulé : VNC sans mot de passe, envoie « IMG » puis lit.
func (e *env) target() {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { l.Close() })
	e.port = l.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				b := make([]byte, 12)
				io.WriteString(c, "RFB 003.008\n")
				io.ReadFull(c, b)
				c.Write([]byte{1, 1})
				io.ReadFull(c, b[:1])
				c.Write([]byte{0, 0, 0, 0})
				io.ReadFull(c, b[:1])
				c.Write(append(make([]byte, 20), 0, 0, 0, 1, 'x'))
				io.WriteString(c, "IMG")
				for {
					b := make([]byte, 256)
					n, err := c.Read(b)
					if err != nil {
						return
					}
					e.got <- b[:n]
				}
			}()
		}
	}()
}

func setup(t *testing.T) *env {
	d, err := db.Open(filepath.Join(t.TempDir(), "b.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	v, _ := vault.FromKey(vault.NewKey())
	e := &env{t: t, d: d, got: make(chan []byte, 10)}
	e.g = &Gateway{DB: d, Vault: v, RecDir: t.TempDir(), AllowLoopback: true, Poll: 30 * time.Millisecond}
	if err := os.Chmod(e.g.RecDir, 0o700); err != nil { // comme en service : à la passerelle seule
		t.Fatal(err)
	}
	e.srv = httptest.NewServer(e.g.Handler())
	t.Cleanup(e.srv.Close)
	e.target()
	for i, n := range []string{"alex", "sacha", "morgan"} {
		e.exec(`INSERT INTO users(id,name,display,pw_hash,created) VALUES(?,?,?,'x',0)`, i+1, n, n)
	}
	e.exec(`INSERT INTO user_roles VALUES(1,5),(2,5),(3,5)`)
	e.exec(`INSERT INTO ugroups VALUES(1,'support'),(2,'approbateurs')`)
	e.exec(`INSERT INTO ugroup_members VALUES(1,1),(2,2),(2,3)`)
	e.exec(`INSERT INTO machines(id,name,host,port,auth,allow_weak) VALUES(1,'POSTE','127.0.0.1',?,'none',0),(2,'AUTRE','127.0.0.1',?,'none',0)`, e.port, e.port)
	e.exec(`INSERT INTO mgroups(id,name) VALUES(1,'postes')`)
	e.exec(`INSERT INTO mgroup_members VALUES(1,1)`)
	e.exec(`INSERT INTO grants(id,name,ugroup_id,mgroup_id,timeframe_id) VALUES(1,'g',1,1,1)`)
	e.tok, err = auth.NewSession(context.Background(), d, 1, auth.StageFull, "10.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func (e *env) ticket(machine int, req any) string {
	k := auth.Token()
	a := acces{hash: auth.Hash(k), session: auth.Hash(e.tok), personne: 1, machine: int64(machine), grant: 1, expire: time.Now().Unix() + 15}
	e.exec(`INSERT INTO tickets(hash,web_hash,machine_id,grant_id,request_id,reason,mfa,expires,preuve) VALUES(?,?,?,1,?,'',0,?,?)`,
		a.hash, a.session, machine, req, a.expire, e.g.sceller(e.g.contexteBref("ticket", a)))
	return k
}

func (e *env) dial(ticket, origin string) (*websocket.Conn, *http.Response, error) {
	h := http.Header{"Cookie": {Cookie + "=" + e.tok}, "X-Bastion-Client": {"10.0.0.1"}}
	if origin != "" {
		h.Set("Origin", origin)
	}
	return websocket.Dial(context.Background(), e.srv.URL+"/ws/vnc?ticket="+ticket, &websocket.DialOptions{HTTPHeader: h})
}

// open va jusqu'à l'image et rend la connexion.
func (e *env) open(ticket string) (net.Conn, *websocket.Conn) {
	e.t.Helper()
	ws, _, err := e.dial(ticket, "")
	if err != nil {
		e.t.Fatal(err)
	}
	c := websocket.NetConn(context.Background(), ws, websocket.MessageBinary)
	c.SetDeadline(time.Now().Add(5 * time.Second))
	b := make([]byte, 64)
	step := func(n int, send string) {
		if _, err := io.ReadFull(c, b[:n]); err != nil {
			e.t.Fatal(err)
		}
		if _, err := io.WriteString(c, send); err != nil {
			e.t.Fatal(err)
		}
	}
	step(12, "RFB 003.008\n")
	step(2, "\x01")
	step(4, "\x01")
	step(25+3, "")
	if string(b[25:28]) != "IMG" {
		e.t.Fatalf("image %q", b[:28])
	}
	return c, ws
}

func (e *env) refused(ticket, want string) {
	e.t.Helper()
	ws, _, err := e.dial(ticket, "")
	if err != nil {
		if !strings.Contains(err.Error(), "403") {
			e.t.Fatal(err)
		}
		return
	}
	ctx, c := context.WithTimeout(context.Background(), 5*time.Second)
	defer c()
	_, _, err = ws.Read(ctx)
	if err == nil || !strings.Contains(err.Error(), want) {
		e.t.Fatalf("attendu %q, reçu %v", want, err)
	}
}

func (e *env) closed(c net.Conn, want string) error {
	e.t.Helper()
	b := make([]byte, 100)
	var err error
	for err == nil {
		_, err = c.Read(b)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		var r string
		e.d.QueryRow(`SELECT end_reason FROM vnc_sessions ORDER BY id DESC LIMIT 1`).Scan(&r)
		if strings.Contains(r, want) {
			return err
		}
		if time.Now().After(deadline) {
			e.t.Fatalf("fin %q, attendu %q (%v)", r, want, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestViewOnlyEndToEndAndRecording(t *testing.T) {
	e := setup(t)
	c, _ := e.open(e.ticket(1, nil))
	// Un client brut (sans le navigateur) tente clavier, souris et presse-papiers sur une
	// autorisation en lecture seule : la passerelle doit tout retenir et ne transmettre que l'image.
	c.Write([]byte{4, 1, 0, 0, 0, 0, 0, 97})               // touche
	c.Write([]byte{5, 1, 0, 100, 0, 100})                  // souris, bouton enfoncé
	c.Write([]byte{6, 0, 0, 0, 0, 0, 0, 3, 'a', 'b', 'c'}) // presse-papiers
	c.Write([]byte{3, 1, 0, 0, 0, 0, 0, 1, 0, 1})          // demande d'image : la seule permise
	if b := <-e.got; b[0] != 3 {
		t.Fatalf("le poste a reçu une entrée interdite : %v", b)
	}
	c.Close()
	e.closed(c, "utilisateur")
	name := "vnc-1.rec"
	raw, err := os.ReadFile(filepath.Join(e.g.RecDir, name))
	if err != nil || bytes.Contains(raw, []byte("IMG")) {
		t.Fatal("enregistrement absent ou en clair", err)
	}
	var all []byte
	add := func(b []byte) error { all = append(all, b...); return nil }
	for i := 0; ; i++ { // la fermeture du fichier suit de peu la fin en base
		if err = e.g.Vault.Replay(name, bytes.NewReader(raw), add); err == nil || i > 100 {
			break
		}
		time.Sleep(10 * time.Millisecond)
		all = nil
		raw, _ = os.ReadFile(filepath.Join(e.g.RecDir, name))
	}
	if err != nil || !bytes.Contains(all, []byte("IMG")) {
		t.Fatal(err)
	}
	if e.g.Vault.Replay(name, bytes.NewReader(raw[:len(raw)-60]), add) == nil {
		t.Fatal("troncature non détectée")
	}
	if e.g.Vault.Replay("vnc-2.rec", bytes.NewReader(raw), add) == nil {
		t.Fatal("substitution non détectée")
	}
	if _, err := audit.Verify(context.Background(), e.d); err != nil {
		t.Fatal(err)
	}
}

func TestTickets(t *testing.T) {
	e := setup(t)
	k := e.ticket(1, nil)
	c, _ := e.open(k)
	defer c.Close()
	e.refused(k, "refus") // déjà utilisé
	e.refused("faux", "refus")
	e.refused(e.ticket(2, nil), "refus") // machine hors du groupe
	k = e.ticket(1, nil)
	e.exec(`UPDATE tickets SET expires=1`)
	e.refused(k, "refus")
	// Ticket d'une autre session.
	k = e.ticket(1, nil)
	mine := e.tok
	e.tok, _ = auth.NewSession(context.Background(), e.d, 1, auth.StageFull, "")
	e.refused(k, "refus")
	// Session pas encore validée par TOTP.
	e.tok, _ = auth.NewSession(context.Background(), e.d, 1, auth.StageMFA, "")
	e.refused(e.ticket(1, nil), "refus")
	e.tok = mine
	// Autre site web.
	if _, _, err := e.dial(e.ticket(1, nil), "https://pirate.example"); err == nil {
		t.Fatal("origine étrangère acceptée")
	}
}

func TestRevocation(t *testing.T) {
	for want, q := range map[string]string{
		"administrateur": `UPDATE vnc_sessions SET kill=1`,
		"droits":         `DELETE FROM ugroup_members WHERE user_id=1`,
		"portail":        `DELETE FROM web_sessions`,
		"horaire":        `UPDATE timeframes SET hours='0,0,0,0,0,0,0'`,
	} {
		t.Run(want, func(t *testing.T) {
			e := setup(t)
			c, _ := e.open(e.ticket(1, nil))
			e.exec(q)
			if err := e.closed(c, want); !strings.Contains(err.Error(), want) {
				t.Fatalf("motif non transmis au navigateur : %v", err)
			}
		})
	}
	t.Run("compte désactivé", func(t *testing.T) {
		e := setup(t)
		c, _ := e.open(e.ticket(1, nil))
		e.exec(`UPDATE users SET disabled=1 WHERE id=1`)
		e.closed(c, "portail")
	})
}

func TestTargetAddresses(t *testing.T) {
	g := &Gateway{}
	p := &plan{mode: "mslogon", networks: "10.0.0.0/8, 192.168.1.0/24"}
	for ip, want := range map[string]bool{"10.2.3.4": true, "192.168.1.9": true, "192.168.2.9": false, "8.8.8.8": false,
		"127.0.0.1": false, "169.254.169.254": false, "::1": false, "0.0.0.0": false} {
		if got := g.allowed(netip.MustParseAddr(ip), p); got != want {
			t.Errorf("%s: %v", ip, got)
		}
	}
	p.mode = "none"
	if g.allowed(netip.MustParseAddr("127.0.0.1"), p) || g.allowed(netip.MustParseAddr("169.254.169.254"), p) {
		t.Error("adresse locale permise")
	}
}

func TestSecretBoundToAccount(t *testing.T) {
	v, _ := vault.FromKey(vault.NewKey())
	box := v.Seal(vault.AccountContext(1, "svc", "10.0.0.0/8"), []byte("s"))
	for _, c := range []string{vault.AccountContext(2, "svc", "10.0.0.0/8"), vault.AccountContext(1, "svc", "0.0.0.0/0")} {
		if _, err := v.Open(c, box); err == nil {
			t.Fatal("secret lisible hors de son contexte")
		}
	}
}

func TestTOTP(t *testing.T) {
	e := setup(t)
	post := func(path, js string) (int, string) {
		r, err := http.Post(e.srv.URL+path, "application/json", strings.NewReader(js))
		if err != nil {
			t.Fatal(err)
		}
		defer r.Body.Close()
		b, _ := io.ReadAll(r.Body)
		return r.StatusCode, string(b)
	}
	_, b := post("/totp/begin", `{"User":1}`)
	secret := strings.Split(strings.Split(b, `"secret":"`)[1], `"`)[0]
	code, _ := totp.GenerateCode(secret, time.Now())
	if s, b := post("/totp/verify", `{"User":1,"Code":"`+code+`"}`); s != 200 {
		t.Fatal(s, b)
	}
	if s, _ := post("/totp/verify", `{"User":1,"Code":"`+code+`"}`); s != 401 {
		t.Fatal("code rejoué accepté")
	}
	if s, _ := post("/totp/begin", `{"User":1}`); s != 409 {
		t.Fatal("TOTP réinitialisable sans administrateur")
	}
	last := 0
	for range 8 {
		last, _ = post("/totp/verify", `{"User":1,"Code":"000000"}`)
	}
	if last != 429 {
		t.Fatal("essais illimités", last)
	}
	// Compte sans TOTP : refus clair, et non une erreur interne. Aucun essai n'est décompté.
	for range 8 {
		if s, b := post("/totp/verify", `{"User":2,"Code":"000000"}`); s != 403 || !strings.Contains(b, "aucun code TOTP") {
			t.Fatal("compte sans TOTP", s, b)
		}
	}
	if s, _ := post("/account/secret", `{"Account":1,"Secret":"x"}`); s != 403 {
		t.Fatal("secret modifiable sans session", s)
	}
}

func TestAuditTamper(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	for _, x := range []string{"a", "b", "c"} {
		if err := audit.Log(ctx, e.d, x, "", "e", ""); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.d.Exec(`UPDATE audit SET actor='z' WHERE id=2`); err == nil {
		t.Fatal("journal modifiable")
	}
	e.exec(`DROP TRIGGER audit_no_update`)
	e.exec(`UPDATE audit SET actor='z' WHERE id=2`)
	if _, err := audit.Verify(ctx, e.d); err == nil {
		t.Fatal("modification non détectée")
	}
}

func TestRolesAndHours(t *testing.T) {
	if access.Conflict(map[string]int{"grants": 2, "roles": 2}) == nil || access.Conflict(map[string]int{"recordings": 1, "connect": 2}) == nil {
		t.Error("cumul accepté")
	}
	tue := time.Date(2026, 12, 22, 7, 0, 0, 0, time.UTC)
	h := "524160,524160,524160,524160,524160,0,0"
	for _, c := range []struct {
		at   time.Time
		want bool
	}{{tue, true}, {tue.Add(-time.Minute), false}, {tue.Add(12 * time.Hour), false}, {tue.Add(11*time.Hour + 59*time.Minute), true}, {tue.AddDate(0, 0, 4), false}} {
		if access.InHours(h, c.at) != c.want {
			t.Error(c.at)
		}
	}
	if access.InHours("oups", tue) {
		t.Error("format invalide accepté")
	}
}

// cibleFTServie démarre un poste simulé : poignée VNC sans mot de passe puis le serveur de transfert
// fourni. Renvoie son port.
func (e *env) cibleFTServie(servir func(net.Conn)) int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				if poigneeUltra(c) {
					servir(c)
				}
			}()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

// poigneeUltra joue la poignée d'un poste UltraVNC sans mot de passe : il propose le type de
// sécurité UltraVNC (17), ce qui fait que rfb.Connect renvoie ultra=true, puis enchaîne sur
// « sans authentification » (secNone). Sans crypto : suffisant pour les tests de transfert.
func poigneeUltra(c net.Conn) bool {
	b := make([]byte, 12)
	io.WriteString(c, "RFB 003.008\n")
	if _, err := io.ReadFull(c, b); err != nil {
		return false
	}
	c.Write([]byte{2, 17, 1}) // propose secUltra(17) et secNone(1) -> ultra=true
	if _, err := io.ReadFull(c, b[:1]); err != nil {
		return false // le client choisit secUltra
	}
	c.Write([]byte{0xFF, 0xFF, 0xFF, 0xFF}) // resultMore : nouveau tour de types
	c.Write([]byte{1, 1})                   // tour 2 : secNone
	if _, err := io.ReadFull(c, b[:1]); err != nil {
		return false // le client choisit secNone
	}
	c.Write([]byte{0, 0, 0, 0}) // SecurityResult OK
	if _, err := io.ReadFull(c, b[:1]); err != nil {
		return false // ClientInit
	}
	c.Write(append(make([]byte, 20), 0, 0, 0, 1, 'x')) // ServerInit
	return true
}

// cibleSimple démarre un poste VNC simple (pas UltraVNC) : rfb.Connect renvoie ultra=false. Sert à
// vérifier que le transfert est refusé tôt sur un poste sans l'extension UltraVNC.
func (e *env) cibleSimple() int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				b := make([]byte, 12)
				io.WriteString(c, "RFB 003.008\n")
				io.ReadFull(c, b)
				c.Write([]byte{1, 1}) // secNone seul : aucun type UltraVNC
				io.ReadFull(c, b[:1])
				c.Write([]byte{0, 0, 0, 0})
				io.ReadFull(c, b[:1])
				c.Write(append(make([]byte, 20), 0, 0, 0, 1, 'x'))
				// Un poste simple ne répond pas au transfert : on laisse la connexion ouverte.
				io.Copy(io.Discard, c)
			}()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}
