package gateway

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/vigilium-project/vigilium/internal/access"
	"github.com/vigilium-project/vigilium/internal/auth"
	"github.com/vigilium-project/vigilium/internal/confiance"
	"github.com/vigilium-project/vigilium/internal/db"
	"github.com/vigilium-project/vigilium/internal/vault"
)

// certAutoSigne fabrique un certificat auto-signé jetable (comme ceux des consoles BMC) et rend
// la paire TLS servie et la feuille (pour calculer son empreinte).
func certAutoSigne(t *testing.T) (tls.Certificate, *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "console"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, leaf
}

// serveurTLSWeb démarre un serveur TLS jetable sur le bouclage, présente le certificat donné, déroule
// le handshake puis ferme. Il rend le port d'écoute.
func serveurTLSWeb(t *testing.T, cert tls.Certificate) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tln := tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	t.Cleanup(func() { tln.Close() })
	go func() {
		for {
			c, err := tln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				if tc, ok := c.(*tls.Conn); ok {
					_ = tc.Handshake()
				}
			}(c)
		}
	}()
	_, ps, _ := net.SplitHostPort(tln.Addr().String())
	port, _ := strconv.Atoi(ps)
	return port
}

// gwWeb construit une passerelle de test minimale (base + bouclage autorisé) et un plan vers une
// machine cible sur le bouclage, réseau du compte = 127.0.0.1/32.
func gwWeb(t *testing.T) (*Gateway, *plan) {
	t.Helper()
	d, err := db.Open(filepath.Join(t.TempDir(), "b.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	if _, err := d.Exec(`INSERT INTO machines(id,name,host,port,auth,allow_weak,kind,scheme) VALUES(1,'console','127.0.0.1',443,'none',0,'web','https')`); err != nil {
		t.Fatal(err)
	}
	g := &Gateway{DB: d, AllowLoopback: true}
	p := &plan{sess: &auth.Session{Name: "alex"}, machine: 1, host: "127.0.0.1", networks: "127.0.0.1/32"}
	return g, p
}

func (g *Gateway) pinCert(t *testing.T, machineID int64, e confiance.Empreinte) {
	t.Helper()
	if _, err := g.DB.Exec(`INSERT INTO machine_certs(machine_id,fingerprint,pinned_at) VALUES(?,?,?)`,
		machineID, e.String(), time.Now().Unix()); err != nil {
		t.Fatal(err)
	}
}

// gwWebAutz prépare une passerelle avec un utilisateur, une autorisation web (droit WebHTTPS + compte
// avec réseaux) et une session portail pleine. Elle rend la passerelle, le jeton de session portail
// (cookie) et une fonction pour miner un jeton de session web lié à cette session.
func gwWebAutz(t *testing.T) (*Gateway, string, func(hashSess string, grant int64, expires int64, kill int64) string) {
	t.Helper()
	d, err := db.Open(filepath.Join(t.TempDir(), "b.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	stmts := []string{
		`INSERT INTO users(id,name,display,pw_hash,created) VALUES(1,'u','U','x',0)`,
		`INSERT INTO user_roles VALUES(1,5)`, // rôle Utilisateur : droit connect niveau 2
		`INSERT INTO ugroups VALUES(1,'g')`,
		`INSERT INTO ugroup_members VALUES(1,1)`,
		`INSERT INTO mgroups(id,name) VALUES(1,'m')`,
		`INSERT INTO machines(id,name,host,port,auth,allow_weak,kind,scheme) VALUES(1,'console','127.0.0.1',443,'none',0,'web','https')`,
		`INSERT INTO mgroup_members VALUES(1,1)`,
		`INSERT INTO accounts(id,name,username,networks,secret_enc,secret_pending_enc) VALUES(1,'compte','admin','127.0.0.1/32',NULL,NULL)`,
		// grant 1 : droit WebHTTPS (512) + compte. grant 2 : sans WebHTTPS (VNC seul).
		`INSERT INTO grants(id,name,ugroup_id,mgroup_id,timeframe_id,features,account_id) VALUES(1,'web',1,1,1,512,1)`,
		`INSERT INTO grants(id,name,ugroup_id,mgroup_id,timeframe_id,features,account_id) VALUES(2,'vnc',1,1,1,1,1)`,
	}
	for _, q := range stmts {
		if _, err := d.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	tok, err := auth.NewSession(context.Background(), d, 1, auth.StageFull, "10.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	v, _ := vault.FromKey(vault.NewKey())
	g := &Gateway{DB: d, Vault: v, AllowLoopback: true}
	miner := func(hashSess string, grant, expires, kill int64) string {
		jeton := auth.Token()
		if _, err := d.Exec(`INSERT INTO web_tokens(hash,web_hash,machine_id,grant_id,started,expires,kill) VALUES(?,?,1,?,?,?,?)`,
			auth.Hash(jeton), hashSess, grant, time.Now().Unix(), expires, kill); err != nil {
			t.Fatal(err)
		}
		g.resceller(t, d)
		return jeton
	}
	return g, tok, miner
}

// reqWeb construit une requête /web/ portant le cookie de session portail et le cookie du jeton de
// session web (le jeton voyage par cookie, pas en query).
func reqWeb(cookie, jeton string) *http.Request {
	r := httptest.NewRequest("GET", "/web/", nil)
	r.Host = "console.bastion.test"
	r.Header.Set("Origin", "https://console.bastion.test")
	r.AddCookie(&http.Cookie{Name: Cookie, Value: cookie})
	r.AddCookie(&http.Cookie{Name: WebCookie, Value: jeton})
	return r
}

// TestWebAutoriserSansCompte : une autorisation web SANS compte cible s'appuie sur la plage réseau
// globale de la passerelle pour l'anti-SSRF. Plage absente = refus (fail-closed) ; plage présente =
// accepté, p.networks renseigné depuis la plage globale et aucun secret chargé (l'utilisateur
// s'authentifie lui-même sur la console de l'équipement).
func TestWebAutoriserSansCompte(t *testing.T) {
	g, cookie, miner := gwWebAutz(t)
	hashSess := auth.Hash(cookie)
	now := time.Now().Unix()
	ctx := context.Background()

	// L'autorisation web n'a plus de compte cible.
	if _, err := g.DB.Exec(`UPDATE grants SET account_id=NULL WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	// Aucune plage globale configurée : refus clair (fail-closed), pas d'accès ouvert au hasard.
	if _, err := g.webAutoriser(ctx, reqWeb(cookie, miner(hashSess, 1, now+3600, 0))); err == nil {
		t.Fatal("web sans compte et sans plage globale : un refus était attendu")
	}
	// Plage globale configurée : acceptée, anti-SSRF sur cette plage, aucun secret.
	g.ReseauxGlobal = "192.168.0.0/16"
	p, err := g.webAutoriser(ctx, reqWeb(cookie, miner(hashSess, 1, now+3600, 0)))
	if err != nil {
		t.Fatalf("web sans compte avec plage globale refusé : %v", err)
	}
	if p.networks != "192.168.0.0/16" {
		t.Fatalf("réseaux attendus depuis la plage globale, obtenu %q", p.networks)
	}
	if len(p.secret) != 0 {
		t.Fatal("aucun secret ne doit être chargé pour le web")
	}
}

// TestWebAutoriser : un jeton de session web valide est accepté (plan chargé avec la machine et les
// réseaux du compte) ; un jeton expiré, tué (coupure admin), ou lié à une autorisation sans droit
// WebHTTPS est refusé ; une session portail absente est refusée.
func TestWebAutoriser(t *testing.T) {
	g, cookie, miner := gwWebAutz(t)
	hashSess := auth.Hash(cookie)
	now := time.Now().Unix()
	ctx := context.Background()

	// Jeton valide : accepté, plan renseigné (machine, réseaux du compte pour l'anti-SSRF).
	jeton := miner(hashSess, 1, now+3600, 0)
	p, err := g.webAutoriser(ctx, reqWeb(cookie, jeton))
	if err != nil {
		t.Fatalf("jeton valide refusé : %v", err)
	}
	if p.machine != 1 || p.networks != "127.0.0.1/32" || p.host != "127.0.0.1" {
		t.Fatalf("plan mal renseigné : machine=%d networks=%q host=%q", p.machine, p.networks, p.host)
	}
	if len(p.secret) != 0 {
		t.Fatal("le secret ne doit pas être chargé pour le web")
	}

	// Jeton expiré.
	if _, err := g.webAutoriser(ctx, reqWeb(cookie, miner(hashSess, 1, now-1, 0))); !errors.Is(err, access.ErrDenied) {
		t.Fatalf("jeton expiré : err = %v, attendu ErrDenied", err)
	}
	// Jeton tué (coupure administrateur).
	if _, err := g.webAutoriser(ctx, reqWeb(cookie, miner(hashSess, 1, now+3600, 1))); !errors.Is(err, access.ErrDenied) {
		t.Fatalf("jeton tué : err = %v, attendu ErrDenied", err)
	}
	// Cible non Web : le relais web est refusé (l'accès est décidé par le TYPE de la cible, pas par
	// un bit d'autorisation).
	if _, err := g.DB.Exec(`UPDATE machines SET kind='vnc' WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	if _, err := g.webAutoriser(ctx, reqWeb(cookie, miner(hashSess, 1, now+3600, 0))); !errors.Is(err, access.ErrDenied) {
		t.Fatalf("cible non Web : err = %v, attendu ErrDenied", err)
	}
	if _, err := g.DB.Exec(`UPDATE machines SET kind='web' WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	// Jeton inexistant.
	if _, err := g.webAutoriser(ctx, reqWeb(cookie, "inexistant")); !errors.Is(err, access.ErrDenied) {
		t.Fatalf("jeton inexistant : err = %v, attendu ErrDenied", err)
	}
	// La console étant servie en cross-origin, le cookie de session du portail n'est plus requis.
	// Mais si la session référencée est déconnectée (ligne web_sessions supprimée, ce qui efface en
	// cascade ses jetons web), le porteur devient invalide.
	if _, err := g.DB.Exec(`DELETE FROM web_sessions WHERE hash=?`, hashSess); err != nil {
		t.Fatal(err)
	}
	if _, err := g.webAutoriser(ctx, reqWeb(cookie, jeton)); !errors.Is(err, access.ErrDenied) {
		t.Fatalf("session déconnectée : err = %v, attendu ErrDenied", err)
	}
}

// TestServeWebRelais : le handler serveWeb relaie une requête HTTP vers la console web épinglée de
// la cible, rend sa page, journalise la requête, et refuse si la console n'est pas activée.
func TestServeWebRelais(t *testing.T) {
	g, cookie, miner := gwWebAutz(t)
	hashSess := auth.Hash(cookie)

	// Cible HTTPS en mémoire (certificat auto-signé jetable) servant une page.
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "bonjour console, chemin=%s", r.URL.Path)
	}))
	defer srv.Close()
	_, ps, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "https://"))
	port, _ := strconv.Atoi(ps)

	// Épingler le certificat de la cible et activer sa console web sur ce port.
	g.pinCert(t, 1, confiance.Calculer(srv.Certificate()))
	if _, err := g.DB.Exec(`INSERT INTO machine_web(machine_id,port,enabled) VALUES(1,?,1)`, port); err != nil {
		t.Fatal(err)
	}
	jeton := miner(hashSess, 1, time.Now().Unix()+3600, 0)

	// Requête relayée : la page de la cible est rendue, le préfixe /web retiré (chemin « / »).
	w := httptest.NewRecorder()
	g.serveWeb(w, reqWeb(cookie, jeton))
	if w.Code != 200 {
		t.Fatalf("relais : code %d, corps %s", w.Code, w.Body)
	}
	if !strings.Contains(w.Body.String(), "bonjour console, chemin=/") {
		t.Fatalf("page de la cible non relayée (préfixe mal retiré ?) : %q", w.Body.String())
	}
	// La requête est journalisée.
	var n int
	g.DB.QueryRow(`SELECT count(*) FROM audit WHERE event='session.web.requete'`).Scan(&n)
	if n != 1 {
		t.Errorf("%d trace(s) session.web.requete, attendu 1", n)
	}

	// Console désactivée (enabled=0) : refus 403.
	if _, err := g.DB.Exec(`UPDATE machine_web SET enabled=0 WHERE machine_id=1`); err != nil {
		t.Fatal(err)
	}
	w2 := httptest.NewRecorder()
	g.serveWeb(w2, reqWeb(cookie, jeton))
	if w2.Code != 403 {
		t.Fatalf("console désactivée : code %d, attendu 403", w2.Code)
	}
}

// Sans le droit « Clavier et souris » (access.Input), la console web est en lecture seule : la
// passerelle relaie les consultations (GET, HEAD) mais refuse tout envoi (POST...) et toute connexion
// continue (WebSocket). Avec le droit, l'envoi passe.
func TestServeWebLectureSeule(t *testing.T) {
	g, cookie, miner := gwWebAutz(t)
	hashSess := auth.Hash(cookie)

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "console %s", r.Method)
	}))
	defer srv.Close()
	_, ps, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "https://"))
	port, _ := strconv.Atoi(ps)
	g.pinCert(t, 1, confiance.Calculer(srv.Certificate()))
	if _, err := g.DB.Exec(`INSERT INTO machine_web(machine_id,port,enabled) VALUES(1,?,1)`, port); err != nil {
		t.Fatal(err)
	}
	// grant 1 = features 512 (WebHTTPS), sans access.Input : lecture seule.
	jeton := miner(hashSess, 1, time.Now().Unix()+3600, 0)
	req := func(method string, ws bool) *http.Request {
		r := httptest.NewRequest(method, "/web/", nil)
		r.AddCookie(&http.Cookie{Name: Cookie, Value: cookie})
		r.Host = "console.bastion.test"
		r.Header.Set("Origin", "https://console.bastion.test")
		r.AddCookie(&http.Cookie{Name: WebCookie, Value: jeton})
		if ws {
			r.Header.Set("Upgrade", "websocket")
		}
		return r
	}
	// GET : consultation permise, relayée.
	w := httptest.NewRecorder()
	g.serveWeb(w, req("GET", false))
	if w.Code != 200 || !strings.Contains(w.Body.String(), "console GET") {
		t.Fatalf("lecture seule : GET refusé ou non relayé : %d %s", w.Code, w.Body)
	}
	// POST : envoi refusé côté passerelle.
	w = httptest.NewRecorder()
	g.serveWeb(w, req("POST", false))
	if w.Code != 403 {
		t.Fatalf("lecture seule : POST = %d, attendu 403", w.Code)
	}
	// WebSocket (GET + Upgrade) : refusé aussi, même si c'est un GET.
	w = httptest.NewRecorder()
	g.serveWeb(w, req("GET", true))
	if w.Code != 403 {
		t.Fatalf("lecture seule : WebSocket = %d, attendu 403", w.Code)
	}
	var n int
	g.DB.QueryRow(`SELECT count(*) FROM audit WHERE event='session.web.lecture_seule'`).Scan(&n)
	if n != 2 {
		t.Errorf("%d refus de lecture seule journalisés, attendu 2 (POST + WebSocket)", n)
	}
	// Avec « Clavier et souris » (access.Input), l'envoi passe et est relayé.
	if _, err := g.DB.Exec(`UPDATE grants SET features=features|1 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	w = httptest.NewRecorder()
	g.serveWeb(w, req("POST", false))
	if w.Code != 200 || !strings.Contains(w.Body.String(), "console POST") {
		t.Fatalf("avec Input : POST = %d, attendu 200 relayé : %s", w.Code, w.Body)
	}
}

// TestServeWebRelaisHTTP : une cible en HTTP EN CLAIR (scheme « http », p. ex. une interface
// d'administration sans TLS) est relayée de bout en bout. Il n'y a AUCUN certificat à épingler ; le
// relais emprunte alors DialContext (connexion en clair toujours validée anti-SSRF), pas la voie TLS
// épinglée. La page de la cible est rendue, le préfixe /web retiré, et la requête journalisée. Ce
// chemin complète TestServeWebRelais, qui couvre le HTTPS à certificat auto-signé épinglé.
func TestServeWebRelaisHTTP(t *testing.T) {
	g, cookie, miner := gwWebAutz(t)
	hashSess := auth.Hash(cookie)

	// La cible parle HTTP en clair, pas HTTPS : aucun certificat n'est présenté.
	if _, err := g.DB.Exec(`UPDATE machines SET scheme='http' WHERE id=1`); err != nil {
		t.Fatal(err)
	}

	// Cible HTTP en mémoire (sans TLS) servant une page.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "console en clair, chemin=%s", r.URL.Path)
	}))
	defer srv.Close()
	_, ps, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	port, _ := strconv.Atoi(ps)

	// Console web activée sur ce port. AUCUNE empreinte épinglée : en HTTP, il n'y a pas de certificat.
	if _, err := g.DB.Exec(`INSERT INTO machine_web(machine_id,port,enabled) VALUES(1,?,1)`, port); err != nil {
		t.Fatal(err)
	}
	jeton := miner(hashSess, 1, time.Now().Unix()+3600, 0)

	// Requête relayée en clair : la page de la cible est rendue, le préfixe /web retiré (chemin « / »).
	w := httptest.NewRecorder()
	g.serveWeb(w, reqWeb(cookie, jeton))
	if w.Code != 200 {
		t.Fatalf("relais HTTP : code %d, corps %s", w.Code, w.Body)
	}
	if !strings.Contains(w.Body.String(), "console en clair, chemin=/") {
		t.Fatalf("page HTTP de la cible non relayée (préfixe mal retiré ?) : %q", w.Body.String())
	}
	// La requête est journalisée.
	var n int
	g.DB.QueryRow(`SELECT count(*) FROM audit WHERE event='session.web.requete'`).Scan(&n)
	if n != 1 {
		t.Errorf("%d trace(s) session.web.requete, attendu 1", n)
	}
}

// TestWebEpinglage : une fois l'empreinte de la cible épinglée, webDial établit la connexion TLS ;
// un certificat changé est refusé (ErrInconnu) ; sans aucune empreinte, le défaut refuse (ErrVide).
func TestWebEpinglage(t *testing.T) {
	g, p := gwWeb(t)
	cert, feuille := certAutoSigne(t)
	port := serveurTLSWeb(t, cert)
	ctx := context.Background()

	// Magasin vide : première confiance non faite => refus par défaut.
	if _, err := g.webDial(ctx, p, port); !errors.Is(err, confiance.ErrVide) {
		t.Fatalf("magasin vide : err = %v, attendu ErrVide", err)
	}

	// Empreinte épinglée : la connexion TLS aboutit.
	g.pinCert(t, 1, confiance.Calculer(feuille))
	conn, err := g.webDial(ctx, p, port)
	if err != nil {
		t.Fatalf("webDial refusé alors que l'empreinte est épinglée : %v", err)
	}
	conn.Close()

	// La cible présente un AUTRE certificat que celui épinglé : refus (empreinte inconnue).
	autre, _ := certAutoSigne(t)
	portAutre := serveurTLSWeb(t, autre)
	if _, err := g.webDial(ctx, p, portAutre); !errors.Is(err, confiance.ErrInconnu) {
		t.Fatalf("certificat changé : err = %v, attendu ErrInconnu", err)
	}
}

// TestWebInspecter : la première confiance lit l'empreinte exacte de la feuille présentée, sans
// qu'aucune empreinte soit épinglée et sans laisser passer de données.
func TestWebInspecter(t *testing.T) {
	g, p := gwWeb(t)
	cert, feuille := certAutoSigne(t)
	port := serveurTLSWeb(t, cert)

	emp, exp, err := g.webInspecter(context.Background(), p, port)
	if err != nil {
		t.Fatalf("webInspecter : %v", err)
	}
	if emp != confiance.Calculer(feuille) {
		t.Fatal("empreinte inspectée différente du certificat présenté")
	}
	if exp.Unix() != feuille.NotAfter.Unix() {
		t.Fatalf("date d'expiration inspectée %d, attendu %d", exp.Unix(), feuille.NotAfter.Unix())
	}
}

// TestWebHorsReseau : une cible dont l'adresse résolue n'appartient pas aux réseaux du compte est
// refusée AVANT tout handshake (anti-SSRF toujours exigé pour le web). On épingle pourtant son
// certificat, pour prouver que le refus vient bien du réseau et non de la confiance.
func TestWebHorsReseau(t *testing.T) {
	g, p := gwWeb(t)
	p.networks = "10.0.0.0/8" // n'inclut pas 127.0.0.1
	cert, feuille := certAutoSigne(t)
	port := serveurTLSWeb(t, cert)
	g.pinCert(t, 1, confiance.Calculer(feuille))

	if _, err := g.webDial(context.Background(), p, port); err == nil {
		t.Fatal("webDial a joint une cible hors des réseaux du compte")
	}
	if _, _, err := g.webInspecter(context.Background(), p, port); err == nil {
		t.Fatal("webInspecter a joint une cible hors des réseaux du compte")
	}
}

// TestWebEmpreinte : l'endpoint d'inspection renvoie l'empreinte de la feuille présentée pour une
// session ayant le droit « targets » ; il refuse sans ce droit et sans port de console configuré.
func TestWebEmpreinte(t *testing.T) {
	g, _ := gwWeb(t) // machine 1 sur 127.0.0.1, bouclage autorisé
	cert, feuille := certAutoSigne(t)
	port := serveurTLSWeb(t, cert)
	if _, err := g.DB.Exec(`INSERT INTO machine_web(machine_id,port,enabled) VALUES(1,?,0)`, port); err != nil {
		t.Fatal(err)
	}
	if _, err := g.DB.Exec(`INSERT INTO accounts(id,name,username,networks,secret_enc,secret_pending_enc) VALUES(1,'compte','admin','127.0.0.1/32',NULL,NULL)`); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`INSERT INTO users(id,name,display,pw_hash,created) VALUES(1,'u','U','x',0)`,
		`INSERT INTO user_roles VALUES(1,1)`, // rôle 1 : targets=2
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
		r := httptest.NewRequest("POST", "/cible/empreinte", strings.NewReader(corps))
		if tok != "" {
			r.AddCookie(&http.Cookie{Name: Cookie, Value: tok})
		}
		w := httptest.NewRecorder()
		g.webEmpreinte(w, r)
		return w
	}

	// Avec le droit targets : l'empreinte présentée est renvoyée.
	w := call(admin, `{"Machine":1,"Account":1}`)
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
	if w := call(lecteur, `{"Machine":1,"Account":1}`); w.Code != 403 {
		t.Fatalf("sans droit targets : code %d, attendu 403", w.Code)
	}
	// Sans compte (Account:0) et sans plage globale : refus (échec fermé).
	if w := call(admin, `{"Machine":1,"Account":0}`); w.Code == 200 {
		t.Fatalf("inspection sans compte ni plage globale : code %d, attendu un refus", w.Code)
	}
	// Sans compte mais avec une plage globale couvrant la cible : l'empreinte est renvoyée.
	g.ReseauxGlobal = "127.0.0.1/32"
	if w := call(admin, `{"Machine":1,"Account":0}`); w.Code != 200 || !strings.Contains(w.Body.String(), confiance.Calculer(feuille).String()) {
		t.Fatalf("inspection sans compte avec plage globale : code %d, corps %s", w.Code, w.Body)
	}
	g.ReseauxGlobal = ""
	// Sans port de console configuré : refus.
	if _, err := g.DB.Exec(`DELETE FROM machine_web WHERE machine_id=1`); err != nil {
		t.Fatal(err)
	}
	if w := call(admin, `{"Machine":1,"Account":1}`); w.Code == 200 {
		t.Fatalf("sans machine_web : code %d, attendu un refus", w.Code)
	}
}
