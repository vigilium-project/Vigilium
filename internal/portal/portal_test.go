package portal

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vigilium-project/vigilium/internal/access"
	"github.com/vigilium-project/vigilium/internal/auth"
	"github.com/vigilium-project/vigilium/internal/db"
	"github.com/vigilium-project/vigilium/internal/gateway"
	"github.com/vigilium-project/vigilium/internal/ldapauth"
)

type site struct {
	t *testing.T
	d *sql.DB
	p *Portal
	h http.Handler
}

func setup(t *testing.T) *site {
	d, err := db.Open(filepath.Join(t.TempDir(), "b.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	p, err := New(d, "bastion.test", filepath.Join(t.TempDir(), "absent.sock"))
	if err != nil {
		t.Fatal(err)
	}
	return &site{t, d, p, p.Handler()}
}

func (s *site) exec(q string, a ...any) {
	s.t.Helper()
	if _, err := s.d.Exec(q, a...); err != nil {
		s.t.Fatal(err)
	}
}

// user crée un compte avec un rôle (0 : aucun) et rend sa session.
func (s *site) user(id, role int64, stage string) string {
	s.t.Helper()
	s.exec(`INSERT INTO users(id,name,display,pw_hash,totp_ok,must_change,created) VALUES(?,'u'||?,'U','x',1,0,0)`, id, id)
	if role != 0 {
		s.exec(`INSERT INTO user_roles VALUES(?,?)`, id, role)
	}
	tok, err := auth.NewSession(context.Background(), s.d, id, stage, "10.0.0.1")
	if err != nil {
		s.t.Fatal(err)
	}
	return tok
}

func (s *site) do(tok, method, path, form string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "https://bastion.test"+path, strings.NewReader(form))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	if method != "GET" || strings.HasPrefix(path, "/ws/") {
		r.Header.Set("Origin", "https://bastion.test")
	}
	if tok != "" {
		r.AddCookie(&http.Cookie{Name: gateway.Cookie, Value: tok})
	}
	w := httptest.NewRecorder()
	s.h.ServeHTTP(w, r)
	return w
}

// flash rend le message laissé à cette session.
func (s *site) flash(tok string) string {
	f := s.p.flash[auth.Hash(tok)]
	delete(s.p.flash, auth.Hash(tok))
	return f.Text
}

// Toute route protégée doit refuser : sans session, avant le TOTP, et sans rôle.
// La liste vient du portail : une route ajoutée plus tard est testée d'office.
func TestEveryRouteIsClosed(t *testing.T) {
	s := setup(t)
	mfa, change, none := s.user(1, 0, auth.StageMFA), s.user(2, 0, auth.StageChange), s.user(3, 0, auth.StageFull)
	open := map[string]bool{"GET /{$}": true, "GET /password": true, "POST /password": true, "POST /logout": true,
		"GET /profil": true, "POST /profil/webauthn/begin": true, "POST /profil/webauthn/finish": true, "POST /profil/webauthn/suppr": true,
		// Libre-service : envoie un code à usage unique à la propre adresse du compte. La passerelle juge
		// le facteur du compte (totp seul -> refus) ; le point n'accorde aucun droit par lui-même.
		"POST /mfa/email/send-sensible": true}
	if len(s.p.guarded) < 30 {
		t.Fatal("liste des routes incomplète")
	}
	for _, route := range s.p.guarded {
		method, path, _ := strings.Cut(route, " ")
		path = strings.NewReplacer("{$}", "", "{id}", "1").Replace(path)
		for who, tok := range map[string]string{"sans session": "", "faux jeton": "x", "avant TOTP": mfa, "avant changement": change} {
			if w := s.do(tok, method, path, ""); w.Code != 303 && w.Code != 401 || w.Code == 303 && w.Header().Get("Location") != "/login" {
				t.Errorf("%s, %s : %d %s", route, who, w.Code, w.Header().Get("Location"))
			}
		}
		if !open[route] {
			if w := s.do(none, method, path, ""); w.Code != 403 {
				t.Errorf("%s, sans rôle : %d", route, w.Code)
			}
		}
	}
}

// Déconnexion après inactivité : /session renseigne l'état sans prolonger la session,
// /keepalive la prolonge, et au-delà de 10 minutes la session est expirée.
func TestSessionAndKeepalive(t *testing.T) {
	s := setup(t)
	tok := s.user(1, 6, auth.StageFull)
	h := auth.Hash(tok)

	if w := s.do(tok, "GET", "/session", ""); w.Code != 200 || !strings.Contains(w.Body.String(), `"vivante":true`) {
		t.Fatalf("/session avec session : %d %s", w.Code, w.Body)
	}
	if w := s.do("", "GET", "/session", ""); w.Code != 200 || !strings.Contains(w.Body.String(), `"vivante":false`) {
		t.Fatalf("/session sans session : %d %s", w.Code, w.Body)
	}

	old := time.Now().Unix() - 100
	s.exec(`UPDATE web_sessions SET last_seen=? WHERE hash=?`, old, h)
	s.do(tok, "GET", "/session", "")
	var seen int64
	if err := s.d.QueryRow(`SELECT last_seen FROM web_sessions WHERE hash=?`, h).Scan(&seen); err != nil {
		t.Fatal(err)
	}
	if seen != old {
		t.Fatalf("/session a prolongé la session : %d != %d", seen, old)
	}

	s.do(tok, "POST", "/keepalive", "")
	if err := s.d.QueryRow(`SELECT last_seen FROM web_sessions WHERE hash=?`, h).Scan(&seen); err != nil {
		t.Fatal(err)
	}
	if seen <= old {
		t.Fatalf("/keepalive n'a pas prolongé la session : %d", seen)
	}

	s.exec(`UPDATE web_sessions SET last_seen=? WHERE hash=?`, time.Now().Unix()-11*60, h)
	if w := s.do(tok, "GET", "/session", ""); !strings.Contains(w.Body.String(), `"vivante":false`) {
		t.Fatalf("/session après 11 min d'inactivité : %s", w.Body)
	}
}

// Gel/dégel d'un enregistrement, et page Supervision qui se dégrade proprement quand la
// passerelle ne répond pas (le harnais n'a pas de passerelle : socket absente).
func TestHoldAndSupervision(t *testing.T) {
	s := setup(t)
	full := s.user(1, 6, auth.StageFull)   // administrateur complet
	reader := s.user(2, 4, auth.StageFull) // auditeur : recordings niveau 1 (lecture seule)
	s.exec(`INSERT INTO vnc_sessions(id,user_name,machine_name,account_name,grant_name,ip,features,reason,started,ended,recording,hold) VALUES(10,'u','m','a','g','10.0.0.1',0,'',0,100,'r.rec',0)`)

	hold := func() int {
		var h int
		if err := s.d.QueryRow(`SELECT hold FROM vnc_sessions WHERE id=10`).Scan(&h); err != nil {
			t.Fatal(err)
		}
		return h
	}
	count := func(event string) (n int) {
		s.d.QueryRow(`SELECT count(*) FROM audit WHERE event=?`, event).Scan(&n)
		return
	}

	// Un auditeur (lecture seule) ne peut pas geler : c'est une écriture.
	if w := s.do(reader, "POST", "/sessions/hold", "id=10&hold=1"); w.Code != 403 {
		t.Fatalf("gel par un auditeur : %d", w.Code)
	}
	if hold() != 0 {
		t.Fatal("l'auditeur a réussi à geler")
	}

	// L'administrateur complet gèle puis dégèle, chaque action tracée.
	if w := s.do(full, "POST", "/sessions/hold", "id=10&hold=1"); w.Code != 303 {
		t.Fatalf("gel : %d %s", w.Code, w.Body)
	}
	if hold() != 1 {
		t.Fatal("l'enregistrement n'a pas été gelé")
	}
	if n := count("enregistrement.gele"); n != 1 {
		t.Errorf("%d trace(s) de gel, attendu 1", n)
	}
	if w := s.do(full, "POST", "/sessions/hold", "id=10"); w.Code != 303 {
		t.Fatalf("dégel : %d", w.Code)
	}
	if hold() != 0 {
		t.Fatal("l'enregistrement n'a pas été dégelé")
	}
	if n := count("enregistrement.degele"); n != 1 {
		t.Errorf("%d trace(s) de dégel, attendu 1", n)
	}

	// Une session encore en cours (sans fin) ne peut pas être gelée.
	s.exec(`INSERT INTO vnc_sessions(id,user_name,machine_name,account_name,grant_name,ip,features,reason,started,recording) VALUES(11,'u','m','a','g','10.0.0.1',0,'',0,'x.rec')`)
	s.do(full, "POST", "/sessions/hold", "id=11&hold=1")
	var h int
	s.d.QueryRow(`SELECT hold FROM vnc_sessions WHERE id=11`).Scan(&h)
	if h != 0 {
		t.Error("une session en cours a été gelée")
	}

	// Supervision élargie : état des services et certificats proches de l'expiration.
	s.p.CertExpiry = func() time.Time { return time.Now().Add(10 * 24 * time.Hour) } // bastion : expire sous 10 jours
	s.exec(`INSERT INTO machines(id,name,host,port,auth,allow_weak) VALUES(5,'bmc5','10.0.0.5',5900,'vnc',0)`)
	s.exec(`INSERT INTO machine_certs(machine_id,fingerprint,pinned_by,pinned_at,cert_expires) VALUES(5,'ab',?,0,?)`, "u1", time.Now().Add(5*24*time.Hour).Unix())
	sup := s.do(full, "GET", "/supervision", "").Body.String()
	for _, want := range []string{"État des services", "injoignable", "à renouveler", "bmc5", "Certificat TLS du bastion"} {
		if !strings.Contains(sup, want) {
			t.Errorf("supervision élargie : %q attendu", want)
		}
	}

	// La page Supervision s'affiche malgré l'absence de passerelle (mode dégradé).
	if w := s.do(full, "GET", "/supervision", ""); w.Code != 200 || !strings.Contains(w.Body.String(), "indisponible") {
		t.Fatalf("supervision dégradée : %d %s", w.Code, w.Body)
	}
	// Un utilisateur sans droit « sessions » ni « recordings » n'y accède pas.
	none := s.user(3, 5, auth.StageFull) // rôle Utilisateur : connect seulement
	if w := s.do(none, "GET", "/supervision", ""); w.Code != 403 {
		t.Fatalf("supervision sans droit : %d", w.Code)
	}
}

// La relecture sert un terminal pour un enregistrement SSH (ssh-<id>.rec) et un écran VNC sinon :
// le nom du fichier décide, et la page terminal reçoit la CSP assouplie d'xterm.
func TestRelectureSSHouVNC(t *testing.T) {
	s := setup(t)
	reader := s.user(2, 4, auth.StageFull) // auditeur : recordings niveau 1 (lecture seule)
	s.exec(`INSERT INTO vnc_sessions(id,user_name,machine_name,account_name,grant_name,ip,features,reason,started,ended,recording,hold) VALUES(20,'u','POSTE','a','g','10.0.0.1',0,'',0,100,'ssh-20.rec',0)`)
	s.exec(`INSERT INTO vnc_sessions(id,user_name,machine_name,account_name,grant_name,ip,features,reason,started,ended,recording,hold) VALUES(21,'u','POSTE','a','g','10.0.0.1',0,'',0,100,'vnc-21.rec',0)`)

	ssh := s.do(reader, "GET", "/replay?id=20", "")
	if ssh.Code != 200 {
		t.Fatalf("relecture SSH : %d", ssh.Code)
	}
	b := ssh.Body.String()
	if !strings.Contains(b, "/static/terminal.js") || !strings.Contains(b, "Vitesse") || strings.Contains(b, "/static/viewer.js") {
		t.Errorf("relecture SSH : terminal attendu, obtenu %q", b)
	}
	if !strings.Contains(ssh.Header().Get("Content-Security-Policy"), "'unsafe-inline'") {
		t.Error("relecture SSH : CSP xterm attendue")
	}

	vnc := s.do(reader, "GET", "/replay?id=21", "")
	if vnc.Code != 200 || !strings.Contains(vnc.Body.String(), "/static/viewer.js") {
		t.Fatalf("relecture VNC : %d, écran VNC attendu", vnc.Code)
	}
}

// Bandeau de mise à jour : alerte au-delà de 35 jours, visible des seuls administrateurs
// système, et version affichée en Supervision. L'état vient d'un fichier local (bastion isolé).
func TestBandeauMaj(t *testing.T) {
	s := setup(t)
	full := s.user(1, 6, auth.StageFull)  // administrateur complet : droit « roles » en édition
	acces := s.user(2, 1, auth.StageFull) // administrateur des accès : pas de droit « roles »
	etat := filepath.Join(t.TempDir(), "etat.json")
	s.p.EtatFichier = etat
	write := func(j string) {
		if err := os.WriteFile(etat, []byte(j), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// Mise à jour ancienne (plus de 35 jours) : bandeau d'alerte pour l'admin système.
	write(fmt.Sprintf(`{"version":"1.2.0","installe":%d}`, time.Now().AddDate(0, 0, -40).Unix()))
	if w := s.do(full, "GET", "/dashboard", ""); w.Code != 200 || !strings.Contains(w.Body.String(), "Dernière mise à jour il y a") {
		t.Fatalf("bandeau absent pour l'admin : %d %s", w.Code, w.Body)
	}
	if w := s.do(acces, "GET", "/dashboard", ""); strings.Contains(w.Body.String(), "Dernière mise à jour il y a") {
		t.Error("bandeau montré à un rôle sans droit « roles »")
	}

	// Mise à jour récente : pas de bandeau, mais la version reste visible en Supervision.
	write(fmt.Sprintf(`{"version":"1.2.0","installe":%d}`, time.Now().AddDate(0, 0, -3).Unix()))
	if w := s.do(full, "GET", "/dashboard", ""); strings.Contains(w.Body.String(), "Dernière mise à jour il y a") {
		t.Error("bandeau montré alors que la mise à jour est récente")
	}
	if w := s.do(full, "GET", "/supervision", ""); !strings.Contains(w.Body.String(), "1.2.0") {
		t.Errorf("version absente de la page Supervision : %s", w.Body)
	}
}

// Le décompte des correctifs Ubuntu en attente, écrit par le système, apparaît dans le
// bandeau d'alerte et sur la page Supervision.
func TestMajSysteme(t *testing.T) {
	s := setup(t)
	full := s.user(1, 6, auth.StageFull)
	maj := filepath.Join(t.TempDir(), "maj.json")
	etat := filepath.Join(t.TempDir(), "etat.json")
	s.p.MajSysteme = maj
	s.p.EtatFichier = etat
	// Une installation récente, pour qu'aucune alerte d'ancienneté ne brouille le test.
	if err := os.WriteFile(etat, []byte(fmt.Sprintf(`{"version":"1.2.0","installe":%d}`, time.Now().Unix())), 0o600); err != nil {
		t.Fatal(err)
	}

	// 3 correctifs de sécurité : bandeau d'alerte, et chiffre en Supervision.
	if err := os.WriteFile(maj, []byte(`{"securite":3,"total":10,"calcule":100}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if w := s.do(full, "GET", "/dashboard", ""); !strings.Contains(w.Body.String(), "3 correctif") {
		t.Errorf("bandeau sans le nombre de correctifs : %s", w.Body)
	}
	if w := s.do(full, "GET", "/supervision", ""); !strings.Contains(w.Body.String(), "Correctifs Ubuntu en attente") {
		t.Errorf("supervision sans les correctifs : %s", w.Body)
	}

	// Aucun correctif en attente et installation récente : pas de bandeau.
	if err := os.WriteFile(maj, []byte(`{"securite":0,"total":0,"calcule":100}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if w := s.do(full, "GET", "/dashboard", ""); strings.Contains(w.Body.String(), "correctif") {
		t.Errorf("bandeau alors qu'aucun correctif n'est en attente : %s", w.Body)
	}
}

// Chaque page s'affiche pour l'administrateur complet, et un lecteur ne peut rien écrire.
func TestPagesAndReaders(t *testing.T) {
	s := setup(t)
	full, reader := s.user(1, 6, auth.StageFull), s.user(2, 4, auth.StageFull)
	s.exec(`INSERT INTO ugroups VALUES(1,'g')`)
	s.exec(`INSERT INTO mgroups(id,name) VALUES(1,'m')`)
	s.exec(`INSERT INTO machines(id,name,host,port,auth,allow_weak) VALUES(1,'pc','10.0.0.5',5900,'mslogon',0)`)
	s.exec(`INSERT INTO accounts(id,name,username,networks,secret_enc,secret_pending_enc) VALUES(1,'a','x','10.0.0.0/24',NULL,NULL)`)
	s.exec(`INSERT INTO grants(id,name,ugroup_id,mgroup_id,timeframe_id) VALUES(1,'<script>x</script>',1,1,1)`)
	s.exec(`INSERT INTO vnc_sessions(id,user_name,machine_name,account_name,grant_name,ip,features,reason,started,protocole) VALUES(1,'<script>x</script>','<script>x</script>','<script>x','<script>x','192.0.2.1',0,'<script>x',?,'ssh')`, time.Now().Unix())
	for _, route := range s.p.guarded {
		method, path, _ := strings.Cut(route, " ")
		path = strings.ReplaceAll(path, "{id}", "1")
		if method == "POST" {
			// /password, /logout, /profil/* et l'envoi d'un code e-mail pour une action sensible sont en
			// libre-service (chacun gère son compte, ses clés, ou demande un code à sa propre adresse) :
			// ils ne sont pas soumis à un droit d'écriture. /audit/verifier relit le journal, /audit/export
			// et /conformite/export l'exportent : ils demandent le droit de le lire, pas de l'écrire
			// (TestVerifierJournal journal_test.go, TestConformiteDroits conformite_test.go).
			if path != "/password" && path != "/logout" && path != "/mfa/email/send-sensible" && path != "/audit/verifier" && path != "/audit/export" && path != "/conformite/export" && !strings.HasPrefix(path, "/profil/") {
				if w := s.do(reader, "POST", path, "do=delete&name=x"); w.Code != 403 {
					t.Errorf("%s par un lecteur : %d", route, w.Code)
				}
			}
			continue
		}
		if path == "/{$}" || path == "/vnc" || path == "/ssh" || path == "/replay" || path == "/releve" || path == "/console" || path == "/breakglass" {
			continue // ces pages exigent des paramètres de query (grant, machine, id)
		}
		w := s.do(full, "GET", path, "")
		if w.Code != 200 {
			t.Errorf("%s : %d %s", route, w.Code, w.Body)
		}
		if strings.Contains(w.Body.String(), "<script>x") {
			t.Errorf("%s : texte non échappé", route)
		}
	}
}

// Les fonctions UltraVNC ne doivent apparaître que sur un poste UltraVNC (auth mslogon)
// ET quand le droit correspondant est accordé. Sinon le bouton est masqué (page vnc).
func TestVncMasquage(t *testing.T) {
	s := setup(t)
	u := s.user(1, 6, auth.StageFull)
	s.exec(`INSERT INTO ugroups VALUES(1,'g')`)
	s.exec(`INSERT INTO ugroup_members VALUES(1,1)`)
	s.exec(`INSERT INTO mgroups(id,name) VALUES(1,'m1'),(2,'m2')`)
	s.exec(`INSERT INTO machines(id,name,host,port,auth,allow_weak) VALUES(1,'ultra','10.0.0.5',5900,'mslogon',0)`)
	s.exec(`INSERT INTO machines(id,name,host,port,auth,allow_weak) VALUES(2,'simple','10.0.0.6',5900,'vnc',0)`)
	s.exec(`INSERT INTO mgroup_members VALUES(1,1),(2,2)`)
	// grant 1 : Input(1)+Screen(4)+Chat(8)+BlockInput(128)=141, poste UltraVNC (mslogon).
	s.exec(`INSERT INTO grants(id,name,ugroup_id,mgroup_id,timeframe_id,features) VALUES(1,'g1',1,1,1,141)`)
	// grant 2 : mêmes droits mais poste VNC simple (pas mslogon).
	s.exec(`INSERT INTO grants(id,name,ugroup_id,mgroup_id,timeframe_id,features) VALUES(2,'g2',1,2,1,141)`)
	// grant 3 : Input(1)+Screen(4)=5 (sans BlockInput), poste UltraVNC.
	s.exec(`INSERT INTO grants(id,name,ugroup_id,mgroup_id,timeframe_id,features) VALUES(3,'g3',1,1,1,5)`)

	// Poste UltraVNC avec les deux droits : les deux contrôles sont dans la page.
	full := s.do(u, "GET", "/vnc?grant=1&machine=1", "").Body.String()
	for _, want := range []string{`id="blockinput"`, `id="monitor"`, `id="chatbtn"`, `data-input="1"`} {
		if !strings.Contains(full, want) {
			t.Errorf("poste UltraVNC, droits complets : %s attendu", want)
		}
	}
	// Poste UltraVNC sans le droit BlockInput : bouton de blocage masqué, écran gardé.
	noBlock := s.do(u, "GET", "/vnc?grant=3&machine=1", "").Body.String()
	if strings.Contains(noBlock, `id="blockinput"`) {
		t.Error("bouton de blocage affiché sans le droit BlockInput")
	}
	if !strings.Contains(noBlock, `id="monitor"`) {
		t.Error("sélecteur d'écran masqué alors que le droit Screen est accordé")
	}
	if strings.Contains(noBlock, `id="chatbtn"`) {
		t.Error("bouton de chat affiché sans le droit Chat")
	}
	// Poste VNC simple : même avec tous les droits, aucun contrôle UltraVNC (non mslogon).
	simple := s.do(u, "GET", "/vnc?grant=2&machine=2", "").Body.String()
	if strings.Contains(simple, `id="blockinput"`) || strings.Contains(simple, `id="monitor"`) || strings.Contains(simple, `id="chatbtn"`) {
		t.Error("contrôles UltraVNC affichés sur un poste VNC simple")
	}
}

// TestSshTerminal vérifie la page du terminal SSH et le bouton sur la page des accès. La page /ssh
// assouplit la CSP sur le SEUL style-src (xterm injecte des <style> dynamiques) ; script-src reste
// strict et les autres pages gardent un style-src strict. Le bouton « Terminal SSH » n'apparaît que
// lorsque le droit SSHShell (256) est accordé.
func TestSshTerminal(t *testing.T) {
	s := setup(t)
	u := s.user(1, 6, auth.StageFull)
	s.exec(`INSERT INTO ugroups VALUES(1,'g')`)
	s.exec(`INSERT INTO ugroup_members VALUES(1,1)`)
	s.exec(`INSERT INTO mgroups(id,name) VALUES(1,'m')`)
	s.exec(`INSERT INTO machines(id,name,host,port,auth,allow_weak,kind) VALUES(1,'serveur-ssh','10.0.0.5',22,'none',0,'ssh')`)
	s.exec(`INSERT INTO machine_ssh(machine_id,port) VALUES(1,22)`)
	s.exec(`INSERT INTO mgroup_members VALUES(1,1)`)
	// Cible SSH : le terminal est servi parce que le TYPE de la cible est « ssh », pas par un bit.
	s.exec(`INSERT INTO grants(id,name,ugroup_id,mgroup_id,timeframe_id,features) VALUES(1,'ssh',1,1,1,0)`)
	s.exec(`INSERT INTO grants(id,name,ugroup_id,mgroup_id,timeframe_id,features) VALUES(2,'ssh2',1,1,1,0)`)

	// La page /ssh s'affiche et charge xterm + le client terminal.
	w := s.do(u, "GET", "/ssh?grant=1&machine=1", "")
	if w.Code != 200 {
		t.Fatalf("page /ssh : %d %s", w.Code, w.Body)
	}
	body := w.Body.String()
	for _, want := range []string{"serveur-ssh", `src="/static/xterm/xterm.js"`, `src="/static/terminal.js"`, `href="/static/xterm/xterm.css"`, `id="screen"`} {
		if !strings.Contains(body, want) {
			t.Errorf("page /ssh : %q attendu", want)
		}
	}
	// CSP de /ssh : style-src assoupli (xterm injecte des <style>), mais script-src reste strict.
	csp := w.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "style-src 'self' 'unsafe-inline'") {
		t.Errorf("CSP /ssh sans style-src assoupli : %q", csp)
	}
	if !strings.Contains(csp, "script-src 'self';") {
		t.Errorf("CSP /ssh : script-src doit rester strict : %q", csp)
	}
	// Les autres pages gardent un style-src strict : l'assouplissement est limité à /ssh.
	if vnc := s.do(u, "GET", "/vnc?grant=2&machine=1", "").Header().Get("Content-Security-Policy"); !strings.Contains(vnc, "style-src 'self';") {
		t.Errorf("CSP /vnc : style-src devrait rester strict : %q", vnc)
	}

	// Page des accès : une cible SSH propose le terminal SSH, pas le bouton VNC.
	acc := s.do(u, "GET", "/access", "").Body.String()
	if !strings.Contains(acc, `href="/ssh?grant=1&amp;machine=1"`) {
		t.Error("lien vers le terminal absent pour une cible SSH")
	}
	if strings.Contains(acc, `href="/vnc?grant=1&amp;machine=1"`) {
		t.Error("bouton VNC affiché pour une cible SSH")
	}
}

// TestCreationCibleParType vérifie qu'à la création on choisit le type : une cible SSH écrit son port
// (machines et machine_ssh), une cible Web écrit son port et son protocole (HTTP ou HTTPS) et active
// sa console, et une cible Web sans protocole est refusée.
func TestCreationCibleParType(t *testing.T) {
	s := setup(t)
	admin := s.user(1, 1, auth.StageFull) // rôle 1 : targets=2 (édition)

	// Cible SSH : kind='ssh', auth='none', port dans machines ET machine_ssh. L'identifiant est
	// désormais obligatoire dès la création d'une cible SSH.
	if w := s.do(admin, "POST", "/targets", "do=machine&kind=ssh&name=srv-ssh&host=10.0.0.5&port=22&acc_user=adm"); w.Code != 303 {
		t.Fatalf("création SSH : %d %s", w.Code, w.Body)
	}
	var kind, scheme, mauth string
	var port int
	if err := s.d.QueryRow(`SELECT kind,scheme,auth,port FROM machines WHERE name='srv-ssh'`).Scan(&kind, &scheme, &mauth, &port); err != nil {
		t.Fatal(err)
	}
	if kind != "ssh" || mauth != "none" || port != 22 {
		t.Fatalf("cible SSH mal enregistrée : kind=%q auth=%q port=%d", kind, mauth, port)
	}
	var sp int
	if err := s.d.QueryRow(`SELECT port FROM machine_ssh WHERE machine_id=(SELECT id FROM machines WHERE name='srv-ssh')`).Scan(&sp); err != nil || sp != 22 {
		t.Fatalf("port SSH non enregistré : %d %v", sp, err)
	}

	// Cible Web en HTTP : kind='web', scheme='http', console activée.
	if w := s.do(admin, "POST", "/targets", "do=machine&kind=web&scheme=http&name=carte&host=10.0.0.6&port=8080"); w.Code != 303 {
		t.Fatalf("création Web : %d %s", w.Code, w.Body)
	}
	if err := s.d.QueryRow(`SELECT kind,scheme,port FROM machines WHERE name='carte'`).Scan(&kind, &scheme, &port); err != nil {
		t.Fatal(err)
	}
	if kind != "web" || scheme != "http" || port != 8080 {
		t.Fatalf("cible Web mal enregistrée : kind=%q scheme=%q port=%d", kind, scheme, port)
	}
	var wp, en int
	if err := s.d.QueryRow(`SELECT port,enabled FROM machine_web WHERE machine_id=(SELECT id FROM machines WHERE name='carte')`).Scan(&wp, &en); err != nil || wp != 8080 || en != 1 {
		t.Fatalf("console web non activée : port=%d enabled=%d err=%v", wp, en, err)
	}

	// Cible Web sans protocole : refusée, rien créé.
	s.do(admin, "POST", "/targets", "do=machine&kind=web&name=sanssch&host=10.0.0.7&port=80")
	if msg := s.flash(admin); !strings.Contains(msg, "protocole") {
		t.Fatalf("cible Web sans protocole non refusée : %q", msg)
	}
	var n int
	s.d.QueryRow(`SELECT count(*) FROM machines WHERE name='sanssch'`).Scan(&n)
	if n != 0 {
		t.Fatalf("cible Web invalide créée quand même : %d", n)
	}
}

// L'option « chiffrer le flux vers la cible (VeNCrypt) » d'une fiche VNC écrit machines.vnc_chiffre,
// que la passerelle lit pour bâtir le tunnel TLS épinglé. La case suit la sémantique d'une case à
// cocher : présente = activée, absente = désactivée. On vérifie la création (avec et sans) puis la
// bascule par édition dans les deux sens.
func TestCibleVNCChiffre(t *testing.T) {
	s := setup(t)
	admin := s.user(1, 1, auth.StageFull) // rôle 1 : targets=2 (édition)

	lire := func(name string) int {
		t.Helper()
		var v int
		if err := s.d.QueryRow(`SELECT vnc_chiffre FROM machines WHERE name=?`, name).Scan(&v); err != nil {
			t.Fatalf("lecture vnc_chiffre de %q : %v", name, err)
		}
		return v
	}

	// Création avec la case cochée.
	if w := s.do(admin, "POST", "/targets", "do=machine&kind=vnc&name=tiger&host=10.0.0.9&port=5900&auth=none&vnc_chiffre=1"); w.Code != 303 {
		t.Fatalf("création VNC chiffrée : %d %s", w.Code, w.Body)
	}
	if v := lire("tiger"); v != 1 {
		t.Fatalf("vnc_chiffre attendu 1 à la création, obtenu %d", v)
	}

	// Création sans la case : défaut 0.
	if w := s.do(admin, "POST", "/targets", "do=machine&kind=vnc&name=clair&host=10.0.0.10&port=5900&auth=none"); w.Code != 303 {
		t.Fatalf("création VNC en clair : %d %s", w.Code, w.Body)
	}
	if v := lire("clair"); v != 0 {
		t.Fatalf("vnc_chiffre attendu 0 sans la case, obtenu %d", v)
	}

	// Édition de la cible chiffrée sans soumettre la case (décochée) : repasse à 0.
	var id int64
	if err := s.d.QueryRow(`SELECT id FROM machines WHERE name='tiger'`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	if w := s.do(admin, "POST", fmt.Sprintf("/targets/%d", id), "name=tiger&kind=vnc&host=10.0.0.9&port=5900&auth=none"); w.Code != 303 {
		t.Fatalf("édition (décocher) : %d %s", w.Code, w.Body)
	}
	if v := lire("tiger"); v != 0 {
		t.Fatalf("vnc_chiffre attendu 0 après décochage, obtenu %d", v)
	}

	// Ré-édition avec la case cochée : repasse à 1.
	if w := s.do(admin, "POST", fmt.Sprintf("/targets/%d", id), "name=tiger&kind=vnc&host=10.0.0.9&port=5900&auth=none&vnc_chiffre=1"); w.Code != 303 {
		t.Fatalf("édition (cocher) : %d %s", w.Code, w.Body)
	}
	if v := lire("tiger"); v != 1 {
		t.Fatalf("vnc_chiffre attendu 1 après cochage, obtenu %d", v)
	}
}

// Le panneau d'inspection/épinglage du certificat VeNCrypt n'apparaît que pour une cible VNC dont le
// chiffrement est activé. L'inspection appelle la passerelle (/cible/empreinte-vnc) et propose
// l'empreinte lue ; l'épinglage puis le retrait écrivent la même table machine_certs que les
// consoles web.
func TestCibleVNCInspectionEpinglage(t *testing.T) {
	s := setup(t)
	admin := s.user(1, 1, auth.StageFull) // rôle 1 : targets=2 (édition)
	s.exec(`INSERT INTO accounts(id,name,username,networks) VALUES(1,'c','adm','127.0.0.1/32')`)
	s.exec(`INSERT INTO machines(id,name,host,port,auth,allow_weak,kind,vnc_chiffre,account_id) VALUES(1,'poste','127.0.0.1',5900,'none',0,'vnc',1,1)`)
	s.exec(`INSERT INTO machines(id,name,host,port,auth,allow_weak,kind,vnc_chiffre) VALUES(2,'clair','127.0.0.2',5900,'none',0,'vnc',0)`)

	const fp = "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99"

	// Le panneau n'apparaît que si le chiffrement est activé.
	if b := s.do(admin, "GET", "/targets/1", "").Body.String(); !strings.Contains(b, "Certificat du poste VNC") {
		t.Fatal("panneau d'épinglage VNC absent alors que le chiffrement est activé")
	}
	if b := s.do(admin, "GET", "/targets/2", "").Body.String(); strings.Contains(b, "Certificat du poste VNC") {
		t.Fatal("panneau d'épinglage VNC présent alors que le chiffrement est désactivé")
	}

	// Inspection : la passerelle renvoie l'empreinte, la page la propose à l'épinglage.
	recus := s.repond(200, map[string]any{"empreinte": fp, "expire": 1900000000})
	w := s.do(admin, "POST", "/targets/1", "do=inspect-vnc")
	if b := w.Body.String(); w.Code != 200 || !strings.Contains(b, fp) || !strings.Contains(b, "Épingler cette empreinte") {
		t.Fatalf("inspection VNC : %d, empreinte proposée absente", w.Code)
	}
	if len(*recus) != 1 || !strings.HasPrefix((*recus)[0], "/cible/empreinte-vnc ") {
		t.Fatalf("appel passerelle attendu sur /cible/empreinte-vnc : %q", *recus)
	}

	// Épinglage : écrit machine_certs.
	s.do(admin, "POST", "/targets/1", "do=pin&fingerprint="+fp+"&expires=1900000000")
	var n int
	s.d.QueryRow(`SELECT count(*) FROM machine_certs WHERE machine_id=1 AND fingerprint=?`, fp).Scan(&n)
	if n != 1 {
		t.Fatalf("empreinte non épinglée : %d", n)
	}

	// Retrait : supprime la ligne.
	s.do(admin, "POST", "/targets/1", "do=unpin&fingerprint="+fp)
	s.d.QueryRow(`SELECT count(*) FROM machine_certs WHERE machine_id=1`).Scan(&n)
	if n != 0 {
		t.Fatalf("empreinte non retirée : %d", n)
	}
}

// À la création d'une cible, les identifiants saisis créent un compte relié à la cible (1 pour
// 1), avec le réseau autorisé déduit de l'IP (/32). SSH exige un identifiant ; un hôte DNS sans
// réseau explicite est refusé ; sans rien saisir, la cible est créée seule.
func TestCreationCompteDepuisCible(t *testing.T) {
	s := setup(t)
	admin := s.user(1, 1, auth.StageFull) // rôle 1 : targets=2 (édition)

	// Cible SSH : identifiant sur la cible, secret vide (pas d'appel passerelle). Réseau déduit /32.
	if w := s.do(admin, "POST", "/targets",
		"do=machine&kind=ssh&name=srv-ssh2&host=10.0.0.8&port=22&acc_user=adm&acc_secret="); w.Code != 303 {
		t.Fatalf("création cible+identifiants : %d %s", w.Code, w.Body)
	}
	var aid int64
	var user, nets string
	if err := s.d.QueryRow(`SELECT id,username,networks FROM accounts WHERE name='srv-ssh2'`).Scan(&aid, &user, &nets); err != nil {
		t.Fatalf("compte non créé depuis la cible : %v", err)
	}
	if user != "adm" || nets != "10.0.0.8/32" {
		t.Fatalf("compte mal rempli : user=%q nets=%q (attendu adm / 10.0.0.8/32)", user, nets)
	}
	var linked int64
	s.d.QueryRow(`SELECT coalesce(account_id,0) FROM machines WHERE name='srv-ssh2'`).Scan(&linked)
	if linked != aid {
		t.Fatalf("cible non reliée au compte : account_id=%d, attendu %d", linked, aid)
	}

	// SSH sans identifiant (mot de passe seul) : refusé, rien créé.
	s.do(admin, "POST", "/targets",
		"do=machine&kind=ssh&name=srv-noid&host=10.0.0.9&port=22&acc_secret=motdepasse")
	if msg := s.flash(admin); !strings.Contains(msg, "identifiant") {
		t.Fatalf("SSH sans identifiant non refusé : %q", msg)
	}
	var n int
	s.d.QueryRow(`SELECT count(*) FROM machines WHERE name='srv-noid'`).Scan(&n)
	if n != 0 {
		t.Fatalf("cible créée malgré l'erreur : %d", n)
	}

	// Hôte en nom DNS sans réseau explicite : on ne peut pas déduire le /32, donc refusé, rien créé.
	s.do(admin, "POST", "/targets",
		"do=machine&kind=ssh&name=srv-dns&host=srv1.exemple.com&port=22&acc_user=adm&acc_secret=x")
	if msg := s.flash(admin); !strings.Contains(msg, "DNS") {
		t.Fatalf("hôte DNS sans réseau non refusé : %q", msg)
	}
	s.d.QueryRow(`SELECT count(*) FROM machines WHERE name='srv-dns'`).Scan(&n)
	if n != 0 {
		t.Fatalf("cible DNS créée malgré l'erreur : %d", n)
	}

	// Identifiants tous vides : la cible est créée seule, sans compte ni lien.
	var before int
	s.d.QueryRow(`SELECT count(*) FROM accounts`).Scan(&before)
	if w := s.do(admin, "POST", "/targets", "do=machine&kind=ssh&name=srv-seul&host=10.0.0.10&port=22"); w.Code != 303 {
		t.Fatalf("création cible seule : %d %s", w.Code, w.Body)
	}
	var after int
	s.d.QueryRow(`SELECT count(*) FROM accounts`).Scan(&after)
	if after != before {
		t.Fatalf("compte créé alors que les champs étaient vides : %d -> %d", before, after)
	}
	var seul int64
	s.d.QueryRow(`SELECT coalesce(account_id,0) FROM machines WHERE name='srv-seul'`).Scan(&seul)
	if seul != 0 {
		t.Fatalf("cible seule reliée à un compte : %d", seul)
	}
}

// TestIdentifiantsSurFicheCible : on peut corriger les identifiants d'une cible directement sur sa
// fiche (do=creds), et en créer pour une cible qui n'en avait pas, sans passer par « Comptes
// cibles ». Secret vide pour éviter l'appel passerelle (socket absente en test).
func TestIdentifiantsSurFicheCible(t *testing.T) {
	s := setup(t)
	admin := s.user(1, 1, auth.StageFull)

	// Cible SSH : l'identifiant est posé à la création (désormais obligatoire), compte relié d'office.
	if w := s.do(admin, "POST", "/targets", "do=machine&kind=ssh&name=srv-edit&host=10.0.0.20&port=22&acc_user=adm"); w.Code != 303 {
		t.Fatalf("création cible SSH : %d %s", w.Code, w.Body)
	}
	var mid, aid int64
	var user, nets string
	if err := s.d.QueryRow(`SELECT m.id,a.id,a.username,a.networks FROM machines m JOIN accounts a ON a.id=m.account_id WHERE m.name='srv-edit'`).Scan(&mid, &aid, &user, &nets); err != nil {
		t.Fatalf("compte non relié à la création : %v", err)
	}
	if user != "adm" || nets != "10.0.0.20/32" {
		t.Fatalf("compte mal rempli : user=%q nets=%q (attendu adm / 10.0.0.20/32)", user, nets)
	}
	path := fmt.Sprintf("/targets/%d", mid)

	// Correction de l'identifiant sur la fiche : le même compte est mis à jour, sans doublon.
	if w := s.do(admin, "POST", path, "do=creds&acc_user=adm2&acc_secret="); w.Code != 303 {
		t.Fatalf("correction de l'identifiant : %d %s", w.Code, w.Body)
	}
	var aid2 int64
	s.d.QueryRow(`SELECT a.id,a.username FROM accounts a JOIN machines m ON m.account_id=a.id WHERE m.id=?`, mid).Scan(&aid2, &user)
	if aid2 != aid || user != "adm2" {
		t.Fatalf("identifiant non corrigé en place : id=%d user=%q (attendu %d / adm2)", aid2, user, aid)
	}
	var n int
	s.d.QueryRow(`SELECT count(*) FROM accounts`).Scan(&n)
	if n != 1 {
		t.Fatalf("doublon de compte après correction : %d comptes", n)
	}

	// Identifiant vidé sur une cible SSH : refusé, rien changé.
	s.do(admin, "POST", path, "do=creds&acc_user=&acc_secret=")
	if msg := s.flash(admin); !strings.Contains(msg, "identifiant") {
		t.Fatalf("SSH sans identifiant non refusé : %q", msg)
	}
	s.d.QueryRow(`SELECT username FROM accounts WHERE id=?`, aid).Scan(&user)
	if user != "adm2" {
		t.Fatalf("identifiant modifié malgré le refus : %q", user)
	}

	// Cible VNC créée sans identifiants : aucun compte relié, puis on en ajoute un SUR LA FICHE.
	if w := s.do(admin, "POST", "/targets", "do=machine&kind=vnc&name=poste-vnc&host=10.0.0.21&port=5900&auth=vnc"); w.Code != 303 {
		t.Fatalf("création cible VNC : %d %s", w.Code, w.Body)
	}
	var vid, linked int64
	s.d.QueryRow(`SELECT id,coalesce(account_id,0) FROM machines WHERE name='poste-vnc'`).Scan(&vid, &linked)
	if linked != 0 {
		t.Fatalf("cible VNC déjà reliée à un compte : %d", linked)
	}
	if w := s.do(admin, "POST", fmt.Sprintf("/targets/%d", vid), "do=creds&acc_user=svc&acc_secret="); w.Code != 303 {
		t.Fatalf("ajout d'identifiants sur la fiche VNC : %d %s", w.Code, w.Body)
	}
	var vuser, vnets string
	if err := s.d.QueryRow(`SELECT a.username,a.networks FROM accounts a JOIN machines m ON m.account_id=a.id WHERE m.id=?`, vid).Scan(&vuser, &vnets); err != nil {
		t.Fatalf("compte non créé/relié sur la fiche VNC : %v", err)
	}
	if vuser != "svc" || vnets != "10.0.0.21/32" {
		t.Fatalf("compte VNC mal rempli : user=%q nets=%q (attendu svc / 10.0.0.21/32)", vuser, vnets)
	}
}

// TestReseauDepuisHote : les réseaux autorisés d'un compte cible. Hôte IP et champ vide donnent
// l'adresse exacte ; un nom DNS exige un réseau explicite ; un réseau trop large est refusé pour
// que le secret ne parte pas n'importe où.
func TestReseauDepuisHote(t *testing.T) {
	cas := []struct {
		host, champ, veut, err string
	}{
		{"10.0.0.5", "", "10.0.0.5/32", ""},
		{"srv.exemple.com", "", "", "nom DNS"},
		{"srv.exemple.com", "10.0.10.0/24", "10.0.10.0/24", ""},
		{"10.0.0.5", "0.0.0.0/0", "", "trop large"},
		{"10.0.0.5", "10.0.0.0/8", "", "trop large"},
		{"10.0.0.5", "pas-un-reseau", "", "invalide"},
		{"10.0.0.5", "10.0.1.0/24 10.0.2.0/24", "10.0.1.0/24 10.0.2.0/24", ""},
	}
	for _, c := range cas {
		got, err := reseauDepuisHote(c.host, c.champ)
		if c.err != "" {
			if err == nil || !strings.Contains(err.Error(), c.err) {
				t.Errorf("reseauDepuisHote(%q,%q) : attendu erreur contenant %q, obtenu %v / %q", c.host, c.champ, c.err, err, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("reseauDepuisHote(%q,%q) : erreur inattendue %v", c.host, c.champ, err)
		} else if got != c.veut {
			t.Errorf("reseauDepuisHote(%q,%q) = %q, attendu %q", c.host, c.champ, got, c.veut)
		}
	}
}

// TestFicheIdentifiantsParType : la fiche adapte le panneau d'identifiants au type d'accès et au
// mode VNC. SSH et VNC MS-Logon montrent l'identifiant ; VNC par mot de passe montre le mot de
// passe seul ; VNC sans authentification et Web n'ont pas de panneau d'identifiants.
func TestFicheIdentifiantsParType(t *testing.T) {
	s := setup(t)
	admin := s.user(1, 1, auth.StageFull)
	fiche := func(q string) string {
		if w := s.do(admin, "POST", "/targets", q); w.Code != 303 {
			t.Fatalf("création %q : %d %s", q, w.Code, w.Body)
		}
		var id int64
		s.d.QueryRow(`SELECT id FROM machines ORDER BY id DESC LIMIT 1`).Scan(&id)
		w := s.do(admin, "GET", fmt.Sprintf("/targets/%d", id), "")
		if w.Code != 200 {
			t.Fatalf("fiche %d : %d", id, w.Code)
		}
		return w.Body.String()
	}
	if b := fiche("do=machine&kind=ssh&name=t-ssh&host=10.0.0.30&port=22&acc_user=adm"); !strings.Contains(b, `name="acc_user"`) {
		t.Error("SSH : le champ identifiant devrait être présent")
	}
	if b := fiche("do=machine&kind=vnc&name=t-ml&host=10.0.0.31&port=5900&auth=mslogon"); !strings.Contains(b, `name="acc_user"`) {
		t.Error("VNC MS-Logon : le champ identifiant devrait être présent")
	}
	if b := fiche("do=machine&kind=vnc&name=t-vnc&host=10.0.0.32&port=5900&auth=vnc"); strings.Contains(b, `name="acc_user"`) || !strings.Contains(b, `name="acc_secret"`) {
		t.Error("VNC par mot de passe : mot de passe seul, sans champ identifiant")
	}
	if b := fiche("do=machine&kind=vnc&name=t-none&host=10.0.0.33&port=5900&auth=none"); strings.Contains(b, `name="acc_secret"`) {
		t.Error("VNC sans authentification : aucun panneau d'identifiants attendu")
	}
	if b := fiche("do=machine&kind=web&scheme=https&name=t-web&host=10.0.0.34&port=443"); strings.Contains(b, `name="acc_secret"`) {
		t.Error("Web : aucun panneau d'identifiants attendu")
	}
}

// TestDeblocageExceptionnel : hors plage horaire, une autorisation portant la fonction de déblocage
// exceptionnel peut être levée par une ligne breakglass active. La décision reste prise par
// access.Check côté passerelle ; le déblocage lève la plage horaire ET force l'enregistrement, est
// borné (expire), exige un motif, et n'est pas offert par une autorisation sans la fonction.
func TestDeblocageExceptionnel(t *testing.T) {
	s := setup(t)
	u := s.user(1, 5, auth.StageFull) // rôle Utilisateur : droit « se connecter »
	s.exec(`INSERT INTO ugroups VALUES(1,'g')`)
	s.exec(`INSERT INTO ugroup_members VALUES(1,1)`)
	s.exec(`INSERT INTO mgroups(id,name) VALUES(1,'m')`)
	s.exec(`INSERT INTO machines(id,name,host,port,auth,allow_weak,kind) VALUES(1,'srv','10.0.0.5',22,'none',0,'ssh')`)
	s.exec(`INSERT INTO mgroup_members VALUES(1,1)`)
	// Plage fermée en permanence + fonction de déblocage (bit 1024).
	s.exec(`INSERT INTO timeframes(id,name,hours) VALUES(9,'fermee','0,0,0,0,0,0,0')`)
	s.exec(`INSERT INTO grants(id,name,ugroup_id,mgroup_id,timeframe_id,features) VALUES(1,'g',1,1,9,1024)`)

	// Hors plage : Check refuse (ErrHours) mais renvoie l'autorisation peuplée (pour juger l'éligibilité).
	g, err := access.Check(context.Background(), s.d, 1, 1, 1, time.Now())
	if !errors.Is(err, access.ErrHours) {
		t.Fatalf("hors plage attendu, obtenu %v", err)
	}
	if g == nil || !g.Features.Has(access.BreakGlass) {
		t.Fatal("l'autorisation devrait être renvoyée avec la fonction de déblocage")
	}

	// La page de déblocage s'affiche pour un accès éligible hors plage.
	if w := s.do(u, "GET", "/breakglass?grant=1&machine=1", ""); w.Code != 200 || !strings.Contains(w.Body.String(), `name="code"`) {
		t.Fatalf("page de déblocage : %d %s", w.Code, w.Body)
	}
	s.vraiePasserelle()
	// Motif obligatoire.
	s.do(u, "POST", "/breakglass", "grant=1&machine=1&reason=&code=000000")
	if msg := s.flash(u); !strings.Contains(msg, "motif") {
		t.Fatalf("motif non exigé : %q", msg)
	}

	// Déblocage actif posé en base (le MFA passe par la passerelle, absente en test) : Check lève la
	// plage ET force l'enregistrement.
	s.exec(`INSERT INTO breakglass(user_id,grant_id,machine_id,reason,created,expires) VALUES(1,1,1,'test',?,?)`, time.Now().Unix(), time.Now().Add(time.Hour).Unix())
	if g, err = access.Check(context.Background(), s.d, 1, 1, 1, time.Now()); err != nil {
		t.Fatalf("déblocage actif : accès attendu, obtenu %v", err)
	}
	if !g.BreakGlass || !g.Record {
		t.Fatalf("déblocage : BreakGlass=%v Record=%v (attendu true/true)", g.BreakGlass, g.Record)
	}
	// Une fois débloquée, la cible peut s'ouvrir depuis « Mes accès ».
	if b := s.do(u, "GET", "/access", "").Body.String(); !strings.Contains(b, "/ssh?grant=1") {
		t.Fatal("accès débloqué mais aucun bouton pour l'ouvrir")
	}

	// Déblocage expiré : la plage redevient fermante.
	s.exec(`UPDATE breakglass SET expires=? WHERE user_id=1`, time.Now().Add(-time.Minute).Unix())
	if _, err = access.Check(context.Background(), s.d, 1, 1, 1, time.Now()); !errors.Is(err, access.ErrHours) {
		t.Fatalf("déblocage expiré : hors plage attendu, obtenu %v", err)
	}

	// Une autorisation sans la fonction de déblocage ne propose pas la page.
	s.exec(`UPDATE grants SET features=0 WHERE id=1`)
	if w := s.do(u, "GET", "/breakglass?grant=1&machine=1", ""); w.Code != 400 {
		t.Fatalf("déblocage non autorisé : 400 attendu, obtenu %d", w.Code)
	}
}

// TestSuppressionUtilisateur : un administrateur des accès peut supprimer un compte simple ; les
// garde-fous refusent l'auto-suppression et la suppression d'un compte d'administration ; les
// sessions et rattachements du compte supprimé partent en cascade, et l'action est journalisée
// (l'audit, en ajout seul et sans clé vers users, est conservé).
func TestSuppressionUtilisateur(t *testing.T) {
	s := setup(t)
	admin := s.user(1, 1, auth.StageFull) // Administrateur des accès : users+grants
	s.user(10, 2, auth.StageFull)         // Responsable sécurité : maintient le rôle « roles » actif
	s.user(2, 5, auth.StageFull)          // utilisateur simple = cible supprimable
	s.exec(`INSERT INTO ugroups VALUES(1,'g')`)
	s.exec(`INSERT INTO ugroup_members VALUES(1,2)`)

	var n int
	s.d.QueryRow(`SELECT count(*) FROM web_sessions WHERE user_id=2`).Scan(&n)
	if n == 0 {
		t.Fatal("prérequis : l'utilisateur 2 devrait avoir une session ouverte")
	}

	// Suppression d'un compte simple : réussie.
	if w := s.do(admin, "POST", "/users/2", "do=delete"); w.Code != 303 {
		t.Fatalf("suppression refusée à tort : %d %s", w.Code, w.Body)
	}
	s.d.QueryRow(`SELECT count(*) FROM users WHERE id=2`).Scan(&n)
	if n != 0 {
		t.Fatalf("utilisateur non supprimé : %d", n)
	}
	s.d.QueryRow(`SELECT count(*) FROM web_sessions WHERE user_id=2`).Scan(&n)
	if n != 0 {
		t.Fatalf("sessions non fermées en cascade : %d", n)
	}
	s.d.QueryRow(`SELECT count(*) FROM ugroup_members WHERE user_id=2`).Scan(&n)
	if n != 0 {
		t.Fatalf("appartenances de groupe non retirées : %d", n)
	}
	s.d.QueryRow(`SELECT count(*) FROM audit WHERE event='utilisateur.supprime' AND detail='u2'`).Scan(&n)
	if n == 0 {
		t.Fatal("suppression non journalisée")
	}

	// Auto-suppression : refusée.
	s.do(admin, "POST", "/users/1", "do=delete")
	if msg := s.flash(admin); !strings.Contains(msg, "propre compte") {
		t.Fatalf("auto-suppression non refusée : %q", msg)
	}
	s.d.QueryRow(`SELECT count(*) FROM users WHERE id=1`).Scan(&n)
	if n != 1 {
		t.Fatal("l'administrateur s'est supprimé lui-même")
	}

	// Suppression d'un compte d'administration depuis le portail : refusée.
	s.do(admin, "POST", "/users/10", "do=delete")
	if msg := s.flash(admin); !strings.Contains(msg, "rôle d'administration") {
		t.Fatalf("suppression d'un compte d'administration non refusée : %q", msg)
	}
	s.d.QueryRow(`SELECT count(*) FROM users WHERE id=10`).Scan(&n)
	if n != 1 {
		t.Fatal("un compte d'administration a été supprimé depuis le portail")
	}
}

// TestConnexionDirecteSansMotif : quand l'autorisation n'exige ni motif ni TOTP, la page de
// connexion n'affiche pas le champ du motif et se connecte directement (attribut data-direct, lu
// par les clients). Quand un motif est exigé, l'écran et le champ requis restent. Les contrôles
// passerelle (motif exigé, plage horaire, approbation) sont inchangés par ailleurs.
func TestConnexionDirecteSansMotif(t *testing.T) {
	s := setup(t)
	u := s.user(1, 6, auth.StageFull)
	s.exec(`INSERT INTO ugroups VALUES(1,'g')`)
	s.exec(`INSERT INTO ugroup_members VALUES(1,1)`)
	s.exec(`INSERT INTO mgroups(id,name) VALUES(1,'m'),(2,'m2')`)
	s.exec(`INSERT INTO machines(id,name,host,port,auth,allow_weak,kind) VALUES(1,'srv','10.0.0.5',22,'none',0,'ssh')`)
	s.exec(`INSERT INTO machine_ssh(machine_id,port) VALUES(1,22)`)
	s.exec(`INSERT INTO machines(id,name,host,port,auth,allow_weak,kind) VALUES(2,'poste','10.0.0.6',5900,'vnc',0,'vnc')`)
	s.exec(`INSERT INTO mgroup_members VALUES(1,1),(2,2)`)
	// Sans motif ni TOTP, plage Toujours, sans approbation : connexion directe (SSH grant 1, VNC grant 3).
	s.exec(`INSERT INTO grants(id,name,ugroup_id,mgroup_id,timeframe_id,features,need_reason,need_mfa) VALUES(1,'direct',1,1,1,0,0,0)`)
	// Avec motif : l'écran du motif reste (grant 2).
	s.exec(`INSERT INTO grants(id,name,ugroup_id,mgroup_id,timeframe_id,features,need_reason,need_mfa) VALUES(2,'motif',1,1,1,0,1,0)`)
	s.exec(`INSERT INTO grants(id,name,ugroup_id,mgroup_id,timeframe_id,features,need_reason,need_mfa) VALUES(3,'vncdirect',1,2,1,0,0,0)`)

	// SSH sans motif : connexion directe, pas de champ motif.
	b := s.do(u, "GET", "/ssh?grant=1&machine=1", "").Body.String()
	if !strings.Contains(b, `data-direct="1"`) {
		t.Fatal("SSH sans motif : connexion directe non activée (data-direct absent)")
	}
	if strings.Contains(b, `name="reason"`) {
		t.Fatal("SSH sans motif : le champ motif ne devrait pas apparaître")
	}

	// SSH avec motif : pas de connexion directe, champ motif requis présent.
	b = s.do(u, "GET", "/ssh?grant=2&machine=1", "").Body.String()
	if strings.Contains(b, `data-direct="1"`) {
		t.Fatal("SSH avec motif : la connexion directe ne devrait pas être activée")
	}
	if !strings.Contains(b, `name="reason"`) || !strings.Contains(b, "required") {
		t.Fatal("SSH avec motif : le champ motif requis devrait apparaître")
	}

	// VNC sans motif : connexion directe, pas de champ motif.
	b = s.do(u, "GET", "/vnc?grant=3&machine=2", "").Body.String()
	if !strings.Contains(b, `data-direct="1"`) {
		t.Fatal("VNC sans motif : connexion directe non activée")
	}
	if strings.Contains(b, `name="reason"`) {
		t.Fatal("VNC sans motif : le champ motif ne devrait pas apparaître")
	}
}

// La page cible permet de configurer la console web HTTPS (port + activation) sous le droit
// « targets » en édition ; un lecteur (niveau 1) ne peut pas l'écrire, un port invalide est refusé.
func TestTargetConsoleWeb(t *testing.T) {
	s := setup(t)
	admin := s.user(1, 1, auth.StageFull)  // rôle 1 : targets=2 (édition)
	reader := s.user(2, 4, auth.StageFull) // rôle 4 : targets=1 (lecture)
	s.exec(`INSERT INTO machines(id,name,host,port,auth,allow_weak,kind,scheme) VALUES(1,'srv','10.0.0.9',443,'none',0,'web','https')`)
	s.exec(`INSERT INTO machine_web(machine_id,port,enabled) VALUES(1,443,1)`)

	if w := s.do(admin, "GET", "/targets/1", ""); w.Code != 200 || !strings.Contains(w.Body.String(), "Certificat épinglé") {
		t.Fatalf("section console web (certificat) absente : %d", w.Code)
	}
	if w := s.do(admin, "POST", "/targets/1", "do=web&port=443&enabled=on"); w.Code != 303 {
		t.Fatalf("enregistrement console web : %d", w.Code)
	}
	var port, enabled int
	if err := s.d.QueryRow(`SELECT port,enabled FROM machine_web WHERE machine_id=1`).Scan(&port, &enabled); err != nil {
		t.Fatal(err)
	}
	if port != 443 || enabled != 1 {
		t.Fatalf("machine_web = %d,%d", port, enabled)
	}
	// mise à jour (upsert) : nouveau port, désactivée
	if w := s.do(admin, "POST", "/targets/1", "do=web&port=8443"); w.Code != 303 {
		t.Fatalf("mise à jour console web : %d", w.Code)
	}
	if err := s.d.QueryRow(`SELECT port,enabled FROM machine_web WHERE machine_id=1`).Scan(&port, &enabled); err != nil {
		t.Fatal(err)
	}
	if port != 8443 || enabled != 0 {
		t.Fatalf("après mise à jour, machine_web = %d,%d", port, enabled)
	}
	// port invalide refusé, la configuration précédente est conservée
	s.do(admin, "POST", "/targets/1", "do=web&port=0")
	if msg := s.flash(admin); !strings.Contains(msg, "Port invalide") {
		t.Fatalf("port invalide non signalé : %q", msg)
	}
	if err := s.d.QueryRow(`SELECT port,enabled FROM machine_web WHERE machine_id=1`).Scan(&port, &enabled); err != nil {
		t.Fatal(err)
	}
	if port != 8443 || enabled != 0 {
		t.Fatalf("port invalide a modifié la config : %d,%d", port, enabled)
	}
	// un lecteur (targets=1) ne peut pas écrire la console web
	if w := s.do(reader, "POST", "/targets/1", "do=web&port=8443&enabled=on"); w.Code != 403 {
		t.Fatalf("lecteur a pu écrire : %d", w.Code)
	}
}

// L'épinglage d'une empreinte (première confiance) écrit machine_certs avec l'auteur et le journal ;
// une empreinte invalide est refusée ; le retrait l'efface ; un lecteur (niveau 1) ne peut pas écrire.
func TestTargetCertEpinglage(t *testing.T) {
	s := setup(t)
	admin := s.user(1, 1, auth.StageFull)
	reader := s.user(2, 4, auth.StageFull)
	s.exec(`INSERT INTO machines(id,name,host,port,auth,allow_weak,kind,scheme) VALUES(1,'srv','10.0.0.9',443,'none',0,'web','https')`)
	s.exec(`INSERT INTO machine_web(machine_id,port,enabled) VALUES(1,443,1)`)
	fp := strings.Repeat("ab:", 31) + "ab" // 32 octets hex en deux-points

	if w := s.do(admin, "POST", "/targets/1", "do=pin&fingerprint="+fp+"&expires=1893456000"); w.Code != 303 {
		t.Fatalf("épinglage : %d", w.Code)
	}
	var by string
	var exp int64
	if err := s.d.QueryRow(`SELECT pinned_by,cert_expires FROM machine_certs WHERE machine_id=1 AND fingerprint=?`, fp).Scan(&by, &exp); err != nil {
		t.Fatal(err)
	}
	if by != "u1" {
		t.Fatalf("pinned_by = %q, attendu u1", by)
	}
	if exp != 1893456000 {
		t.Fatalf("cert_expires = %d, attendu 1893456000", exp)
	}
	var n int
	s.d.QueryRow(`SELECT count(*) FROM audit WHERE event='cible.cert_epingle'`).Scan(&n)
	if n != 1 {
		t.Fatalf("%d trace(s) cible.cert_epingle, attendu 1", n)
	}
	if w := s.do(admin, "GET", "/targets/1", ""); !strings.Contains(w.Body.String(), fp) {
		t.Fatalf("empreinte absente de la page cible")
	}
	// empreinte invalide refusée, rien épinglé de plus
	s.do(admin, "POST", "/targets/1", "do=pin&fingerprint=pasuneempreinte")
	if msg := s.flash(admin); !strings.Contains(msg, "invalide") {
		t.Fatalf("empreinte invalide non signalée : %q", msg)
	}
	s.d.QueryRow(`SELECT count(*) FROM machine_certs WHERE machine_id=1`).Scan(&n)
	if n != 1 {
		t.Fatalf("empreinte invalide acceptée : %d lignes", n)
	}
	// retrait
	if w := s.do(admin, "POST", "/targets/1", "do=unpin&fingerprint="+fp); w.Code != 303 {
		t.Fatalf("retrait : %d", w.Code)
	}
	s.d.QueryRow(`SELECT count(*) FROM machine_certs WHERE machine_id=1`).Scan(&n)
	if n != 0 {
		t.Fatalf("empreinte non retirée : %d", n)
	}
	// un lecteur (targets=1) ne peut pas épingler
	if w := s.do(reader, "POST", "/targets/1", "do=pin&fingerprint="+fp); w.Code != 403 {
		t.Fatalf("lecteur a pu épingler : %d", w.Code)
	}
}

func TestPrivilegeEscalation(t *testing.T) {
	s := setup(t)
	acc, sec := s.user(1, 1, auth.StageFull), s.user(2, 2, auth.StageFull)
	full := s.user(3, 6, auth.StageFull)
	s.user(4, 5, auth.StageFull)
	roles := func(id int64) (n int) {
		s.d.QueryRow(`SELECT coalesce(sum(1<<role_id),0) FROM user_roles WHERE user_id=?`, id).Scan(&n)
		return
	}
	try := func(what, tok, path, form, want string) {
		t.Helper()
		before := [5]int{0, roles(1), roles(2), roles(3), roles(4)}
		w := s.do(tok, "POST", path, form)
		if got := s.flash(tok); w.Code != 403 && !strings.Contains(got, want) || w.Code == 403 && want != "403" {
			t.Errorf("%s : %d %q", what, w.Code, got)
		}
		if after := [5]int{0, roles(1), roles(2), roles(3), roles(4)}; after != before {
			t.Errorf("%s : les rôles ont changé, %v puis %v", what, before, after)
		}
	}
	try("gestionnaire des comptes se donne un rôle", acc, "/users/1", "do=roles&role=2", "403")
	try("responsable sécurité se donne un rôle", sec, "/users/2", "do=roles&role=1", "ses propres rôles")
	try("rôle complet par le web", sec, "/users/4", "do=roles&role=6", "console du serveur")
	try("rôle complet par l'administrateur complet", full, "/users/4", "do=roles&role=5&role=6", "console du serveur")
	try("retrait du rôle complet", sec, "/users/3", "do=roles", "console du serveur")
	try("cumul droits et rôles", sec, "/users/4", "do=roles&role=1&role=2", "cumul refusé")
	try("cumul sessions et relecture", sec, "/users/4", "do=roles&role=4&role=5", "cumul refusé")
	try("son propre rôle", sec, "/roles", "id=2&p-grants=2", "qu'il porte lui-même")
	try("rôle complet modifié", sec, "/roles", "id=6&p-users=1", "pas modifiable")
	try("rôle complet supprimé", sec, "/roles", "id=6&do=delete", "pas modifiable")
	try("permission inconnue", sec, "/roles", "id=5&p-connect=2&p-full=2", "Rôle enregistré")
	try("cumul par modification d'un rôle", sec, "/roles", "id=1&p-users=2&p-grants=2&p-roles=2", "cumul refusé")
	try("réinitialiser un responsable sécurité", acc, "/users/2", "do=reset", "console du serveur")
	try("désactiver un administrateur complet", acc, "/users/3", "do=disable", "console du serveur")
	var n int
	s.d.QueryRow(`SELECT count(*) FROM role_perms WHERE perm='full'`).Scan(&n)
	if n != 1 {
		t.Fatal("permission complète copiée")
	}
	// Le dernier administrateur ne peut pas disparaître.
	s.exec(`DELETE FROM user_roles WHERE user_id=3`)
	try("dernier gestionnaire", sec, "/users/1", "do=roles", "au moins une personne")
}

func TestLogin(t *testing.T) {
	s := setup(t)
	ctx := context.Background()
	h, _ := auth.HashPassword(ctx, "bonne phrase de passe")
	s.exec(`INSERT INTO users(id,name,display,pw_hash,must_change,created) VALUES(1,'lea','L',?,0,0),(2,'max','M',?,1,0)`, h, h)
	login := func(name, pw string) *httptest.ResponseRecorder {
		return s.do("", "POST", "/login", "name="+name+"&password="+strings.ReplaceAll(pw, " ", "+"))
	}
	a, b := login("lea", "faux"), login("motdepasse-tape-ici", "faux")
	if a.Code != b.Code || a.Body.String() != b.Body.String() {
		t.Fatal("la réponse distingue un compte existant")
	}
	if login("max", "bonne phrase de passe").Code != 401 {
		t.Fatal("mot de passe provisoire expiré accepté")
	}
	w := login("LEA", "bonne phrase de passe")
	if w.Code != 303 || w.Header().Get("Location") != "/totp" {
		t.Fatal("connexion refusée", w.Code)
	}
	if c := w.Header().Get("Set-Cookie"); !strings.Contains(c, "HttpOnly; Secure; SameSite=Strict") {
		t.Fatal(c)
	}
	for _, name := range []string{"lea", "personne"} {
		last := 0
		for range 6 {
			last = login(name, "faux").Code
		}
		if last != 429 {
			t.Fatalf("%s : pas de blocage, %d", name, last)
		}
	}
	var n int
	s.d.QueryRow(`SELECT count(*) FROM audit WHERE actor||detail LIKE '%tape-ici%'`).Scan(&n)
	if n != 0 {
		t.Fatal("nom inconnu recopié dans le journal")
	}
}

func TestLoginLDAP(t *testing.T) {
	s := setup(t)
	// Compte provisionné sur annuaire : source = "ad-test", aucun mot de passe local utile.
	s.exec(`INSERT INTO users(id,name,display,pw_hash,totp_ok,must_change,created,auth_source)
		VALUES(1,'u1','U','x',0,0,0,'ad-test')`)

	var appele bool
	s.p.Annuaires = map[string]ldapauth.Config{"ad-test": {
		URL: "ldaps://dc", BaseDN: "dc=x", FiltreUtilisateur: "(uid=%s)", DNService: "cn=svc",
	}}
	s.p.ldapAuth = func(_ context.Context, _ ldapauth.Config, id, pw string) (ldapauth.Resultat, error) {
		appele = true
		if id == "u1" && pw == "bonmdp" {
			return ldapauth.Resultat{DN: "cn=u1"}, nil
		}
		return ldapauth.Resultat{}, ldapauth.ErrRefus
	}

	// Bon mot de passe AD : la connexion passe à l'étape MFA du bastion (toujours exigée).
	w := s.do("", "POST", "/login", "name=u1&password=bonmdp")
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/totp" {
		t.Fatalf("connexion AD valide : code %d, Location %q (attendu 303 vers /totp)", w.Code, w.Header().Get("Location"))
	}
	if !appele {
		t.Fatal("l'annuaire n'a pas été consulté pour un compte à source annuaire")
	}

	// Mauvais mot de passe : refusé.
	if w := s.do("", "POST", "/login", "name=u1&password=faux"); w.Code != http.StatusUnauthorized {
		t.Fatalf("mauvais mot de passe AD : code %d, attendu 401", w.Code)
	}

	// Annuaire non configuré : échec fermé, l'annuaire n'est pas consulté.
	s.p.Annuaires = nil
	appele = false
	if w := s.do("", "POST", "/login", "name=u1&password=bonmdp"); w.Code != http.StatusUnauthorized {
		t.Fatalf("annuaire non configuré : code %d, attendu 401 (échec fermé)", w.Code)
	}
	if appele {
		t.Fatal("annuaire non configuré : aucune connexion ne doit être tentée")
	}
}

func TestUserSource(t *testing.T) {
	s := setup(t)
	admin := s.user(1, 1, auth.StageFull) // administrateur complet (droit users en écriture)
	// Cible : compte simple sans rôle, donc modifiable.
	s.exec(`INSERT INTO users(id,name,display,pw_hash,must_change,created) VALUES(5,'cible','C','x',0,0)`)
	s.p.Annuaires = map[string]ldapauth.Config{"ad-test": {}}

	// Passer la cible en source annuaire : auth_source mis à jour, must_change remis à 0.
	s.do(admin, "POST", "/users/5", "do=source&source=ad-test")
	var src string
	var mc int64
	s.d.QueryRow(`SELECT auth_source,must_change FROM users WHERE id=5`).Scan(&src, &mc)
	if src != "ad-test" || mc != 0 {
		t.Fatalf("après source annuaire : auth_source=%q must_change=%d (attendu ad-test, 0)", src, mc)
	}
	// Annuaire inconnu : refusé, la source ne change pas.
	s.do(admin, "POST", "/users/5", "do=source&source=inexistant")
	s.d.QueryRow(`SELECT auth_source FROM users WHERE id=5`).Scan(&src)
	if src != "ad-test" {
		t.Fatalf("annuaire inconnu a modifié la source : %q", src)
	}
	// Retour en local : impose une réinitialisation (must_change=1).
	s.do(admin, "POST", "/users/5", "do=source&source=local")
	s.d.QueryRow(`SELECT auth_source,must_change FROM users WHERE id=5`).Scan(&src, &mc)
	if src != "local" || mc != 1 {
		t.Fatalf("retour local : auth_source=%q must_change=%d (attendu local, 1)", src, mc)
	}
}

func TestLoginLocalIgnoreAnnuaire(t *testing.T) {
	s := setup(t)
	h, _ := auth.HashPassword(context.Background(), "bonne phrase de passe")
	// Compte local (source par défaut 'local').
	s.exec(`INSERT INTO users(id,name,display,pw_hash,must_change,created) VALUES(1,'lea','L',?,0,0)`, h)
	s.p.ldapAuth = func(context.Context, ldapauth.Config, string, string) (ldapauth.Resultat, error) {
		t.Fatal("l'annuaire ne doit jamais être consulté pour un compte local")
		return ldapauth.Resultat{}, nil
	}
	// Mauvais mot de passe local : refusé sans consulter l'annuaire.
	if w := s.do("", "POST", "/login", "name=lea&password=faux"); w.Code != http.StatusUnauthorized {
		t.Fatalf("compte local, mauvais mot de passe : code %d, attendu 401", w.Code)
	}
}

func TestHeadersAndHost(t *testing.T) {
	s := setup(t)
	w := s.do("", "GET", "/login", "")
	for k, want := range map[string]string{"Content-Security-Policy": "default-src 'none'", "Strict-Transport-Security": "max-age", "X-Frame-Options": "DENY", "Cache-Control": "no-store"} {
		if !strings.Contains(w.Header().Get(k), want) {
			t.Errorf("%s : %q", k, w.Header().Get(k))
		}
	}
	r := httptest.NewRequest("GET", "https://autre.test/login", nil)
	x := httptest.NewRecorder()
	s.h.ServeHTTP(x, r)
	if x.Code != http.StatusMisdirectedRequest {
		t.Error("nom inconnu accepté")
	}
	r = httptest.NewRequest("POST", "https://bastion.test/login", nil)
	r.Header.Set("Sec-Fetch-Site", "cross-site")
	x = httptest.NewRecorder()
	s.h.ServeHTTP(x, r)
	if x.Code != 403 {
		t.Error("formulaire d'un autre site accepté")
	}
	for _, p := range []string{"/static/", "/static/novnc/", "/static/../portal.go", "/static/%2e%2e/pages.html"} {
		if w := s.do("", "GET", p, ""); w.Code == 200 {
			t.Errorf("%s servi", p)
		}
	}
}

// Un poste UltraVNC authentifié par simple mot de passe (auth 'vnc') mais marqué « poste UltraVNC »
// (ultravnc=1) doit exposer les fonctions avancées, comme un poste MS-Logon. Sans le marqueur, elles
// restent masquées (cas d'un VNC simple ou d'un poste Linux).
func TestVncUltraMotDePasse(t *testing.T) {
	s := setup(t)
	u := s.user(1, 6, auth.StageFull)
	s.exec(`INSERT INTO ugroups VALUES(1,'g')`)
	s.exec(`INSERT INTO ugroup_members VALUES(1,1)`)
	s.exec(`INSERT INTO mgroups(id,name) VALUES(1,'m1'),(2,'m2')`)
	// Poste en mot de passe, marqué UltraVNC.
	s.exec(`INSERT INTO machines(id,name,host,port,auth,allow_weak,ultravnc) VALUES(1,'ultrapw','10.0.0.5',5900,'vnc',0,1)`)
	// Poste en mot de passe, NON marqué.
	s.exec(`INSERT INTO machines(id,name,host,port,auth,allow_weak,ultravnc) VALUES(2,'simplepw','10.0.0.6',5900,'vnc',0,0)`)
	s.exec(`INSERT INTO mgroup_members VALUES(1,1),(2,2)`)
	// features : Input(1)+Screen(4)+Chat(8)+FileSend(16)+FileRecv(32)+BlockInput(128)=189.
	s.exec(`INSERT INTO grants(id,name,ugroup_id,mgroup_id,timeframe_id,features) VALUES(1,'g1',1,1,1,189)`)
	s.exec(`INSERT INTO grants(id,name,ugroup_id,mgroup_id,timeframe_id,features) VALUES(2,'g2',1,2,1,189)`)

	marque := s.do(u, "GET", "/vnc?grant=1&machine=1", "").Body.String()
	for _, want := range []string{`id="blockinput"`, `id="monitor"`, `id="chatbtn"`, `id="filesbtn"`} {
		if !strings.Contains(marque, want) {
			t.Errorf("poste UltraVNC en mot de passe marqué : %s attendu", want)
		}
	}
	nonMarque := s.do(u, "GET", "/vnc?grant=2&machine=2", "").Body.String()
	for _, absent := range []string{`id="blockinput"`, `id="monitor"`, `id="chatbtn"`, `id="filesbtn"`} {
		if strings.Contains(nonMarque, absent) {
			t.Errorf("poste VNC en mot de passe non marqué : %s ne devrait pas apparaître", absent)
		}
	}
}

// TestVncTransfertMasquage vérifie que les commandes de transfert n'apparaissent que si le droit
// correspondant est accordé (envoi = FileSend 16, récupération = FileRecv 32) ET sur un poste
// UltraVNC (mslogon). Un poste VNC simple n'affiche aucune commande de transfert.
func TestVncTransfertMasquage(t *testing.T) {
	s := setup(t)
	u := s.user(1, 6, auth.StageFull)
	s.exec(`INSERT INTO ugroups VALUES(1,'g')`)
	s.exec(`INSERT INTO ugroup_members VALUES(1,1)`)
	s.exec(`INSERT INTO mgroups(id,name) VALUES(1,'m1'),(2,'m2')`)
	s.exec(`INSERT INTO machines(id,name,host,port,auth,allow_weak) VALUES(1,'ultra','10.0.0.5',5900,'mslogon',0)`)
	s.exec(`INSERT INTO machines(id,name,host,port,auth,allow_weak) VALUES(2,'simple','10.0.0.6',5900,'vnc',0)`)
	s.exec(`INSERT INTO mgroup_members VALUES(1,1),(2,2)`)
	// grant 1 : FileSend(16)+FileRecv(32)=48, poste UltraVNC.
	s.exec(`INSERT INTO grants(id,name,ugroup_id,mgroup_id,timeframe_id,features) VALUES(1,'g1',1,1,1,48)`)
	// grant 2 : FileSend seul (16), poste UltraVNC.
	s.exec(`INSERT INTO grants(id,name,ugroup_id,mgroup_id,timeframe_id,features) VALUES(2,'g2',1,1,1,16)`)
	// grant 3 : les deux droits, mais poste VNC simple.
	s.exec(`INSERT INTO grants(id,name,ugroup_id,mgroup_id,timeframe_id,features) VALUES(3,'g3',1,2,1,48)`)
	// grant 4 : aucun droit de transfert, poste UltraVNC.
	s.exec(`INSERT INTO grants(id,name,ugroup_id,mgroup_id,timeframe_id,features) VALUES(4,'g4',1,1,1,1)`)

	full := s.do(u, "GET", "/vnc?grant=1&machine=1", "").Body.String()
	for _, want := range []string{`id="filesbtn"`, `id="ftenvoyer"`, `id="ftrecevoir"`} {
		if !strings.Contains(full, want) {
			t.Errorf("UltraVNC, envoi+réception : %s attendu", want)
		}
	}

	sendOnly := s.do(u, "GET", "/vnc?grant=2&machine=1", "").Body.String()
	if !strings.Contains(sendOnly, `id="ftenvoyer"`) {
		t.Error("envoi masqué alors que FileSend est accordé")
	}
	if strings.Contains(sendOnly, `id="ftrecevoir"`) {
		t.Error("récupération affichée sans le droit FileRecv")
	}
	if !strings.Contains(sendOnly, `id="filesbtn"`) {
		t.Error("bouton Fichiers masqué alors qu'un droit de transfert est accordé")
	}

	simple := s.do(u, "GET", "/vnc?grant=3&machine=2", "").Body.String()
	if strings.Contains(simple, `id="filesbtn"`) || strings.Contains(simple, `id="ftenvoyer"`) || strings.Contains(simple, `id="ftrecevoir"`) {
		t.Error("commandes de transfert affichées sur un poste VNC simple")
	}

	none := s.do(u, "GET", "/vnc?grant=4&machine=1", "").Body.String()
	if strings.Contains(none, `id="filesbtn"`) || strings.Contains(none, `id="upfile"`) {
		t.Error("commandes de transfert affichées sans aucun droit de transfert")
	}
}

// Les flux temps réel (VNC, SSH, relecture) sont relayés vers la passerelle, qui refait ses
// propres vérifications (session, ticket, droit). Le portail ne doit donc pas répondre 404 sur
// /ws/ssh : il relaie, et sans passerelle joignable (socket absente ici) la réponse est 502.
func TestFluxRelayesVersPasserelle(t *testing.T) {
	s := setup(t)
	// Sur l'hôte portail, les flux temps réel sont relayés (502 quand la passerelle est absente).
	for _, path := range []string{"/ws/vnc", "/ws/ssh", "/ws/replay"} {
		if w := s.do("", "GET", path, ""); w.Code != http.StatusBadGateway {
			t.Errorf("%s : code %d, attendu 502 (relayé vers la passerelle absente)", path, w.Code)
		}
	}
	// La console web N'EST PAS servie sur l'hôte portail (jamais en same-origin).
	if w := s.do("", "GET", "/web/", ""); w.Code != http.StatusNotFound {
		t.Errorf("/web/ sur l'hôte portail : code %d, attendu 404", w.Code)
	}
	// Elle n'est servie que sur l'hôte console dédié, où elle est relayée (502 passerelle absente).
	r := httptest.NewRequest("GET", "https://console.bastion.test/", nil)
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	w := httptest.NewRecorder()
	s.h.ServeHTTP(w, r)
	if w.Code != http.StatusBadGateway {
		t.Errorf("accueil de l'hôte console : code %d, attendu 502", w.Code)
	}
}

// TestRoutageHoteConsole : l'hôte console dédié n'expose aucun endpoint du portail (isolation
// d'origine) : quel que soit le chemin, la requête part à la passerelle sous /web/. Un hôte inconnu
// reste refusé.
func TestRoutageHoteConsole(t *testing.T) {
	s := setup(t)
	full := s.user(1, 6, auth.StageFull)
	var recus []string
	sock := filepath.Join(t.TempDir(), "gw.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	gw := &http.Server{Handler: http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { recus = append(recus, r.RequestURI) })}
	go gw.Serve(l)
	defer gw.Close()
	p, err := New(s.d, "bastion.test", sock)
	if err != nil {
		t.Fatal(err)
	}
	h := p.Handler()
	for _, chemin := range []string{"/", "/dashboard", "/login", "/users", "/static/app.css", "/ws/vnc", "/fichier/reception", "/totp/verify",
		"/../ws/vnc", "//ws/vnc", "/a%2F..%2Fb", "/web/", "/web/_ouvrir/", "/%2e%2e/ws/vnc"} {
		recus = nil
		r := httptest.NewRequest("GET", "https://console.bastion.test"+chemin, nil)
		r.AddCookie(&http.Cookie{Name: gateway.Cookie, Value: full})
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if len(recus) != 1 || !strings.HasPrefix(recus[0], "/web/") || w.Code != 200 {
			t.Errorf("%s : code %d, reçu par la passerelle : %q", chemin, w.Code, recus)
		}
		if w.Header().Get("Content-Security-Policy") != "" {
			t.Errorf("%s : servi par le portail", chemin)
		}
	}
	// Une requête d'écriture venue d'un autre site n'atteint pas l'équipement.
	recus = nil
	r := httptest.NewRequest("POST", "https://console.bastion.test/login", nil)
	r.Header.Set("Sec-Fetch-Site", "same-site")
	r.Header.Set("Origin", "https://intranet.test")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusForbidden || len(recus) != 0 {
		t.Errorf("écriture depuis un autre site : code %d, %q", w.Code, recus)
	}
	r2 := httptest.NewRequest("GET", "https://inconnu.test/dashboard", nil)
	w2 := httptest.NewRecorder()
	s.h.ServeHTTP(w2, r2)
	if w2.Code != http.StatusMisdirectedRequest {
		t.Fatalf("hôte inconnu : code %d, attendu 421", w2.Code)
	}
}

// TestConsoleOuverture vérifie le flux d'ouverture de la console web de bout en bout, sur les deux
// origines : /console (hôte portail) vérifie le droit, la fonction WebHTTPS et la plage horaire, crée
// un passage à usage unique et redirige vers l'hôte console ; /web/_ouvrir (hôte console) consomme le
// passage, pose le cookie de session web (host-only, Secure, HttpOnly, SameSite=Strict) et
// redirige vers l'accueil de l'équipement. Le passage est à usage unique et de courte vie. Le bouton « Console web »
// n'apparaît qu'avec le droit WebHTTPS (512).
func TestConsoleOuverture(t *testing.T) {
	s := setup(t)
	u := s.user(1, 5, auth.StageFull) // rôle 5 : connect=2
	hash := auth.Hash(u)
	s.exec(`INSERT INTO ugroups VALUES(1,'g')`)
	s.exec(`INSERT INTO ugroup_members VALUES(1,1)`)
	s.exec(`INSERT INTO mgroups(id,name) VALUES(1,'m')`)
	s.exec(`INSERT INTO machines(id,name,host,port,auth,allow_weak,kind,scheme) VALUES(1,'bmc','10.0.0.9',443,'none',0,'web','https')`)
	s.exec(`INSERT INTO machine_web(machine_id,port,enabled) VALUES(1,443,1)`)
	s.exec(`INSERT INTO mgroup_members VALUES(1,1)`)
	s.exec(`INSERT INTO accounts(id,name,username,networks,secret_enc,secret_pending_enc) VALUES(1,'a','x','10.0.0.0/24',NULL,NULL)`)
	// Cible Web : la console est servie parce que le TYPE de la cible est « web », pas par un bit.
	s.exec(`INSERT INTO grants(id,name,ugroup_id,mgroup_id,account_id,timeframe_id,features,max_min) VALUES(1,'web',1,1,1,1,0,90)`)

	// Page des accès : une cible Web propose la console web, pas le bouton VNC.
	acc := s.do(u, "GET", "/access", "").Body.String()
	if !strings.Contains(acc, `action="/console?grant=1&amp;machine=1"`) {
		t.Error("bouton « Console web » absent pour une cible Web")
	}
	if strings.Contains(acc, `href="/vnc?grant=1&amp;machine=1"`) {
		t.Error("bouton VNC affiché pour une cible Web")
	}

	// /console vers une cible qui n'est pas de type Web : refusé, aucun passage créé.
	s.exec(`UPDATE machines SET kind='vnc' WHERE id=1`)
	if w := s.do(u, "GET", "/console?grant=1&machine=1", ""); w.Code != http.StatusBadRequest {
		t.Fatalf("/console vers une cible non Web : code %d, attendu 400", w.Code)
	}
	s.exec(`UPDATE machines SET kind='web' WHERE id=1`)

	// /console (hôte portail) avec le droit : obtient un passage et mène à l'hôte console dédié.
	s.vraiePasserelle()
	w := s.do(u, "POST", "/console", "grant=1&machine=1")
	if w.Code != http.StatusOK {
		t.Fatalf("/console : code %d, attendu 200", w.Code)
	}
	const prefixe = "https://console.bastion.test/web/_ouvrir?t="
	loc := strings.TrimPrefix(w.Header().Get("Refresh"), "0; url=")
	if !strings.HasPrefix(loc, prefixe) {
		t.Fatalf("/console : redirection %q, attendue vers l'hôte console", loc)
	}
	tok := strings.TrimPrefix(loc, prefixe) // jeton base64url : aucun caractère réservé d'URL
	var n int
	if err := s.d.QueryRow(`SELECT count(*) FROM web_handoff WHERE web_hash=?`, hash).Scan(&n); err != nil || n != 1 {
		t.Fatalf("passage non créé : n=%d err=%v", n, err)
	}

	// /web/_ouvrir sur l'hôte PORTAIL : jamais servi (isolation d'origine), 404.
	if w := s.do(u, "GET", "/web/_ouvrir?t="+tok, ""); w.Code != http.StatusNotFound {
		t.Errorf("/web/_ouvrir sur l'hôte portail : code %d, attendu 404", w.Code)
	}

	// /web/_ouvrir sur l'hôte CONSOLE : consomme le passage, pose le cookie, mène à l'accueil de l'équipement.
	open := func(t2 string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", prefixe+t2, nil)
		r.AddCookie(&http.Cookie{Name: "RESTE", Value: "autre-equipement"})
		rec := httptest.NewRecorder()
		s.h.ServeHTTP(rec, r)
		return rec
	}
	rec := open(tok)
	if rec.Code != http.StatusOK || rec.Header().Get("Refresh") != "0; url=/" {
		t.Fatalf("/web/_ouvrir : code %d vers %q", rec.Code, rec.Header().Get("Refresh"))
	}
	var cookie *http.Cookie
	for _, ck := range rec.Result().Cookies() {
		if ck.Name == gateway.WebCookie {
			cookie = ck
		}
	}
	if cookie == nil || cookie.Value == "" {
		t.Fatal("cookie de session web non posé")
	}
	if efface := rec.Result().Cookies()[0]; efface.Name != "RESTE" || efface.MaxAge >= 0 {
		t.Errorf("cookie d'un autre équipement non effacé : %+v", efface)
	}
	if v := rec.Header().Get("Clear-Site-Data"); v != `"cache", "storage"` {
		t.Errorf("Clear-Site-Data : %q", v)
	}
	if cookie.Path != "/" || cookie.Domain != "" || !cookie.HttpOnly || !cookie.Secure || cookie.SameSite != http.SameSiteStrictMode {
		t.Errorf("attributs du cookie web incorrects : %+v", cookie)
	}
	// Le passage est consommé (usage unique) et un jeton de session web a été créé pour cette cible.
	if err := s.d.QueryRow(`SELECT count(*) FROM web_handoff`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("passage non consommé : n=%d err=%v", n, err)
	}
	if err := s.d.QueryRow(`SELECT count(*) FROM web_tokens WHERE hash=? AND machine_id=1 AND grant_id=1 AND kill=0`,
		auth.Hash(cookie.Value)).Scan(&n); err != nil || n != 1 {
		t.Fatalf("jeton de session web non créé : n=%d err=%v", n, err)
	}

	// Le même passage rejoué ne vaut plus rien.
	if rec := open(tok); rec.Code != http.StatusForbidden {
		t.Errorf("passage rejoué : code %d, attendu 403", rec.Code)
	}

	// Un passage expiré est refusé (et consommé par la lecture).
	s.exec(`INSERT INTO web_handoff(hash,web_hash,machine_id,grant_id,expires) VALUES(?,?,1,1,?)`,
		auth.Hash("vieux"), hash, time.Now().Unix()-1)
	if rec := open("vieux"); rec.Code != http.StatusForbidden {
		t.Errorf("passage expiré : code %d, attendu 403", rec.Code)
	}
}

// TestFavori vérifie la fonctionnalité « favoris » : marque-page PUREMENT VISUEL ET PERSONNEL.
// Bascule de l'étoile, affichage de l'étoile pleine, affichage des favoris en premier, et surtout
// qu'un favori N'ACCORDE AUCUN ACCÈS : il ne crée aucune autorisation, ne porte que sur un couple
// déjà autorisé, et ne fait jamais apparaître une cible non autorisée sur « Mes accès » (la requête
// `mine` reste gouvernée par l'autorisation, jamais par le favori ; access.Check reste la seule porte).
func TestFavori(t *testing.T) {
	s := setup(t)
	u := s.user(1, 5, auth.StageFull) // rôle 5 : connect=2
	s.exec(`INSERT INTO ugroups VALUES(1,'g'),(2,'autre')`)
	s.exec(`INSERT INTO ugroup_members VALUES(1,1)`) // u1 dans le groupe 1 seulement
	s.exec(`INSERT INTO mgroups(id,name) VALUES(1,'m1'),(2,'m2')`)
	s.exec(`INSERT INTO machines(id,name,host,port,auth,allow_weak) VALUES(1,'poste-a','10.0.0.5',5900,'vnc',0)`)
	s.exec(`INSERT INTO machines(id,name,host,port,auth,allow_weak) VALUES(2,'poste-b','10.0.0.6',5900,'vnc',0)`)
	s.exec(`INSERT INTO machines(id,name,host,port,auth,allow_weak) VALUES(3,'poste-z','10.0.0.7',5900,'vnc',0)`)
	s.exec(`INSERT INTO mgroup_members VALUES(1,1),(1,2),(2,3)`) // groupe 1 : postes a,b ; groupe 2 : poste z
	// Accès autorisé de u1 : grant 1 (groupe 1 -> mgroupe 1), donc postes a et b.
	s.exec(`INSERT INTO grants(id,name,ugroup_id,mgroup_id,timeframe_id) VALUES(1,'acces-a',1,1,1)`)
	// Accès NON autorisé à u1 : grant 2 vise le groupe 2 (dont u1 ne fait pas partie).
	s.exec(`INSERT INTO grants(id,name,ugroup_id,mgroup_id,timeframe_id) VALUES(2,'acces-z',2,2,1)`)

	grants := func() (n int) { s.d.QueryRow(`SELECT count(*) FROM grants`).Scan(&n); return }
	favs := func() (n int) { s.d.QueryRow(`SELECT count(*) FROM favorites`).Scan(&n); return }
	before := grants()

	// Au départ : formulaire vers /favori et étoile vide présents, aucune étoile pleine.
	body := s.do(u, "GET", "/access", "").Body.String()
	if !strings.Contains(body, `action="/favori"`) || !strings.Contains(body, `aria-pressed="false"`) {
		t.Fatal("formulaire favori ou étoile vide absent au départ")
	}
	if strings.Contains(body, `aria-pressed="true"`) {
		t.Fatal("étoile pleine affichée alors qu'aucun favori n'existe")
	}

	// Bascule ON : POST /favori crée le favori et redirige vers la page des accès.
	if w := s.do(u, "POST", "/favori", "grant=1&machine=2"); w.Code != 303 || w.Header().Get("Location") != "/access" {
		t.Fatalf("bascule favori : code %d loc %q", w.Code, w.Header().Get("Location"))
	}
	if favs() != 1 {
		t.Fatalf("favori non enregistré : %d lignes", favs())
	}
	var g, m int64
	if err := s.d.QueryRow(`SELECT grant_id,machine_id FROM favorites WHERE user_id=1`).Scan(&g, &m); err != nil || g != 1 || m != 2 {
		t.Fatalf("favori mal enregistré : grant=%d machine=%d err=%v", g, m, err)
	}

	// L'étoile pleine apparaît, et la cible favorite (poste-b) est listée AVANT la non favorite (poste-a).
	body = s.do(u, "GET", "/access", "").Body.String()
	if !strings.Contains(body, `aria-pressed="true"`) {
		t.Fatal("étoile pleine absente après mise en favori")
	}
	if ib, ia := strings.Index(body, "poste-b"), strings.Index(body, "poste-a"); ib < 0 || ia < 0 || ib > ia {
		t.Fatalf("le favori ne s'affiche pas en premier : poste-b@%d poste-a@%d", ib, ia)
	}

	// Un favori n'accorde AUCUN accès : aucune autorisation n'a été créée.
	if grants() != before {
		t.Fatalf("un favori a créé une autorisation : %d -> %d", before, grants())
	}

	// Bascule OFF : un second POST retire le favori et l'étoile pleine disparaît.
	s.do(u, "POST", "/favori", "grant=1&machine=2")
	if favs() != 0 {
		t.Fatalf("favori non retiré : %d lignes", favs())
	}
	if body := s.do(u, "GET", "/access", "").Body.String(); strings.Contains(body, `aria-pressed="true"`) {
		t.Fatal("étoile pleine encore affichée après retrait")
	}

	// Sécurité : on ne peut mettre en favori qu'un couple RÉELLEMENT autorisé. Un couple hors des
	// groupes de u1 (grant 2 / poste z) est refusé et rien n'est enregistré.
	s.do(u, "POST", "/favori", "grant=2&machine=3")
	if msg := s.flash(u); !strings.Contains(msg, "autorisé") {
		t.Fatalf("favori d'un couple non autorisé non refusé : %q", msg)
	}
	if favs() != 0 {
		t.Fatalf("un couple non autorisé a été mis en favori : %d lignes", favs())
	}

	// Un favori présent en base sur une cible NON autorisée (posé ici directement) ne la fait pas
	// apparaître sur « Mes accès » : le favori est cosmétique et n'ouvre jamais un accès.
	s.exec(`INSERT INTO favorites(user_id,grant_id,machine_id) VALUES(1,2,3)`)
	if body := s.do(u, "GET", "/access", "").Body.String(); strings.Contains(body, "poste-z") {
		t.Fatal("une cible non autorisée mise en favori apparaît sur Mes accès")
	}
}

// Par défaut, la page Mise à jour est réservée à l'administrateur complet et ne fait que GUIDER : elle n'offre
// aucun moyen de téléverser un paquet ni de lancer la mise à jour depuis le web (ce qui ouvrirait au
// portail un chemin vers l'exécution de code en root).
func TestPageMaj(t *testing.T) {
	s := setup(t)
	full := s.user(1, 6, auth.StageFull)  // administrateur complet
	acces := s.user(2, 1, auth.StageFull) // administrateur des accès : pas « full »

	w := s.do(full, "GET", "/maj", "")
	if w.Code != 200 {
		t.Fatalf("/maj (admin complet) : %d", w.Code)
	}
	body := w.Body.String()
	for _, want := range []string{"mettre-a-jour.sh", "SHA-256", "Retour arrière", "href=\"/maj\""} {
		if !strings.Contains(body, want) {
			t.Errorf("/maj : contenu manquant %q", want)
		}
	}
	// Guide seulement : aucun champ de téléversement, aucun formulaire visant la route de mise à jour.
	if strings.Contains(body, "type=\"file\"") {
		t.Error("/maj ne doit contenir aucun champ de téléversement")
	}
	if strings.Contains(body, "action=\"/maj\"") {
		t.Error("/maj ne doit contenir aucun formulaire de mise à jour")
	}

	// La version affichée est celle du binaire, même si le fichier d'état en annonce une autre
	// (fichier resté d'une version restaurée, par exemple) ; la date n'accompagne que la sienne.
	s.p.EtatFichier = filepath.Join(t.TempDir(), "etat.json")
	s.p.Version = "v9.8.7"
	for _, c := range []struct {
		etat string
		date bool
	}{{"v9.8.7", true}, {"v1.2.3", false}} {
		if err := os.WriteFile(s.p.EtatFichier, []byte(fmt.Sprintf(`{"version":%q,"installe":%d}`, c.etat, time.Now().Unix())), 0o600); err != nil {
			t.Fatal(err)
		}
		for _, page := range []string{"/maj", "/supervision"} {
			b := s.do(full, "GET", page, "").Body.String()
			if !strings.Contains(b, "v9.8.7") || strings.Contains(b, "v1.2.3") {
				t.Errorf("%s, état %s : la version du binaire doit faire foi", page, c.etat)
			}
			if (strings.Contains(b, "v9.8.7, le ") || strings.Contains(b, "v9.8.7, installée le ")) != c.date {
				t.Errorf("%s, état %s : date d'installation affichée à tort ou absente", page, c.etat)
			}
		}
	}

	// Un administrateur non complet n'a pas accès et ne voit pas le lien de navigation.
	if w := s.do(acces, "GET", "/maj", ""); w.Code != http.StatusForbidden {
		t.Errorf("/maj (non complet) : %d, attendu 403", w.Code)
	}
	if nav := s.do(acces, "GET", "/targets", "").Body.String(); strings.Contains(nav, "href=\"/maj\"") {
		t.Error("le lien Mise à jour ne doit pas apparaître pour un administrateur non complet")
	}
}

// TestFichierEnvoiPlafondPortail : la route /fichier/envoi relaie au-delà de 64 Kio sans plafond propre
// (la passerelle, seule à connaître BASTION_FT_CAP, décide) et rend tel quel le refus de la passerelle.
// Les autres routes restent à 64 Kio.
func TestFichierEnvoiPlafondPortail(t *testing.T) {
	s := setup(t)
	full := s.user(1, 6, auth.StageFull)
	recu, refus := -1, false
	sock := filepath.Join(t.TempDir(), "gw.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	gw := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if refus {
			http.Error(w, "fichier trop grand (plafond 1 Mio)", http.StatusRequestEntityTooLarge)
			return
		}
		n, _ := io.Copy(io.Discard, r.Body)
		recu = int(n)
		w.WriteHeader(http.StatusOK)
	})}
	go gw.Serve(l)
	defer gw.Close()
	p, err := New(s.d, "bastion.test", sock)
	if err != nil {
		t.Fatal(err)
	}
	envoi := func(taille int) *httptest.ResponseRecorder {
		recu = -1
		r := httptest.NewRequest("POST", "https://bastion.test/fichier/envoi?s=t&nom=a.bin", bytes.NewReader(make([]byte, taille)))
		r.Header.Set("Origin", "https://bastion.test")
		r.AddCookie(&http.Cookie{Name: gateway.Cookie, Value: full})
		w := httptest.NewRecorder()
		p.Handler().ServeHTTP(w, r)
		return w
	}

	t.Run("2 Mio passent le portail", func(t *testing.T) {
		w := envoi(2 << 20)
		if w.Code != 200 || recu != 2<<20 {
			t.Errorf("code %d, octets reçus par la passerelle %d, attendu 200 et %d", w.Code, recu, 2<<20)
		}
	})
	t.Run("le refus de la passerelle arrive au navigateur", func(t *testing.T) {
		refus = true
		defer func() { refus = false }()
		w := envoi(2 << 20)
		if w.Code != http.StatusRequestEntityTooLarge || !strings.Contains(w.Body.String(), "fichier trop grand") {
			t.Errorf("code %d, corps %q ; attendu le 413 de la passerelle", w.Code, w.Body)
		}
	})
	t.Run("la limite de 64 Kio reste sur les autres routes", func(t *testing.T) {
		r := httptest.NewRequest("POST", "https://bastion.test/login", bytes.NewReader(make([]byte, 200<<10)))
		r.Header.Set("Origin", "https://bastion.test")
		r.AddCookie(&http.Cookie{Name: gateway.Cookie, Value: full})
		w := httptest.NewRecorder()
		p.Handler().ServeHTTP(w, r)
		if w.Code == 200 {
			t.Errorf("corps de 200 Kio accepté hors transfert : code %d", w.Code)
		}
	})
}

// TestAdresseCibleSeulParPasserelle : l'adresse d'une cible ne change JAMAIS par le formulaire
// principal (il ne passe pas par la passerelle, donc ni facteur frais ni réseaux du compte recalculés).
// Seul le bloc « Changer l'adresse » (do=adresse) peut la modifier, et il passe par la passerelle.
func TestAdresseCibleSeulParPasserelle(t *testing.T) {
	s := setup(t)
	admin := s.user(1, 1, auth.StageFull)
	if w := s.do(admin, "POST", "/targets", "do=machine&kind=ssh&name=srv-adr&host=10.0.0.30&port=22&acc_user=adm"); w.Code != 303 {
		t.Fatalf("création : %d %s", w.Code, w.Body)
	}
	var mid int64
	s.d.QueryRow(`SELECT id FROM machines WHERE name='srv-adr'`).Scan(&mid)
	path := fmt.Sprintf("/targets/%d", mid)

	s.do(admin, "POST", path, "do=&name=srv-adr&host=10.0.0.99&port=22&kind=ssh")
	var host string
	s.d.QueryRow(`SELECT host FROM machines WHERE id=?`, mid).Scan(&host)
	if host != "10.0.0.30" {
		t.Fatalf("hôte modifié sans passerelle : %q", host)
	}

	// Une console web n'envoie aucun secret et son adresse est revérifiée à chaque ouverture : elle se
	// corrige par le formulaire, faute de quoi elle ne pourrait plus l'être.
	s.exec(`INSERT INTO machines(id,name,host,port,auth,allow_weak,kind,scheme) VALUES(900,'web-adr','10.0.0.40',443,'none',0,'web','https')`)
	s.do(admin, "POST", "/targets/900", "do=&name=web-adr&host=10.0.0.41&port=443&kind=web&scheme=https")
	if n := s.nombre(`SELECT count(*) FROM machines WHERE id=900 AND host='10.0.0.41'`); n != 1 {
		t.Error("adresse d'une console web impossible à corriger")
	}
	// Changer de type en même temps n'ouvre pas de détour vers une cible reliée à un compte.
	s.exec(`UPDATE machines SET account_id=(SELECT account_id FROM machines WHERE id=?) WHERE id=900`, mid)
	s.do(admin, "POST", "/targets/900", "do=&name=web-adr&host=10.0.0.42&port=22&kind=ssh")
	if n := s.nombre(`SELECT count(*) FROM machines WHERE id=900 AND host='10.0.0.41'`); n != 1 {
		t.Error("adresse changée en passant une cible reliée de web à SSH")
	}
}
