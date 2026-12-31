package gateway

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/vigilium-project/vigilium/internal/access"
	"github.com/vigilium-project/vigilium/internal/auth"
	"github.com/vigilium-project/vigilium/internal/vault"
)

const hoteEssai = "console.bastion.test"

// equipement ajoute une console web en HTTP (cible n° 4) et rend de quoi en ouvrir pour une personne.
func (e *env) equipement(h http.HandlerFunc) (ouvrir func(tok string) string) {
	e.t.Helper()
	srv := httptest.NewServer(h)
	e.t.Cleanup(srv.Close)
	e.g.ReseauxGlobal = "127.0.0.0/8"
	port := srv.Listener.Addr().(*net.TCPAddr).Port
	e.exec(`INSERT INTO machines(id,name,host,port,auth,allow_weak,kind,scheme) VALUES(4,'BAIE','127.0.0.1',?,'none',0,'web','http')`, port)
	e.exec(`INSERT INTO machine_web(machine_id,port,enabled) VALUES(4,?,1)`, port)
	e.exec(`INSERT INTO mgroup_members VALUES(1,4)`)
	e.exec(`UPDATE grants SET features=features|1`)
	return func(tok string) string {
		e.t.Helper()
		n, out := e.g.demander(e.t, tok, "/acces/ouvrir", map[string]any{"Console": true, "Machine": 4, "Grant": 1})
		if n != 200 {
			e.t.Fatalf("passage : %d %v", n, out)
		}
		if n, out = e.g.demander(e.t, "", "/console/ouvrir", map[string]any{"Passage": out["jeton"], "Hote": hoteEssai}); n != 200 {
			e.t.Fatalf("console : %d %v", n, out)
		}
		return out["jeton"].(string)
	}
}

// web envoie une requête dans une console, comme le portail la relaie, et rend le code et le corps.
func (e *env) web(jeton, chemin string) (int, string) {
	r, _ := http.NewRequest("GET", e.srv.URL+"/web"+chemin, nil)
	r.Host = hoteEssai
	r.Header.Set("X-Bastion-Client", "10.0.0.7")
	r.AddCookie(&http.Cookie{Name: WebCookie, Value: jeton})
	res, err := http.DefaultClient.Do(r)
	if err != nil {
		return 0, err.Error()
	}
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		return 0, err.Error()
	}
	return res.StatusCode, string(b)
}

func (e *env) sessionDe(id int64) string {
	e.t.Helper()
	tok, err := auth.NewSession(context.Background(), e.d, id, auth.StageFull, "10.0.0.1")
	if err != nil {
		e.t.Fatal(err)
	}
	return tok
}

// Essai de charge : les consoles web occupent tout ce qui leur est permis, et une session VNC et une session
// SSH s'ouvrent et répondent pendant ce temps. Rien de ce qui était en cours n'est coupé.
func TestRelaisWebSatureVNCetSSHUtilisables(t *testing.T) {
	e := setup(t)
	e.g.LimitesWeb.Attente = 200 * time.Millisecond
	e.exec(`INSERT INTO ugroup_members VALUES(1,2),(1,3)`)
	var recues atomic.Int64
	lacher := make(chan struct{})
	ouvrir := e.equipement(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/lent" {
			recues.Add(1)
			<-lacher
		}
		io.WriteString(w, "ok")
	})
	port := sshEchoServeur(t, "svc", "mdp")
	e.exec(`INSERT INTO accounts(id,name,username,networks,secret_enc) VALUES(3,'srv','svc','127.0.0.0/8',?)`, e.g.Vault.Seal(vault.AccountContext(3, "svc", "127.0.0.0/8"), []byte("mdp")))
	e.exec(`INSERT INTO machines(id,name,host,port,auth,allow_weak,kind,account_id) VALUES(3,'SERVEUR','127.0.0.1',22,'none',0,'ssh',3)`)
	e.exec(`INSERT INTO machine_ssh VALUES(3,?)`, port)
	e.exec(`INSERT INTO mgroup_members VALUES(1,3)`)
	e.exec(`UPDATE grants SET features=features|?`, access.SSHShell)

	var jetons []string
	for _, id := range []int64{1, 2} {
		tok := e.sessionDe(id)
		for range 5 {
			jetons = append(jetons, ouvrir(tok))
		}
	}
	dernier := ouvrir(e.sessionDe(3))
	codes := make(chan string, 200)
	for _, j := range jetons {
		for range 20 {
			go func() { n, b := e.web(j, "/lent"); codes <- fmt.Sprint(n, b) }()
		}
	}
	for debut := time.Now(); recues.Load() < 200; time.Sleep(10 * time.Millisecond) {
		if time.Since(debut) > 20*time.Second {
			t.Fatalf("%d requêtes relayées sur 200", recues.Load())
		}
	}
	// Plein : refus clairs, distincts, inscrits une seule fois par période.
	for range 3 {
		if n, b := e.web(jetons[0], "/"); n != 429 || !strings.Contains(b, "trop de requêtes") {
			t.Fatalf("console pleine : %d %s", n, b)
		}
		if n, b := e.web(dernier, "/"); n != 503 || !strings.Contains(b, "déjà trop de requêtes") {
			t.Fatalf("relais plein : %d %s", n, b)
		}
	}
	e.attendre(t, `SELECT count(*) FROM audit WHERE event='session.web.plafond'`, 2)

	debut := time.Now()
	vnc, ws := e.open(e.ticket(1, nil))
	defer ws.CloseNow()
	ssh, _, err := e.dialSSH(e.ticket(3, nil))
	if err != nil {
		t.Fatal(err)
	}
	c := websocket.NetConn(context.Background(), ssh, websocket.MessageBinary)
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	for i := range 20 {
		ligne := fmt.Sprintf("commande %d\n", i)
		io.WriteString(c, ligne)
		var vu strings.Builder
		for b := make([]byte, 512); !strings.HasSuffix(vu.String(), ligne); {
			n, err := c.Read(b)
			if err != nil {
				t.Fatalf("terminal, ligne %d : %v", i, err)
			}
			vu.Write(b[:n])
		}
		if _, err := vnc.Write([]byte{4, 1, 0, 0, 0, 0, 0, 'a'}); err != nil {
			t.Fatalf("poste, touche %d : %v", i, err)
		}
	}
	duree := time.Since(debut)
	t.Logf("200 requêtes web en cours : VNC et SSH ouverts, 20 échanges chacun, en %s", duree.Round(time.Millisecond))
	if duree > 5*time.Second {
		t.Errorf("trop lent : %s", duree)
	}
	e.attendre(t, `SELECT count(*) FROM vnc_sessions WHERE web=0 AND ended IS NULL`, 2)

	close(lacher)
	for range 200 {
		if r := <-codes; r != "200ok" && r != "200 ok" {
			t.Fatalf("requête en cours perdue : %s", r)
		}
	}
	if n, b := e.web(dernier, "/"); n != 200 {
		t.Fatalf("après la charge : %d %s", n, b)
	}
}

// Au-delà du plafond d'une console, une page qui demande beaucoup de fichiers attend au lieu d'échouer.
func TestPageChargeeAttendSonTour(t *testing.T) {
	e := setup(t)
	var ensemble, pointe atomic.Int64
	j := e.equipement(func(w http.ResponseWriter, _ *http.Request) {
		n := ensemble.Add(1)
		defer ensemble.Add(-1)
		for p := pointe.Load(); n > p && !pointe.CompareAndSwap(p, n); p = pointe.Load() {
		}
		time.Sleep(20 * time.Millisecond)
	})(e.tok)
	var wg sync.WaitGroup
	for range 100 {
		wg.Go(func() {
			if n, b := e.web(j, "/fichier.js"); n != 200 {
				t.Errorf("%d %s", n, b)
			}
		})
	}
	wg.Wait()
	if p := pointe.Load(); p > 20 {
		t.Errorf("%d requêtes en même temps chez l'équipement, 20 au plus", p)
	}
}

// Cinq consoles par personne : la sixième est refusée avec la marche à suivre, et fermer l'une d'elles
// libère une place.
func TestConsolesParPersonne(t *testing.T) {
	e := setup(t)
	ouvrir := e.equipement(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "ok") })
	jetons := make([]string, 6)
	for i := range jetons { // toutes obtenues avant la première requête : c'est l'ouverture qui tranche
		jetons[i] = ouvrir(e.tok)
	}
	for i, j := range jetons {
		n, b := e.web(j, "/")
		if i < 5 && n != 200 || i == 5 && (n != 429 || !strings.Contains(b, "Mes accès")) {
			t.Fatalf("console %d : %d %s", i+1, n, b)
		}
	}
	demande := map[string]any{"Console": true, "Machine": 4, "Grant": 1}
	if n, out := e.g.demander(t, e.tok, "/acces/ouvrir", demande); n != 409 || !strings.Contains(out["error"].(string), "5 consoles") {
		t.Fatalf("sixième demande : %d %v", n, out)
	}
	e.exec(`UPDATE vnc_sessions SET kill=? WHERE id=(SELECT min(id) FROM vnc_sessions)`, CoupureSoi)
	if n, b := e.web(jetons[0], "/"); n != 403 || !strings.Contains(b, "fermée par son utilisateur") {
		t.Fatalf("console fermée : %d %s", n, b)
	}
	if n, b := e.web(jetons[5], "/"); n != 200 {
		t.Fatalf("place libérée : %d %s", n, b)
	}
	e.g.LimitesWeb.ParPersonne, e.g.LimitesWeb.Consoles = 50, 5
	if n, b := e.web(ouvrirMalgre(e, demande), "/"); n != 503 {
		t.Fatalf("plafond du bastion : %d %s", n, b)
	}
}

// ouvrirMalgre obtient un jeton de console alors que le plafond est atteint, en le levant un instant.
func ouvrirMalgre(e *env, demande map[string]any) string {
	avant := e.g.LimitesWeb.Consoles
	e.g.LimitesWeb.Consoles = 50
	defer func() { e.g.LimitesWeb.Consoles = avant }()
	_, out := e.g.demander(e.t, e.tok, "/acces/ouvrir", demande)
	_, out = e.g.demander(e.t, "", "/console/ouvrir", map[string]any{"Passage": out["jeton"], "Hote": hoteEssai})
	return out["jeton"].(string)
}

// Quatre connexions continues par console ; la cinquième est refusée tout de suite, sans gêner les autres.
func TestConnexionsContinuesParConsole(t *testing.T) {
	e := setup(t)
	j := e.equipement(func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if err != nil {
			return
		}
		defer ws.CloseNow()
		for {
			k, b, err := ws.Read(r.Context())
			if err != nil || ws.Write(r.Context(), k, b) != nil {
				return
			}
		}
	})(e.tok)
	appel := func() (*websocket.Conn, *http.Response, error) {
		return websocket.Dial(t.Context(), e.srv.URL+"/web/ecran", &websocket.DialOptions{Host: hoteEssai, HTTPHeader: http.Header{
			"Cookie": {WebCookie + "=" + j}, "Origin": {"https://" + hoteEssai}, "X-Bastion-Client": {"10.0.0.7"}}})
	}
	var ouvertes []*websocket.Conn
	for i := range 4 {
		ws, _, err := appel()
		if err != nil {
			t.Fatalf("connexion %d : %v", i+1, err)
		}
		defer ws.CloseNow()
		ouvertes = append(ouvertes, ws)
	}
	if ws, res, err := appel(); err == nil || res == nil || res.StatusCode != 429 {
		if ws != nil {
			ws.CloseNow()
		}
		t.Fatalf("cinquième connexion : %v", err)
	}
	for _, ws := range ouvertes {
		if err := ws.Write(t.Context(), websocket.MessageText, []byte("x")); err != nil {
			t.Fatal(err)
		}
		if _, b, err := ws.Read(t.Context()); err != nil || string(b) != "x" {
			t.Fatalf("connexion ouverte gênée : %q %v", b, err)
		}
	}
	ouvertes[0].CloseNow()
	for i := 0; ; i++ {
		ws, _, err := appel()
		if err == nil {
			ws.CloseNow()
			return
		}
		if i > 100 {
			t.Fatalf("place non rendue : %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// Un équipement qui ne répond pas est abandonné ; une réponse commencée va au bout, même plus longue.
func TestDelaiDeReponse(t *testing.T) {
	e := setup(t)
	e.g.LimitesWeb.Reponse = 150 * time.Millisecond
	fin := make(chan struct{})
	defer close(fin)
	j := e.equipement(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/muet" {
			select {
			case <-fin:
			case <-r.Context().Done():
			}
			return
		}
		for range 5 {
			io.WriteString(w, "morceau ")
			w.(http.Flusher).Flush()
			time.Sleep(100 * time.Millisecond)
		}
	})(e.tok)
	if n, b := e.web(j, "/muet"); n != 502 {
		t.Errorf("équipement muet : %d %s", n, b)
	}
	if n, b := e.web(j, "/long"); n != 200 || strings.Count(b, "morceau") != 5 {
		t.Errorf("réponse longue coupée : %d %q", n, b)
	}
}
