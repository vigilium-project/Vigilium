package gateway

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
)

// Une connexion continue ouverte avec le droit « Clavier et souris » est coupée si ce droit est retiré,
// comme une session VNC ou SSH.
func TestWebDroitRetireCoupeLaConnexionContinue(t *testing.T) {
	e := setup(t)
	e.g.Poll = 20 * time.Millisecond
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
	ws, _, err := websocket.Dial(t.Context(), e.srv.URL+"/web/ecran", &websocket.DialOptions{Host: hoteEssai, HTTPHeader: http.Header{
		"Cookie": {WebCookie + "=" + j}, "Origin": {"https://" + hoteEssai}, "X-Bastion-Client": {"10.0.0.7"}}})
	if err != nil {
		t.Fatal(err)
	}
	defer ws.CloseNow()
	echo := func() error {
		if err := ws.Write(t.Context(), websocket.MessageText, []byte("Z")); err != nil {
			return err
		}
		_, _, err := ws.Read(t.Context())
		return err
	}
	if err := echo(); err != nil {
		t.Fatal(err)
	}
	e.exec(`UPDATE grants SET features=features&~1`)
	for i := 0; echo() == nil; i++ {
		if i > 200 {
			t.Fatal("la connexion continue survit au retrait du droit « Clavier et souris »")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// Une requête qui attendait son tour n'est pas relayée si la console a été coupée entre-temps.
func TestWebFileDAttenteApresCoupure(t *testing.T) {
	envois, entree := make(chan string, 8), make(chan struct{}, 8)
	g, jeton, _ := consoleEssai(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			envois <- r.URL.Path
			return
		}
		entree <- struct{}{}
		<-r.Context().Done()
	})
	g.LimitesWeb.Requetes = 1
	fini := make(chan int, 2)
	go func() {
		defer func() { recover(); fini <- 0 }() // le relais abandonne par une panique quand il est coupé
		g.envoieWeb(jeton, "GET", "/web/lent")
	}()
	<-entree
	go func() { fini <- g.envoieWeb(jeton, "POST", "/web/reboot").Code }()
	for { // le POST est dans la file
		g.filesMu.Lock()
		n := 0
		for _, f := range g.files {
			n = f.inscrits
		}
		g.filesMu.Unlock()
		if n == 2 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	g.exec(t, `UPDATE vnc_sessions SET kill=1`)
	for range 2 {
		if code := <-fini; code != 0 && code != 403 {
			t.Errorf("requête en attente : %d, attendu 403", code)
		}
	}
	select {
	case p := <-envois:
		t.Fatalf("%s relayé à l'équipement après la coupure", p)
	default:
	}
}

// Un même nom de cookie, répété sous des chemins sans fin, ne remplit pas la mémoire non plus.
func TestWebCookiesParChemin(t *testing.T) {
	g, jeton, _ := consoleEssai(t, func(w http.ResponseWriter, r *http.Request) {
		for i := range 3 * maxCookies {
			w.Header().Add("Set-Cookie", fmt.Sprintf("c=x; HttpOnly; Path=/%d", i))
		}
		w.Header().Add("Set-Cookie", "long=x; Path=/"+strings.Repeat("a", maxCheminCookie))
	})
	g.envoieWeb(jeton, "GET", "/web/")
	b := g.bocal(1)
	if n := len(b.noms); n != maxCookies {
		t.Fatalf("%d cookies gardés, attendu %d", n, maxCookies)
	}
	for k := range b.noms {
		if strings.HasPrefix(k, "long") {
			t.Fatal("cookie au chemin démesuré gardé")
		}
	}
}

// Allonger un chemin ne cache ni l'action, ni le code de réponse dans le journal.
func TestJournalCheminLong(t *testing.T) {
	g, jeton, _ := consoleEssai(t, page)
	g.envoieWeb(jeton, "POST", "/web/"+strings.Repeat("./", 600)+"cgi-bin/reboot")
	for _, ev := range []string{"session.web.action", "session.web.requete"} {
		var d string
		if err := g.DB.QueryRow(`SELECT detail FROM audit WHERE event=?`, ev).Scan(&d); err != nil {
			t.Fatal(ev, err)
		}
		if !strings.Contains(d, "cgi-bin/reboot (chemin de 1215 caractères, SHA-256 ") || strings.HasSuffix(d, "…") {
			t.Errorf("%s : %s", ev, d)
		}
		if ev == "session.web.requete" && !strings.Contains(d, "-> 200") {
			t.Errorf("code de réponse absent : %s", d)
		}
	}
	if c := "/a/é"; abreger(c) != c {
		t.Error("chemin court modifié")
	}
}
