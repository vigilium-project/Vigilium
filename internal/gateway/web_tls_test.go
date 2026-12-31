package gateway

import (
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vigilium-project/vigilium/internal/confiance"
)

// equipementTLS branche la cible d'essai, en HTTPS et certificat épinglé, sur un serveur au
// comportement choisi. compte rend le nombre de connexions reçues.
func equipementTLS(t *testing.T, regler func(*tls.Config), h http.HandlerFunc) (g *Gateway, jeton string, compte *atomic.Int32) {
	t.Helper()
	cert, feuille := certAutoSigne(t)
	srv := httptest.NewUnstartedServer(h)
	srv.EnableHTTP2 = true
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	if regler != nil {
		regler(srv.TLS)
	}
	compte = &atomic.Int32{}
	srv.Config.ConnState = func(_ net.Conn, e http.ConnState) {
		if e == http.StateNew {
			compte.Add(1)
		}
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	g, jeton, _ = consoleEssai(t, page)
	g.exec(t, `UPDATE machines SET scheme='https' WHERE id=1`)
	g.exec(t, `UPDATE machine_web SET port=?`, srv.Listener.Addr().(*net.TCPAddr).Port)
	g.pinCert(t, 1, confiance.Calculer(feuille))
	return g, jeton, compte
}

// raccroche coupe la connexion sans répondre (EOF vu du bastion).
func raccroche(w http.ResponseWriter) {
	c, _, err := http.NewResponseController(w).Hijack()
	if err != nil {
		panic(http.ErrAbortHandler)
	}
	c.Close()
}

// Comportements d'équipements qui répondent à curl et doivent répondre au bastion.
func TestWebEquipementsExigeants(t *testing.T) {
	protocole := func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "prêt "+r.Proto) }
	var premiere atomic.Bool
	for _, c := range []struct {
		nom, attendu string
		regler       func(*tls.Config)
		h            http.HandlerFunc
	}{
		{"ordinaire", "prêt HTTP/2.0", nil, protocole},
		{"HTTP/1.1 seul", "prêt HTTP/1.1", func(c *tls.Config) { c.NextProtos = []string{"http/1.1"} }, protocole},
		{"coupe sans ALPN", "prêt HTTP/2.0", func(c *tls.Config) {
			c.GetConfigForClient = func(h *tls.ClientHelloInfo) (*tls.Config, error) {
				if len(h.SupportedProtos) == 0 {
					h.Conn.Close()
				}
				return nil, nil
			}
		}, protocole},
		{"HTTP/2 seul", "prêt HTTP/2.0", nil, func(w http.ResponseWriter, r *http.Request) {
			if r.ProtoMajor != 2 {
				raccroche(w)
				return
			}
			protocole(w, r)
		}},
		{"TLS 1.3 post-quantique", "prêt HTTP/2.0", func(c *tls.Config) {
			c.MinVersion, c.CurvePreferences = tls.VersionTLS13, []tls.CurveID{tls.X25519MLKEM768}
		}, protocole},
		{"coupe si Connection: close", "prêt HTTP/1.1", func(c *tls.Config) { c.NextProtos = []string{"http/1.1"} }, func(w http.ResponseWriter, r *http.Request) {
			if r.Close {
				raccroche(w)
				return
			}
			protocole(w, r)
		}},
		{"coupe la première connexion", "prêt HTTP/2.0", func(c *tls.Config) {
			c.GetConfigForClient = func(h *tls.ClientHelloInfo) (*tls.Config, error) {
				if premiere.CompareAndSwap(false, true) {
					h.Conn.Close()
				}
				return nil, nil
			}
		}, protocole},
		{"certificat client demandé", "prêt HTTP/2.0", func(c *tls.Config) { c.ClientAuth = tls.RequestClientCert }, protocole},
		{"port exigé dans Host", "prêt HTTP/2.0", nil, func(w http.ResponseWriter, r *http.Request) {
			if !strings.Contains(r.Host, ":") {
				raccroche(w)
				return
			}
			protocole(w, r)
		}},
	} {
		t.Run(c.nom, func(t *testing.T) {
			g, jeton, _ := equipementTLS(t, c.regler, c.h)
			if w := g.envoieWeb(jeton, "GET", "/web/"); w.Code != 200 || w.Body.String() != c.attendu {
				t.Errorf("%d %s, attendu « %s »", w.Code, w.Body, c.attendu)
			}
			// L'inspection du certificat, première étape, passe aussi.
			var port int
			if err := g.DB.QueryRow(`SELECT port FROM machine_web`).Scan(&port); err != nil {
				t.Fatal(err)
			}
			if _, _, err := g.webInspecter(t.Context(), &plan{host: "127.0.0.1", networks: "127.0.0.1/32"}, port); err != nil {
				t.Errorf("inspection : %v", err)
			}
		})
	}
}

// Une lecture restée sans réponse est recommencée une fois, pas plus. Un envoi ne l'est jamais.
func TestWebRejoue(t *testing.T) {
	for _, protocole := range []string{"h2", "http/1.1"} {
		for methode, attendu := range map[string]int32{"GET": 2, "HEAD": 2, "POST": 1, "PUT": 1, "DELETE": 1, "OPTIONS": 1} {
			g, jeton, connexions := equipementTLS(t, func(c *tls.Config) { c.NextProtos = []string{protocole} }, func(w http.ResponseWriter, _ *http.Request) { raccroche(w) })
			w := g.envoieWeb(jeton, methode, "/web/")
			if protocole == "h2" { // le flux est annulé proprement, la connexion n'est pas coupée
				attendu = 1
			}
			if n := connexions.Load(); w.Code != 502 || n != attendu {
				t.Errorf("%s %s : %d, %d connexion(s), attendu %d", protocole, methode, w.Code, n, attendu)
			}
		}
	}
	// Une réponse entamée n'est pas redemandée.
	g, jeton, connexions := equipementTLS(t, func(c *tls.Config) { c.NextProtos = []string{"http/1.1"} }, func(w http.ResponseWriter, _ *http.Request) {
		c, _, _ := http.NewResponseController(w).Hijack()
		io.WriteString(c, "HTTP/1.1 20")
		c.Close()
	})
	if w := g.envoieWeb(jeton, "GET", "/web/"); w.Code != 502 || connexions.Load() != 1 {
		t.Errorf("réponse entamée : %d, %d connexion(s)", w.Code, connexions.Load())
	}
}

// L'épinglage vaut à chaque connexion, HTTP/2 compris : un autre certificat ne reçoit aucune requête.
func TestWebHTTP2Epingle(t *testing.T) {
	recues := 0
	g, jeton, _ := equipementTLS(t, nil, func(http.ResponseWriter, *http.Request) { recues++ })
	g.exec(t, `DELETE FROM machine_certs`)
	_, autre := certAutoSigne(t)
	g.pinCert(t, 1, confiance.Calculer(autre))
	if w := g.envoieWeb(jeton, "GET", "/web/"); w.Code != 502 || recues != 0 || !strings.Contains(w.Body.String(), RaisonAutreCert.Texte()) {
		t.Fatalf("%d %s, %d requête(s) reçue(s)", w.Code, w.Body, recues)
	}
}

// En HTTP/2 comme en HTTP/1.1, une requête en cours est coupée avec la console, et les connexions vers
// l'équipement sont fermées avec la requête.
func TestWebHTTP2Coupure(t *testing.T) {
	parti, coupee := make(chan struct{}), make(chan struct{})
	g, jeton, _ := equipementTLS(t, nil, func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 {
			t.Error("HTTP/2 attendu")
		}
		w.(http.Flusher).Flush()
		close(parti)
		<-r.Context().Done()
		close(coupee)
	})
	fini := make(chan struct{})
	go func() {
		defer close(fini)
		defer func() { recover() }()
		g.envoieWeb(jeton, "GET", "/web/flux")
	}()
	<-parti
	g.exec(t, `UPDATE vnc_sessions SET kill=1`)
	for _, c := range []chan struct{}{coupee, fini} {
		select {
		case <-c:
		case <-time.After(5 * time.Second):
			t.Fatal("requête HTTP/2 non coupée")
		}
	}
	g.finie(t, "coupée par un administrateur")
}

func TestWebConnexionsFermees(t *testing.T) {
	for _, protocole := range []string{"h2", "http/1.1"} {
		var ouvertes atomic.Int32
		cert, feuille := certAutoSigne(t)
		srv := httptest.NewUnstartedServer(http.HandlerFunc(page))
		srv.EnableHTTP2 = true
		srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{protocole}}
		srv.Config.ConnState = func(_ net.Conn, e http.ConnState) {
			switch e {
			case http.StateNew:
				ouvertes.Add(1)
			case http.StateClosed, http.StateHijacked:
				ouvertes.Add(-1)
			}
		}
		srv.StartTLS()
		g, jeton, _ := consoleEssai(t, page)
		g.exec(t, `UPDATE machines SET scheme='https' WHERE id=1`)
		g.exec(t, `UPDATE machine_web SET port=?`, srv.Listener.Addr().(*net.TCPAddr).Port)
		g.pinCert(t, 1, confiance.Calculer(feuille))
		for range 5 {
			if w := g.envoieWeb(jeton, "GET", "/web/"); w.Code != 200 {
				t.Fatalf("%d %s", w.Code, w.Body)
			}
		}
		for range 100 {
			if ouvertes.Load() == 0 {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if n := ouvertes.Load(); n != 0 {
			t.Errorf("%s : %d connexion(s) restée(s) ouverte(s)", protocole, n)
		}
		srv.Close()
	}
}

// Une connexion continue n'annonce que HTTP/1.1, même si l'équipement préfère HTTP/2.
func TestWebContinuHTTP1(t *testing.T) {
	vu := make(chan string, 1)
	g, jeton, _ := equipementTLS(t, func(c *tls.Config) { c.NextProtos = []string{"h2", "http/1.1"} }, func(w http.ResponseWriter, r *http.Request) {
		vu <- r.Proto + " " + r.TLS.NegotiatedProtocol + " " + r.Header.Get("Upgrade")
		w.WriteHeader(http.StatusTeapot)
	})
	w := g.envoieWeb(jeton, "GET", "/web/kvm", "Upgrade", "websocket", "Connection", "Upgrade")
	if v := <-vu; w.Code != http.StatusTeapot || v != "HTTP/1.1 http/1.1 websocket" {
		t.Fatalf("%d %q", w.Code, v)
	}
}
