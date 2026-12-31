package gateway

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/vigilium-project/vigilium/internal/auth"
)

// consoleEssai branche la cible web de gwWebAutz (en HTTP, sans certificat à épingler) sur h et rend
// la passerelle, un jeton de console ouvert avec motif et TOTP, et l'empreinte de la session portail.
func consoleEssai(t *testing.T, h http.HandlerFunc) (g *Gateway, jeton, session string) {
	t.Helper()
	g, cookie, miner := gwWebAutz(t)
	// La console d'essai est en lecture-écriture (droit « Clavier et souris », access.Input) : ces tests
	// exercent le relais, la trace et les connexions continues, pas la lecture seule (voir
	// TestServeWebLectureSeule).
	g.exec(t, `UPDATE grants SET features=features|1 WHERE id=1`)
	g.Poll = 20 * time.Millisecond
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	_, ps, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	port, _ := strconv.Atoi(ps)
	g.exec(t, `UPDATE machines SET scheme='http' WHERE id=1`)
	g.exec(t, `INSERT INTO machine_web(machine_id,port,enabled) VALUES(1,?,1)`, port)
	session = auth.Hash(cookie)
	jeton = miner(session, 1, time.Now().Unix()+3600, 0)
	g.exec(t, `UPDATE web_tokens SET reason='panne ventilateur',mfa=1`)
	return g, jeton, session
}

func (g *Gateway) exec(t *testing.T, q string, a ...any) {
	t.Helper()
	// En une transaction : la surveillance d'une connexion ouverte ne doit pas lire la ligne entre les deux.
	tx, err := g.DB.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec(q, a...); err != nil {
		t.Fatalf("%s : %v", q, err)
	}
	g.resceller(t, tx)
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

func (g *Gateway) compte(t *testing.T, q string, a ...any) (n int) {
	t.Helper()
	if err := g.DB.QueryRow(q, a...).Scan(&n); err != nil {
		t.Fatalf("%s : %v", q, err)
	}
	return n
}

func (g *Gateway) demande(jeton string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	r := reqWeb("", jeton)
	r.Header.Set("X-Bastion-Client", "10.0.0.7")
	g.serveWeb(w, r)
	return w
}

// finie vérifie que la console n° 1 est close pour la raison attendue, une seule fois au journal.
func (g *Gateway) finie(t *testing.T, raison string) {
	t.Helper()
	var ended bool
	var why string
	if err := g.DB.QueryRow(`SELECT ended IS NOT NULL,end_reason FROM vnc_sessions WHERE id=1`).Scan(&ended, &why); err != nil {
		t.Fatal(err)
	}
	if !ended || why != raison {
		t.Fatalf("session terminée=%v raison=%q, attendu %q", ended, why, raison)
	}
	if n := g.compte(t, `SELECT count(*) FROM audit WHERE event='session.web.fermee'`); n != 1 {
		t.Fatalf("%d ligne(s) session.web.fermee, attendu 1", n)
	}
}

// debloque ferme la plage horaire puis pose un déblocage exceptionnel en cours.
const debloque = `UPDATE timeframes SET hours='0,0,0,0,0,0,0' WHERE id=1; UPDATE grants SET features=features|1024;
	INSERT INTO breakglass(user_id,grant_id,machine_id,reason,created,expires) VALUES(1,1,1,'x',0,99999999999)`

func page(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "console") }

// Les conditions de l'autorisation valent pour une console web comme pour le VNC et le SSH, et c'est
// la passerelle qui les exige : un jeton qui ne les porte pas ne sert à rien.
func TestWebConditions(t *testing.T) {
	for _, c := range []struct {
		nom, avant string
		code       int
	}{
		{"motif et TOTP présents", `UPDATE grants SET need_mfa=1,need_reason=1`, 200},
		{"TOTP manquant", `UPDATE grants SET need_mfa=1; UPDATE web_tokens SET mfa=0`, 403},
		{"motif manquant", `UPDATE grants SET need_reason=1; UPDATE web_tokens SET reason=' '`, 403},
		{"rien d'exigé, rien de fourni", `UPDATE web_tokens SET mfa=0,reason=''`, 200},
		{"hors plage", `UPDATE timeframes SET hours='0,0,0,0,0,0,0' WHERE id=1`, 403},
		{"hors plage, débloqué", debloque, 200},
		{"débloqué, TOTP de l'autorisation manquant", debloque + `;UPDATE grants SET need_mfa=1; UPDATE web_tokens SET mfa=0`, 403},
		{"déblocage expiré", debloque + `;UPDATE breakglass SET expires=1`, 403},
		{"déblocage retiré de l'autorisation", debloque + `;UPDATE grants SET features=features&~1024`, 403},
	} {
		t.Run(c.nom, func(t *testing.T) {
			g, jeton, _ := consoleEssai(t, page)
			g.exec(t, c.avant)
			if w := g.demande(jeton); w.Code != c.code {
				t.Fatalf("code %d, attendu %d : %s", w.Code, c.code, w.Body)
			}
			ouvertes := 0
			if c.code == 200 {
				ouvertes = 1
			}
			if n := g.compte(t, `SELECT count(*) FROM vnc_sessions`); n != ouvertes {
				t.Fatalf("%d session(s), attendu %d", n, ouvertes)
			}
			if n := g.compte(t, `SELECT count(*) FROM audit WHERE event='session.web.refusee'`); n != 1-ouvertes {
				t.Fatalf("%d refus au journal, attendu %d", n, 1-ouvertes)
			}
		})
	}
}

// Une console ouverte a une ligne et une seule dans les sessions, avec le motif, et se coupe comme les
// autres : la requête suivante est refusée, même si l'on insiste.
func TestWebSessionCoupee(t *testing.T) {
	g, jeton, _ := consoleEssai(t, page)
	fini := make(chan int, 8)
	for range 8 { // le navigateur demande plusieurs fichiers à la fois
		go func() { fini <- g.demande(jeton).Code }()
	}
	for range 8 {
		if code := <-fini; code != 200 {
			t.Fatalf("requête simultanée : code %d", code)
		}
	}
	if n := g.compte(t, `SELECT count(*) FROM vnc_sessions WHERE web=1 AND ended IS NULL AND user_name='u'
		AND machine_name='console' AND grant_name='web' AND ip='10.0.0.7' AND reason='panne ventilateur'`); n != 1 {
		t.Fatalf("%d session(s) web ouverte(s) conforme(s), attendu 1", n)
	}
	if n := g.compte(t, `SELECT count(*) FROM audit WHERE event='session.web.ouverte' AND detail LIKE '%panne ventilateur%'`); n != 1 {
		t.Fatalf("%d ligne(s) session.web.ouverte, attendu 1", n)
	}
	g.exec(t, `UPDATE vnc_sessions SET kill=1`)
	for range 2 {
		w := g.demande(jeton)
		if w.Code != 403 || !strings.Contains(w.Body.String(), "coupée par un administrateur") {
			t.Fatalf("après coupure : %d %s", w.Code, w.Body)
		}
	}
	g.finie(t, "coupée par un administrateur")
}

// Durée, inactivité, droits et journal : la passerelle décide seule, sans se fier à l'échéance posée
// par le portail.
func TestWebFins(t *testing.T) {
	il := func(d time.Duration) int64 { return time.Now().Add(-d).Unix() }
	for _, c := range []struct {
		nom, q string
		arg    any
		raison string
	}{
		{"inactivité", `UPDATE web_tokens SET started=?1,last_seen=?1`, il(16 * time.Minute), "inactivité"},
		{"durée", `UPDATE web_tokens SET started=?`, il(121 * time.Minute), "durée maximale atteinte"},
		{"échéance", `UPDATE web_tokens SET expires=?`, il(time.Minute), "durée maximale atteinte"},
		{"autorisation suspendue", `UPDATE grants SET enabled=? WHERE id=1`, 0, "droits modifiés"},
		{"console désactivée", `UPDATE machine_web SET enabled=?`, 0, "console désactivée sur cette cible"},
		{"plage finie", `UPDATE timeframes SET hours=? WHERE id=1`, "0,0,0,0,0,0,0", "fin de la plage horaire"},
		{"TOTP exigé depuis", `UPDATE grants SET need_mfa=1; UPDATE web_tokens SET mfa=?`, 0, "code TOTP requis"},
		{"déconnexion du portail", `DELETE FROM web_sessions WHERE user_id=?`, 1, "session du portail terminée"},
	} {
		for _, par := range []string{"requête", "contrôle périodique"} {
			t.Run(c.nom+" par "+par, func(t *testing.T) {
				g, jeton, _ := consoleEssai(t, page)
				if w := g.demande(jeton); w.Code != 200 {
					t.Fatalf("ouverture : %d", w.Code)
				}
				g.exec(t, c.q, c.arg)
				if par == "requête" {
					if w := g.demande(jeton); w.Code != 403 {
						t.Fatalf("code %d, attendu 403", w.Code)
					}
				}
				g.balayerWeb(context.Background())
				g.balayerWeb(context.Background())
				g.finie(t, c.raison)
			})
		}
	}
	t.Run("une console active reste ouverte", func(t *testing.T) {
		g, jeton, _ := consoleEssai(t, page)
		g.demande(jeton)
		g.exec(t, `UPDATE web_tokens SET last_seen=?`, il(14*time.Minute))
		g.balayerWeb(context.Background())
		if w := g.demande(jeton); w.Code != 200 {
			t.Fatalf("code %d", w.Code)
		}
		if n := g.compte(t, `SELECT count(*) FROM web_tokens WHERE last_seen>?`, il(time.Minute)); n != 1 {
			t.Fatal("l'activité n'est pas notée")
		}
	})
	t.Run("arrêt du service", func(t *testing.T) {
		g, jeton, _ := consoleEssai(t, page)
		g.demande(jeton)
		g.exec(t, `UPDATE vnc_sessions SET ended=1,end_reason='arrêt du service'`)
		if w := g.demande(jeton); w.Code != 403 {
			t.Fatalf("une session close resert : code %d", w.Code)
		}
	})
	t.Run("journal indisponible", func(t *testing.T) {
		g, jeton, _ := consoleEssai(t, page)
		g.exec(t, `ALTER TABLE audit RENAME TO audit_absent`)
		if w := g.demande(jeton); w.Code == 200 {
			t.Fatal("console ouverte sans journal")
		}
		if n := g.compte(t, `SELECT count(*) FROM vnc_sessions WHERE ended IS NULL`); n != 0 {
			t.Fatal("session restée ouverte sans journal")
		}
	})
}

// Une console débloquée se ferme à la fin du déblocage, et le journal dit qu'elle était exceptionnelle.
func TestWebDebloquee(t *testing.T) {
	g, jeton, _ := consoleEssai(t, page)
	g.exec(t, debloque)
	if w := g.demande(jeton); w.Code != 200 {
		t.Fatalf("console débloquée : %d %s", w.Code, w.Body)
	}
	if n := g.compte(t, `SELECT count(*) FROM audit WHERE event='session.web.ouverte' AND detail LIKE '%déblocage exceptionnel%'`); n != 1 {
		t.Fatal("ouverture non signalée comme exceptionnelle")
	}
	g.exec(t, `UPDATE breakglass SET expires=1`)
	g.balayerWeb(context.Background())
	g.finie(t, "fin de la plage horaire")
}

// La trace d'une console est son enregistrement : ce qui peut agir sur l'équipement est inscrit avant
// d'y partir, et rien ne passe si le journal ne répond plus.
func TestWebTrace(t *testing.T) {
	envoi := func(g *Gateway, methode, jeton string) int {
		r := reqWeb("", jeton)
		r.Method = methode
		w := httptest.NewRecorder()
		g.serveWeb(w, r)
		return w.Code
	}
	recues := 0
	g, jeton, _ := consoleEssai(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" {
			recues++
		}
		page(w, r)
	})
	if envoi(g, "GET", jeton) != 200 || envoi(g, "POST", jeton) != 200 || recues != 1 {
		t.Fatal("requêtes non relayées")
	}
	if n := g.compte(t, `SELECT count(*) FROM audit WHERE event='session.web.action' AND detail LIKE 'n° 1, console POST %'`); n != 1 {
		t.Fatalf("%d ligne(s) session.web.action, attendu 1", n)
	}
	g.exec(t, `ALTER TABLE audit RENAME TO audit_absent`)
	if envoi(g, "POST", jeton) == 200 || recues != 1 {
		t.Fatal("action partie vers la cible sans trace")
	}
	g.exec(t, `UPDATE vnc_sessions SET ended=NULL,end_reason=''`)
	envoi(g, "GET", jeton) // la réponse est partie, mais la console se ferme : une page au plus sans trace
	if n := g.compte(t, `SELECT count(*) FROM vnc_sessions WHERE ended IS NOT NULL AND end_reason='journal indisponible'`); n != 1 {
		t.Fatal("console encore ouverte sans journal")
	}
}

// Un écran d'équipement passe par une seule requête qui dure (websocket) : la coupure et l'inactivité
// doivent l'atteindre aussi, sans attendre une nouvelle requête. Ce que l'utilisateur envoie compte
// comme activité ; ce que l'équipement envoie de lui-même, non.
func TestWebConnexionLongue(t *testing.T) {
	echo := func(w http.ResponseWriter, r *http.Request) {
		c, b, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		io.Copy(c, b)
	}
	var arreter context.CancelFunc // arrêt du service, comme dans cmd/bastion
	ouvre := func(t *testing.T) (*Gateway, net.Conn, *bufio.Reader) {
		g, jeton, _ := consoleEssai(t, echo)
		var service context.Context
		service, arreter = context.WithCancel(context.Background())
		srv := httptest.NewUnstartedServer(g.Handler())
		srv.Config.BaseContext = func(net.Listener) context.Context { return service }
		srv.Start()
		t.Cleanup(srv.Close)
		t.Cleanup(func() { arreter(); g.Wait(5 * time.Second) }) // avant de fermer la base
		c, err := net.Dial("tcp", strings.TrimPrefix(srv.URL, "http://"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		c.SetDeadline(time.Now().Add(5 * time.Second))
		fmt.Fprintf(c, "GET /web/kvm HTTP/1.1\r\nHost: console.bastion.test\r\nOrigin: https://console.bastion.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nCookie: %s=%s\r\n\r\n", WebCookie, jeton)
		b := bufio.NewReader(c)
		res, err := http.ReadResponse(b, nil)
		if err != nil || res.StatusCode != 101 {
			t.Fatalf("bascule en websocket : %v %v", res, err)
		}
		fmt.Fprint(c, "a")
		if x, err := b.ReadByte(); err != nil || x != 'a' {
			t.Fatalf("écho : %q %v", x, err)
		}
		return g, c, b
	}
	coupee := func(t *testing.T, g *Gateway, b *bufio.Reader, raison string) {
		if _, err := b.ReadByte(); err == nil || errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("connexion longue non coupée : %v", err)
		} else if ne := net.Error(nil); errors.As(err, &ne) && ne.Timeout() {
			t.Fatal("connexion longue encore ouverte après 5 s")
		}
		g.balayerWeb(context.Background())
		// La surveillance de la requête clôt la session, puis l'inscrit au journal : on lui en laisse
		// le temps.
		for fin := time.Now().Add(5 * time.Second); time.Now().Before(fin) && g.compte(t, `SELECT count(*) FROM audit WHERE event='session.web.fermee'`) == 0; {
			time.Sleep(5 * time.Millisecond)
		}
		g.finie(t, raison)
	}
	t.Run("coupure", func(t *testing.T) {
		g, _, b := ouvre(t)
		g.exec(t, `UPDATE vnc_sessions SET kill=1`)
		coupee(t, g, b, "coupée par un administrateur")
		// Le relevé de la connexion longue est écrit quand elle se termine.
		lignes := func(q string) int { return g.compte(t, `SELECT count(*) FROM audit WHERE `+q) }
		for fin := time.Now().Add(5 * time.Second); time.Now().Before(fin) && lignes(`event='session.web.requete'`) == 0; {
			time.Sleep(5 * time.Millisecond)
		}
		if lignes(`event='session.web.action' AND detail LIKE '%connexion continue%'`) != 1 ||
			lignes(`event='session.web.requete' AND detail LIKE '%-> 101 (%s, reçu %, envoyé %)'`) != 1 {
			t.Fatal("connexion continue mal relevée")
		}
	})
	t.Run("arrêt du service", func(t *testing.T) {
		g, _, _ := ouvre(t)
		arreter()
		g.Wait(5 * time.Second)
		if n := g.compte(t, `SELECT count(*) FROM audit WHERE event='session.web.requete'`); n != 1 {
			t.Fatal("le service s'arrête sans attendre la dernière ligne du relevé")
		}
	})
	t.Run("inactivité", func(t *testing.T) {
		g, _, b := ouvre(t)
		time.Sleep(3 * g.Poll) // laisse noter l'activité de l'écho
		g.exec(t, `UPDATE web_tokens SET started=?1,last_seen=?1`, time.Now().Add(-time.Hour).Unix())
		coupee(t, g, b, "inactivité")
	})
	t.Run("l'envoi compte comme activité", func(t *testing.T) {
		g, c, b := ouvre(t)
		time.Sleep(1100 * time.Millisecond) // l'activité est notée à la seconde
		g.exec(t, `UPDATE web_tokens SET last_seen=?`, time.Now().Add(-14*time.Minute).Unix())
		fmt.Fprint(c, "b")
		if _, err := b.ReadByte(); err != nil {
			t.Fatal(err)
		}
		time.Sleep(3 * g.Poll)
		if n := g.compte(t, `SELECT count(*) FROM web_tokens WHERE last_seen>?`, time.Now().Add(-time.Minute).Unix()); n != 1 {
			t.Fatal("frappe non comptée comme activité")
		}
	})
}
