package gateway

// Accès web HTTPS aux cibles (lot 5), couche de confiance TLS côté passerelle. Ce fichier ne porte
// que l'établissement sûr de la connexion SORTANTE vers la console web de la cible :
//
//   - webMagasin charge les empreintes épinglées de la machine (table machine_certs) ;
//   - webDial ouvre une connexion TLS validée anti-SSRF (dialPort) PUIS épinglée par empreinte, via
//     le point de passage obligé webproxy.ConfigTLS (mode épinglage : aucune AC interne câblée ici) ;
//   - webInspecter lit l'empreinte d'une cible pas encore épinglée (première confiance), sans jamais
//     laisser transiter de données (handshake d'inspection volontairement interrompu).
//
// Le relais HTTP proprement dit, le cycle de session et l'écran de première confiance côté portail
// sont des incréments suivants. Ici, tout est testable hors matériel réel.

import (
	"bufio"
	"context"
	"crypto/tls"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"strings"
	"time"

	"github.com/vigilium-project/vigilium/internal/access"
	"github.com/vigilium-project/vigilium/internal/audit"
	"github.com/vigilium-project/vigilium/internal/auth"
	"github.com/vigilium-project/vigilium/internal/confiance"
	"github.com/vigilium-project/vigilium/internal/echange"
	"github.com/vigilium-project/vigilium/internal/webproxy"
)

// WebCookie porte le jeton de session web. Il est posé par le portail à l'ouverture de la console
// (Secure, HttpOnly, SameSite=Strict), sur la seule origine des consoles, et distinct du cookie de
// session du portail. Il n'est jamais transmis à la cible. Le préfixe __Host- interdit au navigateur
// d'en accepter un venu d'un autre nom.
const WebCookie = "__Host-bastion-web"

// statusWriter enveloppe le ResponseWriter du relais web pour capter le code et la taille de la
// réponse (pour le journal), sans jamais toucher au corps. Unwrap expose le ResponseWriter d'origine
// afin que http.ResponseController retrouve Flush et Hijack (nécessaires au streaming et aux
// websockets de la console).
type statusWriter struct {
	http.ResponseWriter
	code int
	n    int64
}

func (s *statusWriter) WriteHeader(c int) { s.code = c; s.ResponseWriter.WriteHeader(c) }

func (s *statusWriter) Write(b []byte) (int, error) {
	n, err := s.ResponseWriter.Write(b)
	s.n += int64(n)
	return n, err
}

// Hijack est appelé quand la cible accepte une connexion continue : sa réponse 101 part sans WriteHeader.
func (s *statusWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	c, b, err := http.NewResponseController(s.ResponseWriter).Hijack()
	if err == nil {
		s.code = http.StatusSwitchingProtocols
	}
	return c, b, err
}

func (s *statusWriter) Unwrap() http.ResponseWriter { return s.ResponseWriter }

// serveWeb relaie une requête HTTP vers la console web de la cible, à travers une connexion TLS
// épinglée et validée anti-SSRF (webDial). Le jeton et l'autorisation sont revérifiés à CHAQUE requête
// par webAutoriser, puis tant que la requête dure (suivreWeb). Chaque requête est
// journalisée (méthode, chemin, code, taille), et la console se ferme si le journal ne répond plus ; jamais la query ni les en-têtes, qui peuvent porter
// un secret d'authentification saisi par l'utilisateur dans la console.
func (g *Gateway) serveWeb(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	ip := clientIP(r)
	p, err := g.webAutoriser(ctx, r)
	if err != nil {
		g.refuserWeb(ctx, w, p, ip, err)
		return
	}
	var port, enabled int
	if e := g.DB.QueryRowContext(ctx, `SELECT port,enabled FROM machine_web WHERE machine_id=?`, p.machine).Scan(&port, &enabled); e != nil || enabled == 0 {
		audit.Log(ctx, g.DB, p.sess.Name, ip, "session.web.refusee", p.mName+" : console web non activée")
		http.Error(w, "console web non activée pour cette cible", http.StatusForbidden)
		return
	}
	var plein pleinWeb
	liberer, err := g.placeWeb(ctx, p.web.hash, r.Header.Get("Upgrade") != "")
	if errors.As(err, &plein) {
		g.refuserPlein(w, r, p, plein)
		return
	}
	if err != nil {
		return // le navigateur est parti pendant l'attente
	}
	defer liberer()
	// La requête a pu attendre son tour : entre-temps la console a pu être coupée, ou un droit retiré.
	if p, err = g.webAutoriser(ctx, r); err != nil {
		g.refuserWeb(ctx, w, p, ip, err)
		return
	}
	err = g.ouvrirWeb(ctx, p, ip)
	if errors.As(err, &plein) {
		g.refuserPlein(w, r, p, plein)
		return
	}
	if err != nil {
		slog.Error("ouverture de console web", "machine", p.mName, "err", err)
		http.Error(w, "ouverture impossible", http.StatusInternalServerError)
		return
	}
	// Lecture seule : sans le droit « Clavier et souris » (access.Input), la console ne permet que des
	// consultations. Tout envoi (POST, PUT, DELETE...) et toute connexion continue (WebSocket) est
	// refusé ICI, côté passerelle, comme le filtre VNC jette les événements clavier et souris. Un GET
	// peut toujours, sur certains équipements, déclencher une action : voir SECURITY.md, limites connues.
	if !p.grant.Features.Has(access.Input) && !lectureWebSeule(r) {
		if err := audit.Log(ctx, g.DB, p.sess.Name, ip, "session.web.lecture_seule",
			fmt.Sprintf("n° %d, %s : %s %s refusé (lecture seule)", p.web.session, p.mName, r.Method, abreger(cheminWeb(r)))); err != nil {
			slog.Error("journal de console web", "id", p.web.session, "err", err)
		}
		direWeb(w, http.StatusForbidden, "Accès en lecture seule : seules les consultations (GET, HEAD) sont permises.")
		return
	}
	if err := g.inscrireAction(ctx, p, ip, r); err != nil {
		slog.Error("journal de console web", "id", p.web.session, "err", err)
		g.finirWeb(ctx, p.web.session, "journal indisponible")
		http.Error(w, "journal indisponible", http.StatusInternalServerError)
		return
	}
	// Une requête peut durer (écran en websocket, gros fichier) : elle est coupée dès que la console
	// ne vaut plus.
	// Comme une session VNC ou SSH, elle est attendue à l'arrêt du service (Wait), pour que sa dernière
	// ligne soit au journal avant la fermeture de la base.
	g.open.Add(1)
	defer g.open.Done()
	ctx, couper := context.WithCancel(ctx)
	r = r.WithContext(ctx)
	var act activiteWeb
	suivi := make(chan struct{})
	go func() { defer close(suivi); g.suivreWeb(ctx, p, &act, couper) }()
	defer func() { couper(); <-suivi }()
	// Le protocole de la cible vient de son type (scheme) : https (chiffré, certificat épinglé) ou
	// http (en clair, à réserver à un réseau d'administration de confiance). Par prudence, tout scheme
	// inattendu est traité comme https (épinglé).
	scheme := p.scheme
	if scheme != "http" {
		scheme = "https"
	}
	cible := adresseCible(scheme, p.host, port)
	bocal := g.bocal(p.web.session)
	transport, fermer := g.transportWeb(p, port, &act, r)
	defer fermer()
	proxy := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme = scheme
			pr.Out.URL.Host = cible // cosmétique : la connexion réelle passe par transportWeb
			pr.Out.Host = cible
			pr.Out.URL.Path = cheminWeb(pr.In)
			pr.Out.URL.RawPath = strings.TrimPrefix(pr.In.URL.RawPath, "/web")
			// Aucun en-tête interne du bastion ne doit fuiter vers la cible, ni aucun cookie du
			// navigateur : seuls ceux que cette cible a posés dans cette console lui sont rendus.
			pr.Out.Header.Del("Cookie")
			pr.Out.Header.Del("X-Bastion-Client")
			for _, c := range bocal.jar.Cookies(pr.Out.URL) {
				pr.Out.AddCookie(c)
			}
			versCible(pr.Out.Header, "https://"+pr.In.Host, scheme+"://"+cible)
		},
		ModifyResponse: func(res *http.Response) error {
			if res.StatusCode == http.StatusMisdirectedRequest {
				return RaisonParNom
			}
			bocal.garder(res)
			// Cet en-tête effacerait aussi les cookies du portail, qui est du même site.
			res.Header.Del("Clear-Site-Data")
			// « no-referrer » ferait partir les formulaires de l'équipement avec « Origin: null », que
			// memeConsole refuse. « same-origin » n'en dit pas plus aux autres sites.
			if strings.EqualFold(strings.TrimSpace(res.Header.Get("Referrer-Policy")), "no-referrer") {
				res.Header.Set("Referrer-Policy", "same-origin")
			}
			return versConsole(res, r.Host)
		},
		Transport: transport,
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			slog.Warn("relais web", "machine", p.mName, "err", err)
			direWeb(w, http.StatusBadGateway, "Console web arrêtée. "+messageWeb(err))
		},
	}
	sw := &statusWriter{ResponseWriter: w, code: http.StatusOK}
	chemin, debut := abreger(cheminWeb(r)), time.Now()
	// En différé : le relais abandonne par une panique quand la réponse est coupée en route.
	defer func() {
		volume := fmt.Sprintf("%d o", sw.n)
		if sw.code == http.StatusSwitchingProtocols {
			volume = fmt.Sprintf("%s, reçu %d o, envoyé %d o", time.Since(debut).Round(time.Second), act.recu.Load(), act.envoye.Load())
		}
		if err := audit.Log(ctx, g.DB, p.sess.Name, ip, "session.web.requete",
			fmt.Sprintf("n° %d, %s %s %s -> %d (%s)", p.web.session, p.mName, r.Method, chemin, sw.code, volume)); err != nil {
			slog.Error("journal de console web", "id", p.web.session, "err", err)
			g.finirWeb(ctx, p.web.session, "journal indisponible")
		}
	}()
	proxy.ServeHTTP(sw, r)
}

// refuserWeb répond à une requête qui n'a plus le droit d'être relayée : la console est close si elle était
// ouverte, et le refus est au journal.
func (g *Gateway) refuserWeb(ctx context.Context, w http.ResponseWriter, p *plan, ip string, err error) {
	texte := "accès refusé"
	var fin finWeb
	var raison Raison
	switch {
	case errors.As(err, &fin) && p.web.session != 0:
		g.finirWeb(ctx, p.web.session, string(fin))
		texte = "Console fermée : " + string(fin) + ". Rouvrez-la depuis « Mes accès »."
	case errors.As(err, &fin) && p.sess != nil:
		audit.Log(ctx, g.DB, p.sess.Name, ip, "session.web.refusee", p.mName+" : "+string(fin))
		texte = "Console refusée : " + string(fin) + "."
	case errors.As(err, &raison) && p.sess != nil:
		audit.Log(ctx, g.DB, p.sess.Name, ip, "session.web.refusee", p.mName+" : "+raison.Texte())
		texte = "Console refusée. " + raison.Texte()
	case !errors.Is(err, access.ErrDenied):
		slog.Error("autorisation web", "err", err)
	}
	direWeb(w, http.StatusForbidden, texte)
}

// lectureWebSeule dit si une requête web est une simple consultation, permise même sans le droit
// « Clavier et souris » : GET ou HEAD, et PAS une connexion continue (WebSocket), qui pourrait
// transporter une action. Les autres méthodes (POST, PUT, DELETE...) agissent sur l'équipement.
func lectureWebSeule(r *http.Request) bool {
	if r.Header.Get("Upgrade") != "" {
		return false
	}
	return r.Method == http.MethodGet || r.Method == http.MethodHead
}

// webAutoriser valide, à CHAQUE requête de la console web, le jeton de session web. Contrairement au
// ticket VNC/SSH (usage unique), ce jeton est RÉUTILISABLE : une console engendre beaucoup de requêtes.
// webControle refait toutes les vérifications. Les RÉSEAUX du compte cible sont chargés pour
// l'anti-SSRF ; le secret ne l'est PAS, car l'utilisateur s'authentifie lui-même dans la console.
func (g *Gateway) webAutoriser(ctx context.Context, r *http.Request) (*plan, error) {
	// La console est servie sur une origine DÉDIÉE (sous-domaine) : le cookie de session du portail
	// n'y est pas présent. Le jeton voyage par son propre cookie, jamais dans une URL, et n'est jamais
	// transmis à la cible (serveWeb retire tous les cookies sortants).
	jc, err := r.Cookie(WebCookie)
	if err != nil {
		return &plan{}, access.ErrDenied
	}
	cible, ok := jetonDeLHote(r.Host, jc.Value)
	if !ok {
		return &plan{}, access.ErrDenied
	}
	p, err := g.webControle(ctx, auth.Hash(jc.Value))
	if err != nil {
		return p, err
	}
	if cible != 0 && cible != p.machine {
		return p, RaisonAutreConsole
	}
	if !strings.EqualFold(r.Host, p.web.hote) {
		return p, RaisonAutreConsole // jeton présenté ailleurs que là où la console a été ouverte
	}
	if !memeConsole(r) {
		return p, RaisonAutreSite
	}
	// Réseaux opposables (anti-SSRF) : ceux du compte de l'autorisation, ou à défaut la plage des
	// équipements, relue à chaque requête. Pas de secret : l'utilisateur s'authentifie lui-même dans la
	// console de l'équipement.
	return p, g.reseauxWeb(ctx, p, p.grant.AccountID)
}

// webMagasin charge dans un magasin de confiance les empreintes épinglées de la machine. Un magasin
// vide (aucune empreinte) refusera toute connexion : la première confiance (épinglage par un
// administrateur) est alors requise. Une empreinte illisible en base est ignorée : elle ne peut
// jamais servir à accepter une cible, elle ne fait donc que réduire la confiance, jamais l'élargir.
func (g *Gateway) webMagasin(ctx context.Context, machineID int64) (*confiance.Magasin, error) {
	rows, err := g.DB.QueryContext(ctx, `SELECT fingerprint FROM machine_certs WHERE machine_id=?`, machineID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var emp []confiance.Empreinte
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		e, err := confiance.ParseEmpreinte(s)
		if err != nil {
			continue // empreinte corrompue : on l'écarte (fail-closed pour cette entrée)
		}
		emp = append(emp, e)
	}
	return confiance.New(emp...), rows.Err()
}

// webDial ouvre la connexion TLS SORTANTE vers la console web de la cible sur le port donné. La
// connexion est d'abord validée anti-SSRF (dialPort avec enforceNet=true : l'adresse résolue doit
// appartenir aux réseaux du compte, p.networks, TOUJOURS exigés pour le web comme pour le SSH), puis
// épinglée par empreinte via webproxy.ConfigTLS. Si aucune empreinte n'est épinglée, ConfigTLS rend
// confiance.ErrVide (remonté tel quel) : la première confiance doit être faite avant tout accès.
// annonces liste les protocoles proposés (ALPN), sans effet sur la confiance.
func (g *Gateway) webDial(ctx context.Context, p *plan, port int, annonces ...string) (*tls.Conn, error) {
	mag, err := g.webMagasin(ctx, p.machine)
	if err != nil {
		return nil, err
	}
	cfg, err := webproxy.ConfigTLS(p.host, mag, nil)
	if err != nil {
		return nil, err // ErrVide si rien n'est épinglé : première confiance requise
	}
	cfg.NextProtos = annonces
	raw, err := g.dialPort(ctx, p, port, true)
	if err != nil {
		return nil, err
	}
	tc := tls.Client(raw, cfg)
	ctx, cancel := context.WithTimeout(ctx, connectTimeout)
	defer cancel()
	if err := tc.HandshakeContext(ctx); err != nil {
		raw.Close()
		return nil, err
	}
	g.noterEchange(ctx, p.machine, p.mName, p.sess.Name, "", echange.TLS(tc.ConnectionState()))
	return tc, nil
}

// webInspecter ouvre une connexion d'INSPECTION vers la console web de la cible (dial anti-SSRF puis
// handshake d'inspection qui capture le certificat feuille et s'interrompt) et rend son empreinte
// SHA-256 ainsi que sa date d'expiration (NotAfter). À n'utiliser que pour la première confiance :
// montrer l'empreinte à l'administrateur
// avant épinglage. Aucune donnée ne transite ; le handshake est volontairement refusé.
func (g *Gateway) webInspecter(ctx context.Context, p *plan, port int) (confiance.Empreinte, time.Time, error) {
	var zero confiance.Empreinte
	// Sous le délai du portail (15 s), pour qu'il reçoive la raison au lieu d'abandonner avant.
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	raw, err := g.dialPort(ctx, p, port, true)
	if err != nil {
		return zero, time.Time{}, err
	}
	defer raw.Close()
	cfg, insp := webproxy.ConfigInspection(p.host)
	cfg.NextProtos = []string{"h2", "http/1.1"} // sans annonce, certains équipements ferment la connexion
	tc := tls.Client(raw, cfg)
	err = tc.HandshakeContext(ctx) // renvoie webproxy.ErrInspection ; le certificat est capturé au passage
	tc.Close()
	if insp.Feuille == nil {
		if err == nil || errors.Is(err, webproxy.ErrInspection) {
			err = confiance.ErrSansCert
		}
		return zero, time.Time{}, err
	}
	return confiance.Calculer(insp.Feuille), insp.Feuille.NotAfter, nil
}

// webEmpreinte lit et renvoie l'empreinte SHA-256 du certificat présenté par la console web d'une
// cible (première confiance), pour que l'administrateur la vérifie puis l'épingle au portail. Jamais
// d'épinglage automatique : ce point ne fait que LIRE l'empreinte. Réservé au droit « targets »
// (lecture). Aucune donnée ne transite (webInspecter interrompt le handshake). L'anti-SSRF reste
// exigé : la cible est jointe via les réseaux du compte choisi par l'administrateur, comme pour un
// accès. Le port de la console doit être configuré (machine_web) au préalable.
func (g *Gateway) webEmpreinte(w http.ResponseWriter, r *http.Request) {
	s, err := g.session(r)
	if err != nil {
		g.fail(w, err)
		return
	}
	lvl := 0
	if s != nil {
		if lvl, err = access.Level(r.Context(), g.DB, s.UserID, "targets"); err != nil {
			g.fail(w, err)
			return
		}
	}
	if lvl < access.View {
		reply(w, 403, map[string]string{"error": "accès refusé"})
		return
	}
	var in struct {
		Machine int64
		Account int64
	}
	if !body(w, r, &in) {
		return
	}
	p := &plan{machine: in.Machine}
	if err := g.DB.QueryRowContext(r.Context(), `SELECT host FROM machines WHERE id=?`, in.Machine).Scan(&p.host); err != nil {
		reply(w, 404, map[string]string{"error": "cible inconnue"})
		return
	}
	var port int
	if err := g.DB.QueryRowContext(r.Context(), `SELECT port FROM machine_web WHERE machine_id=?`, in.Machine).Scan(&port); err != nil {
		reply(w, 400, map[string]string{"error": "configurez d'abord le port de la console web"})
		return
	}
	// Mêmes réseaux opposables qu'à l'accès : ceux du compte choisi, ou la plage des équipements.
	var raison Raison
	switch err := g.reseauxWeb(r.Context(), p, in.Account); {
	case errors.As(err, &raison):
		repondreRaison(w, 409, raison)
		return
	case errors.Is(err, sql.ErrNoRows):
		reply(w, 400, map[string]string{"error": "compte cible inconnu"})
		return
	case err != nil:
		g.fail(w, err)
		return
	}
	emp, exp, err := g.webInspecter(r.Context(), p, port)
	if err != nil {
		slog.Warn("inspection web", "machine", in.Machine, "err", err)
		repondreRaison(w, 502, raisonWeb(err))
		return
	}
	audit.Log(r.Context(), g.DB, s.Name, clientIP(r), "cible.cert_inspecte", fmt.Sprintf("machine %d : %s", in.Machine, emp.String()))
	reply(w, 200, map[string]any{"empreinte": emp.String(), "expire": exp.Unix()})
}
