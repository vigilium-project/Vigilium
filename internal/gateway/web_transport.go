package gateway

// Transport HTTP vers la console web d'un équipement. Une requête du navigateur ouvre ses propres
// connexions, fermées avec elle : chacune passe par dialPort (anti-SSRF) et, en HTTPS, par l'épinglage.
//
// Le protocole est négocié comme le ferait un navigateur : HTTP/2 et HTTP/1.1 sont annoncés (ALPN), et
// HTTP/2 est employé si l'équipement le choisit. Certains équipements ferment la connexion quand rien
// n'est annoncé, quand on leur parle HTTP/1.1, ou devant un « Connection: close ». Une connexion continue
// (WebSocket) n'existe ici qu'en HTTP/1.1 : c'est alors le seul protocole annoncé.

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"time"
)

// grosEnvoi est la taille au-delà de laquelle un envoi n'a plus de délai de réponse.
const grosEnvoi = 1 << 20

// transportWeb prépare le transport d'une requête. L'appelant appelle fermer quand elle est finie.
func (g *Gateway) transportWeb(p *plan, port int, act *activiteWeb, r *http.Request) (rt http.RoundTripper, fermer func()) {
	continu := r.Header.Get("Upgrade") != ""
	protocoles, annonces := &http.Protocols{}, []string{"http/1.1"}
	protocoles.SetHTTP1(true)
	if !continu {
		protocoles.SetHTTP2(true)
		annonces = []string{"h2", "http/1.1"}
	}
	t := &http.Transport{
		// HTTPS : la seule façon de joindre la cible est une connexion TLS épinglée anti-SSRF. HTTP :
		// connexion en clair, toujours validée anti-SSRF (dialPort, enforceNet=true). Le transport choisit
		// selon le scheme de l'URL de sortie ; l'adresse qu'il propose est ignorée, la cible vient du plan
		// vérifié.
		DialTLSContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			c, err := g.webDial(ctx, p, port, annonces...)
			if err != nil {
				return nil, err
			}
			act.suivre(c)
			if c.ConnectionState().NegotiatedProtocol == "h2" {
				// Rendue telle quelle : net/http ne parle HTTP/2 que sur une *tls.Conn. L'activité y est
				// notée sur le corps envoyé (corpsActif), car HTTP/2 écrit aussi de lui-même.
				return c, nil
			}
			return connActive{c, act}, nil
		},
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			c, err := g.dialPort(ctx, p, port, true)
			if err != nil {
				return nil, err
			}
			act.suivre(c)
			return connActive{c, act}, nil
		},
		Protocols: protocoles,
		// Pas de DisableKeepAlives, qui enverrait « Connection: close » : fermer s'en charge.
		IdleConnTimeout: 5 * time.Second,
	}
	// Un gros envoi (mise à jour d'un équipement) peut demander un long traitement avant la réponse : il
	// n'est pas borné ici. Le corps d'une réponse commencée ne l'est jamais.
	if r.ContentLength >= 0 && r.ContentLength <= grosEnvoi {
		t.ResponseHeaderTimeout = g.LimitesWeb.effectives().Reponse
	}
	return rejoue{t, act}, func() { t.CloseIdleConnections(); act.fermer() }
}

// rejoue recommence UNE fois une lecture (GET, HEAD) quand l'équipement raccroche sans avoir rien
// répondu. Un envoi n'est jamais recommencé : l'équipement a pu l'exécuter avant de raccrocher.
type rejoue struct {
	t   *http.Transport
	act *activiteWeb
}

func (t rejoue) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Body != nil && r.Body != http.NoBody {
		r = r.WithContext(r.Context()) // copie : la requête reçue ne se modifie pas
		r.Body = corpsActif{r.Body, t.act}
	}
	res, err := t.t.RoundTrip(r)
	if err == nil || !connexionCoupee(err) || t.act.recu.Load() != 0 || r.Context().Err() != nil ||
		(r.Body != nil && r.Body != http.NoBody) || !lectureWebSeule(r) {
		return res, err
	}
	slog.Info("relais web : connexion fermée sans réponse, lecture recommencée une fois")
	return t.t.RoundTrip(r)
}

// corpsActif note l'activité de l'utilisateur pendant un long envoi.
type corpsActif struct {
	io.ReadCloser
	a *activiteWeb
}

func (c corpsActif) Read(b []byte) (int, error) {
	n, err := c.ReadCloser.Read(b)
	if n > 0 {
		c.a.vu.Store(time.Now().Unix())
	}
	return n, err
}
