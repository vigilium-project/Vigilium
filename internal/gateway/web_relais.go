package gateway

// Traduction entre le navigateur et l'équipement, dans une console web. Le navigateur parle à
// https://cN.console.<bastion>/, l'équipement se croit joint directement :
//
//   - les cookies de l'équipement restent dans la passerelle (bocal), un bocal par console ouverte. Aucun
//     cookie du navigateur n'est transmis : ni ceux du bastion, ni ceux qu'un autre équipement aurait
//     laissés, les consoles étant du même site et parfois à la même adresse (web_origine.go) ;
//   - les adresses complètes de l'équipement (redirections, Origin, Referer) sont traduites dans les deux
//     sens : sans cela, une connexion ferait quitter le bastion, ou serait refusée par l'équipement.

import (
	"crypto/sha256"
	"fmt"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Un équipement ne doit pas pouvoir remplir la mémoire de la passerelle.
const (
	maxCookies      = 100  // cookies gardés par console, un même nom comptant autant de fois que de chemins
	maxCookie       = 4096 // octets, nom et valeur
	maxCheminCookie = 1024 // octets
)

// bocal garde les cookies d'un équipement le temps d'une console.
type bocal struct {
	jar  http.CookieJar
	mu   sync.Mutex
	noms map[string]bool // nom et chemin des cookies gardés
}

// bocal rend le bocal de la console, créé à la première requête. finirWeb le jette.
func (g *Gateway) bocal(session int64) *bocal {
	g.bocauxMu.Lock()
	defer g.bocauxMu.Unlock()
	b := g.bocaux[session]
	if b == nil {
		jar, _ := cookiejar.New(nil) // ne rend jamais d'erreur
		b = &bocal{jar: jar, noms: map[string]bool{}}
		if g.bocaux == nil {
			g.bocaux = map[int64]*bocal{}
		}
		g.bocaux[session] = b
	}
	return b
}

func (g *Gateway) jeterBocal(session int64) {
	g.bocauxMu.Lock()
	defer g.bocauxMu.Unlock()
	delete(g.bocaux, session)
}

// garder range les cookies d'une réponse. Le navigateur ne reçoit que ceux que la page a le droit de
// lire (sans HttpOnly) : certaines en recopient la valeur dans leurs requêtes. Ils perdent leur domaine,
// qui pourrait viser le portail, et leur durée. Leur chemin est toujours « / », pour que l'ouverture
// d'une autre console sache les effacer (portal.ouvrirConsole).
func (b *bocal) garder(res *http.Response) {
	recus := res.Cookies()
	res.Header.Del("Set-Cookie")
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, c := range recus {
		if strings.EqualFold(c.Name, WebCookie) || strings.EqualFold(c.Name, Cookie) || len(c.Name)+len(c.Value) > maxCookie {
			continue
		}
		chemin := c.Path
		if !strings.HasPrefix(chemin, "/") { // le bocal prend alors le dossier de la page
			chemin = res.Request.URL.Path[:strings.LastIndex(res.Request.URL.Path, "/")+1]
		}
		cle := c.Name + "\x00" + chemin
		if len(chemin) > maxCheminCookie || !b.noms[cle] && len(b.noms) >= maxCookies {
			continue
		}
		b.noms[cle] = true
		c.Domain = ""
		b.jar.SetCookies(res.Request.URL, []*http.Cookie{c})
		if c.HttpOnly {
			continue
		}
		n := &http.Cookie{Name: c.Name, Value: c.Value, Quoted: c.Quoted, Path: "/", Secure: true, SameSite: http.SameSiteStrictMode}
		if c.MaxAge < 0 || (c.MaxAge == 0 && !c.Expires.IsZero() && c.Expires.Before(time.Now())) {
			n.MaxAge = -1 // l'équipement l'efface
		}
		res.Header.Add("Set-Cookie", n.String())
	}
}

// adresseCible est l'adresse de l'équipement telle qu'un navigateur l'écrirait : sans le port habituel.
func adresseCible(scheme, host string, port int) string {
	if (scheme == "http" && port == 80) || (scheme == "https" && port == 443) {
		if strings.Contains(host, ":") {
			return "[" + host + "]"
		}
		return host
	}
	return net.JoinHostPort(host, strconv.Itoa(port))
}

// versCible remplace l'origine de la console par celle de l'équipement, qui sinon refuserait un
// formulaire ou un websocket comme venant d'ailleurs. Toute autre origine est laissée telle quelle : à
// l'équipement de la refuser.
func versCible(h http.Header, console, cible string) {
	if h.Get("Origin") == console {
		h.Set("Origin", cible)
	}
	if suite, ok := strings.CutPrefix(h.Get("Referer"), console+"/"); ok {
		h.Set("Referer", cible+"/"+suite)
	}
}

// renvoi est une redirection hors de l'équipement, dite à la personne au lieu d'être suivie : elle ferait
// quitter le bastion, sans contrôle ni trace.
type renvoi string

func (r renvoi) Error() string { return string(r) }

// versConsole ramène une redirection vers l'équipement à l'adresse de la console. Toute autre redirection
// est arrêtée, avec un message qui dit comment déclarer la cible. Le chemin visé, qui peut porter un
// jeton, n'est jamais montré.
func versConsole(res *http.Response, console string) error {
	loc := res.Header.Get("Location")
	if loc == "" {
		return nil
	}
	ici := res.Request.URL
	u, err := ici.Parse(loc)
	if err == nil && u.Scheme == ici.Scheme && memeAdresse(u, ici) {
		// Adresse complète : un chemin commençant par « // » désignerait sinon un autre serveur.
		u.User = nil
		u.Scheme, u.Host = "https", console
		res.Header.Set("Location", u.String())
		return nil
	}
	if res.StatusCode < 300 || res.StatusCode > 399 {
		res.Header.Del("Location") // simple indication (réponse 201, par exemple) : inutilisable ici
		return nil
	}
	switch {
	case err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || len(u.Host) > 253:
		return renvoi("L'équipement renvoie vers une adresse qui n'est pas une page web.")
	case strings.EqualFold(u.Hostname(), ici.Hostname()) && u.Scheme == "https" && ici.Scheme == "http":
		return renvoi("L'équipement n'accepte que HTTPS : déclarer la cible en HTTPS, port " + portDe(u) + ", puis épingler son certificat.")
	}
	return renvoi("L'équipement renvoie vers une autre adresse, " + u.Scheme + "://" + u.Host + " : déclarer la cible avec cette adresse si c'est bien le même équipement.")
}

func portDe(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	if u.Scheme == "https" {
		return "443"
	}
	return "80"
}

func memeAdresse(a, b *url.URL) bool {
	return strings.EqualFold(a.Hostname(), b.Hostname()) && portDe(a) == portDe(b)
}

// cheminWeb est le chemin demandé à l'équipement. Le portail ajoute « /web » devant (portal.Handler).
func cheminWeb(r *http.Request) string { return strings.TrimPrefix(r.URL.Path, "/web") }

// abreger raccourcit un chemin long pour le journal, qui coupe chaque ligne : sans cela, un chemin allongé
// exprès cacherait sa fin, puis le code de réponse ou l'empreinte du fichier. Le début, la fin et l'empreinte
// du chemin entier restent.
func abreger(chemin string) string {
	const debut, fin = 120, 100
	r := []rune(chemin)
	if len(r) <= debut+fin {
		return chemin
	}
	somme := sha256.Sum256([]byte(chemin))
	return fmt.Sprintf("%s[...]%s (chemin de %d caractères, SHA-256 %x)", string(r[:debut]), string(r[len(r)-fin:]), len(r), somme[:8])
}
