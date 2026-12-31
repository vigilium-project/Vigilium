package portal

// Adresse à laquelle s'ouvre une console web : une par équipement quand le certificat et le DNS le
// permettent, sinon l'adresse commune, comme avant. Une installation existante continue donc de marcher.

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/vigilium-project/vigilium/internal/gateway"
)

const (
	dnsDelai = 2 * time.Second // au plus, à l'ouverture d'une console
	dnsGarde = time.Minute     // durée pendant laquelle une réponse est gardée
)

type nomConnu struct {
	ok    bool
	jusqu time.Time
}

// adresseConsole rend le nom d'hôte de la console d'une cible. pourquoi est vide quand elle a sa propre
// adresse, et dit sinon ce qui manque.
func (p *Portal) adresseConsole(ctx context.Context, cible int64) (hote, pourquoi string) {
	nom := fmt.Sprintf("c%d.%s", cible, p.consoleHost)
	switch {
	case p.CertCouvre == nil || !p.CertCouvre(nom):
		return p.consoleHost, "le certificat du portail ne couvre pas *." + p.consoleHost
	case !p.nomConnu(ctx, nom):
		return p.consoleHost, "le serveur ne trouve pas *." + p.consoleHost + " dans le DNS, ou à une autre adresse que " + p.consoleHost
	}
	return nom, ""
}

// etatAdresses dit à un administrateur si chaque équipement a sa propre adresse, d'après une cible web
// existante, ou un numéro quelconque s'il n'y en a pas encore.
func (c *req) etatAdresses() (string, error) {
	m, err := c.one(`SELECT coalesce(min(id),1) AS id FROM machines WHERE kind='web'`)
	if err != nil {
		return "", err
	}
	_, pourquoi := c.p.adresseConsole(c.ctx(), m["id"].(int64))
	return pourquoi, nil
}

// nomConnu dit si un nom se résout depuis le serveur, vers la même adresse que l'adresse commune.
func (p *Portal) nomConnu(ctx context.Context, nom string) bool {
	if strings.HasSuffix(nom, ".localhost") {
		return true // RFC 6761 : toujours la machine locale, sans DNS
	}
	p.mu.Lock()
	n, vu := p.noms[nom]
	p.mu.Unlock()
	if vu && time.Now().Before(n.jusqu) {
		return n.ok
	}
	ctx, cancel := context.WithTimeout(ctx, dnsDelai)
	defer cancel()
	ips, err := p.resoudre(ctx, nom)
	ok := err == nil && len(ips) > 0
	if ok {
		if communes, err := p.resoudre(ctx, p.consoleHost); err == nil {
			ok = slices.ContainsFunc(ips, func(ip string) bool { return slices.Contains(communes, ip) })
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.noms == nil || len(p.noms) > 1000 {
		p.noms = map[string]nomConnu{}
	}
	p.noms[nom] = nomConnu{ok, time.Now().Add(dnsGarde)}
	return ok
}

// hoteConsole dit si un nom d'hôte (sans port) est celui des consoles de CE portail.
func (p *Portal) hoteConsole(hote string) bool {
	hote = strings.ToLower(hote)
	if hote == p.consoleHost {
		return true
	}
	cible, ok := gateway.HoteConsole(hote)
	return ok && cible != 0 && strings.HasSuffix(hote, "."+p.consoleHost)
}

func resoudreSysteme(ctx context.Context, nom string) ([]string, error) {
	return net.DefaultResolver.LookupHost(ctx, nom)
}

// pageOuverture mène à l'accueil de l'équipement. Une page, et non une redirection : partie du portail,
// une suite de redirections serait annoncée par le navigateur comme venant d'un autre site, et la
// passerelle la refuserait.
func pageOuverture(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", "default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Refresh", "0; url=/")
	fmt.Fprint(w, `<!doctype html><html lang="fr"><meta charset="utf-8"><title>Console web</title><p>La console s'ouvre. Si rien ne se passe, <a href="/">ouvrir la console</a>.</p></html>`)
}
