package portal

// Ouverture de la console web HTTPS (lot 5). Deux étapes, sur deux origines distinctes :
//
//   - /console est servi sur l'HÔTE PRINCIPAL du portail, avec la session de l'administrateur. Il
//     vérifie le droit (connect, édition), le type de la cible et la plage horaire de l'autorisation,
//     demande le motif et le code TOTP si elle les exige, puis obtient de la passerelle un PASSAGE à usage
//     unique et de très courte vie, et mène le navigateur au sous-domaine dédié de la console.
//   - /web/_ouvrir est servi sur l'HÔTE CONSOLE (sous-domaine dédié). Il fait échanger le passage, une seule
//     fois, contre le jeton de la console, et pose son cookie SUR CETTE ORIGINE (host-only), puis mène à la
//     page d'accueil de l'équipement.
//
// Passage et jeton sont créés, scellés et contrôlés par la passerelle (internal/gateway/preuve.go) : le
// portail ne fait que les transporter.
//
// Pourquoi deux étapes : le cookie de session web doit être posé sur l'origine de la console, pas sur
// celle du portail. Le portail ne peut pas poser un cookie pour une autre origine. Le passage, très
// bref et à usage unique, transporte donc l'autorisation déjà vérifiée d'une origine à l'autre, sans
// jamais exposer le jeton de session web dans une URL.

import (
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/vigilium-project/vigilium/internal/access"
	"github.com/vigilium-project/vigilium/internal/gateway"
)

// cheminOuverture est le seul chemin que le bastion se réserve sur l'hôte des consoles. Tous les autres
// appartiennent à l'équipement.
const cheminOuverture = "/web/_ouvrir"

// console (hôte principal) affiche la page d'ouverture d'une console web, avec le motif et le code si
// l'autorisation les exige. Elle ne crée rien : une console ne s'ouvre que par un envoi (consolePost), jamais
// en suivant un lien. Droit « connect » (édition) exigé par la route.
func (p *Portal) console(c *req) error {
	r, err := c.queried()
	if err != nil {
		return err
	}
	g, err := c.consolePermise(r)
	if err != nil {
		return err
	}
	texte := "Prête à ouvrir."
	if g.NeedReason || g.NeedMFA {
		texte = "Conditions demandées par l'autorisation."
	}
	fr, err := c.frais()
	if err != nil {
		return err
	}
	return c.render("console", "access", "Console web", texte, map[string]any{"R": r, "Frais": fr})
}

// consolePost reçoit le motif et le code TOTP. Les deux suivent le passage jusqu'à la passerelle, qui
// refuse toute console à laquelle il manque ce que l'autorisation exige (webControle).
func (p *Portal) consolePost(c *req) error {
	r, err := c.mineOne(c.num("grant"), c.num("machine"))
	if err != nil {
		return err
	}
	if _, err := c.consolePermise(r); err != nil {
		return err
	}
	jeton, refus, err := c.ouvrirAcces(true)
	if err != nil {
		return err
	}
	if refus != "" {
		return bad(refus)
	}
	hote, _ := c.p.adresseConsole(c.ctx(), r["machine_id"].(int64))
	u := (&url.URL{Scheme: "https", Host: hote, Path: cheminOuverture, RawQuery: url.Values{"t": {jeton}}.Encode()}).String()
	// Pas de redirection ici : la CSP (form-action 'self') interdit qu'un formulaire mène à une autre
	// origine. La page suivante ouvre elle-même la console, sans assouplir la CSP.
	c.w.Header().Set("Refresh", "0; url="+u)
	return c.render("consoleprete", "access", "Console web", "Ouverture en cours.", map[string]any{"R": r, "URL": u})
}

// consoleFermer ferme une console de la personne elle-même : elle libère une place sans attendre l'inactivité.
func (p *Portal) consoleFermer(c *req) error {
	id := c.num("id")
	if err := c.change("session.web.fermeture_demandee", fmt.Sprintf("n° %d", id), func(tx *sql.Tx) error {
		res, err := tx.ExecContext(c.ctx(), `UPDATE vnc_sessions SET kill=? WHERE id=? AND web=1 AND ended IS NULL AND kill=0 AND user_name=?`, gateway.CoupureSoi, id, c.s.Name)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return bad("Cette console est déjà fermée.")
		}
		return nil
	}); err != nil {
		return err
	}
	return c.done("Fermeture demandée, effective en quelques secondes.", "/access")
}

// consolePermise vérifie le droit, la plage horaire et le type de la cible. La passerelle refait ces
// contrôles à chaque requête : ceux-ci servent à dire clairement ce qui bloque.
func (c *req) consolePermise(r row) (*access.Grant, error) {
	if net.ParseIP(strings.Trim(c.p.host, "[]")) != nil {
		return nil, bad("Les consoles web demandent que le bastion ait un nom, et il est installé avec une adresse IP. Sur le serveur : sudo bash /opt/bastion/changer-nom.sh")
	}
	g, err := access.Check(c.ctx(), c.p.db, c.s.UserID, r["grant_id"].(int64), r["machine_id"].(int64), time.Now())
	switch {
	case errors.Is(err, access.ErrHours):
		return nil, bad("Accès refusé : hors plage horaire.")
	case errors.Is(err, access.ErrDenied):
		return nil, errForbidden
	case err != nil:
		return nil, err
	case r["kind"].(string) != "web":
		return nil, bad("Cette cible n'est pas une cible Web.")
	}
	return g, nil
}

// ouvrirConsole (hôte console) consomme le passage et ouvre la session web. Ce point n'est PAS gardé
// par les permissions : il n'est atteignable que sur l'hôte console et
// n'accorde rien de plus que ce que la passerelle a déjà vérifié, via le passage à usage unique qu'elle
// échange elle-même contre le jeton de la console. Elle revérifie ensuite tout à chaque requête.
func (p *Portal) ouvrirConsole(w http.ResponseWriter, r *http.Request) {
	refus := func(code int, text string) { http.Error(w, text, code) }
	if r.Method != http.MethodGet {
		refus(http.StatusMethodNotAllowed, "méthode refusée")
		return
	}
	if d := r.Header.Get("Sec-Fetch-Dest"); d != "" && d != "document" {
		refus(http.StatusForbidden, "une console s'ouvre dans son propre onglet")
		return
	}
	// Du portail à la console, la navigation reste dans le même site. Un lien d'ouverture posé sur un autre
	// site ferait entrer quelqu'un dans la console d'un autre. (Un bastion sans domaine, « https://bastion »,
	// n'a pas de site commun avec ses consoles : ce contrôle ne peut pas s'y appliquer.)
	if r.Header.Get("Sec-Fetch-Site") == "cross-site" && strings.Contains(p.host, ".") {
		refus(http.StatusForbidden, "une console s'ouvre depuis le portail")
		return
	}
	t := r.URL.Query().Get("t")
	if t == "" {
		refus(http.StatusBadRequest, "lien d'ouverture invalide")
		return
	}
	c := &req{p: p, w: w, r: r, ip: clientIP(r)}
	code, out, err := c.call("/console/ouvrir", map[string]any{"Passage": t, "Hote": r.Host})
	if err != nil {
		slog.Error("ouverture console", "err", err)
		refus(http.StatusBadGateway, "ouverture impossible : la passerelle ne répond pas")
		return
	}
	tok, _ := out["jeton"].(string)
	if code != http.StatusOK || tok == "" {
		refus(http.StatusForbidden, texteRefus(code, out, "accès refusé"))
		return
	}
	// Ce que la console précédente a laissé à cette adresse dans le navigateur (cookies lisibles, stockage
	// local, cache) est effacé : sur l'adresse commune, il viendrait d'un autre équipement. Une console
	// ouverte à une autre adresse garde tout. « cookies » n'est pas demandé : il viserait tout le site,
	// portail et autres consoles compris.
	w.Header().Set("Clear-Site-Data", `"cache", "storage"`)
	w.Header().Set("Cache-Control", "no-store")
	for _, k := range r.Cookies() {
		if k.Name != gateway.WebCookie {
			http.SetCookie(w, &http.Cookie{Name: k.Name, Path: "/", Secure: true, MaxAge: -1})
		}
	}
	// Cookie host-only (aucun Domain) sur l'origine de la console, non lisible par JavaScript
	// (HttpOnly) et jamais envoyé en cross-site (SameSite=Strict).
	http.SetCookie(w, &http.Cookie{
		Name:     gateway.WebCookie,
		Value:    tok,
		Path:     "/",
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
	pageOuverture(w)
}
