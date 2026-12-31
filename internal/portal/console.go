package portal

// Ouverture de la console web HTTPS (lot 5). Deux étapes, sur deux origines distinctes :
//
//   - /console est servi sur l'HÔTE PRINCIPAL du portail, avec la session de l'administrateur. Il
//     vérifie le droit (connect, édition), le type de la cible et la plage horaire de l'autorisation,
//     demande le motif et le code TOTP si elle les exige, puis crée un PASSAGE à usage unique et de très courte vie (table web_handoff) et redirige le
//     navigateur vers le sous-domaine dédié de la console.
//   - /web/_ouvrir est servi sur l'HÔTE CONSOLE (sous-domaine dédié). Il consomme le passage (DELETE
//     RETURNING, une seule fois), crée le jeton de session web réutilisable (web_tokens) et pose son
//     cookie SUR CETTE ORIGINE (host-only), puis mène à la page d'accueil de l'équipement.
//
// Pourquoi deux étapes : le cookie de session web doit être posé sur l'origine de la console, pas sur
// celle du portail. Le portail ne peut pas poser un cookie pour une autre origine. Le passage, très
// bref et à usage unique, transporte donc l'autorisation déjà vérifiée d'une origine à l'autre, sans
// jamais exposer le jeton de session web dans une URL.

import (
	"database/sql"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/vigilium-project/vigilium/internal/access"
	"github.com/vigilium-project/vigilium/internal/auth"
	"github.com/vigilium-project/vigilium/internal/gateway"
)

// handoffLife borne la durée de vie du passage : le temps d'une redirection de navigateur, pas plus.
const handoffLife = 30 * time.Second

// cheminOuverture est le seul chemin que le bastion se réserve sur l'hôte des consoles. Tous les autres
// appartiennent à l'équipement.
const cheminOuverture = "/web/_ouvrir"

// console (hôte principal) ouvre la console web d'une cible autorisée. Si l'autorisation exige un motif
// ou un nouveau code TOTP, la page les demande d'abord ; sinon elle redirige aussitôt. Droit
// « connect » (édition) exigé par la route.
func (p *Portal) console(c *req) error {
	r, err := c.queried()
	if err != nil {
		return err
	}
	g, err := c.consolePermise(r)
	if err != nil {
		return err
	}
	if g.NeedReason || g.NeedMFA {
		fr, err := c.frais()
		if err != nil {
			return err
		}
		return c.render("console", "access", "Console web", "Conditions demandées par l'autorisation.", map[string]any{"R": r, "Frais": fr})
	}
	u, err := c.passage(r, "", false)
	if err != nil {
		return err
	}
	http.Redirect(c.w, c.r, u, http.StatusSeeOther)
	return nil
}

// consolePost reçoit le motif et le code TOTP. Les deux suivent le passage jusqu'à la passerelle, qui
// refuse toute console à laquelle il manque ce que l'autorisation exige (webControle).
func (p *Portal) consolePost(c *req) error {
	r, err := c.mineOne(c.num("grant"), c.num("machine"))
	if err != nil {
		return err
	}
	g, err := c.consolePermise(r)
	if err != nil {
		return err
	}
	reason := c.f("reason")
	if len(reason) > 300 {
		return bad("Le motif est trop long.")
	}
	if g.NeedReason && reason == "" {
		return bad("Indiquez un motif.")
	}
	if g.NeedMFA {
		if refus, err := c.totpFrais("Code TOTP refusé. Attendez le code suivant et réessayez."); err != nil {
			return err
		} else if refus != "" {
			return bad(refus)
		}
	}
	u, err := c.passage(r, reason, g.NeedMFA)
	if err != nil {
		return err
	}
	// Pas de redirection ici : la CSP (form-action 'self') interdit qu'un formulaire mène à une autre
	// origine. La page suivante ouvre elle-même la console, sans assouplir la CSP.
	c.w.Header().Set("Refresh", "0; url="+u)
	return c.render("consoleprete", "access", "Console web", "Ouverture en cours.", map[string]any{"R": r, "URL": u})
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

// passage crée le passage à usage unique et rend l'adresse d'ouverture sur l'hôte console.
func (c *req) passage(r row, reason string, mfa bool) (string, error) {
	t := auth.Token()
	if _, err := c.p.db.ExecContext(c.ctx(), `INSERT INTO web_handoff(hash,web_hash,machine_id,grant_id,expires,reason,mfa) VALUES(?,?,?,?,?,?,?)`,
		auth.Hash(t), c.s.Hash, r["machine_id"], r["grant_id"], time.Now().Add(handoffLife).Unix(), reason, mfa); err != nil {
		return "", err
	}
	hote, _ := c.p.adresseConsole(c.ctx(), r["machine_id"].(int64))
	u := url.URL{Scheme: "https", Host: hote, Path: cheminOuverture, RawQuery: url.Values{"t": {t}}.Encode()}
	return u.String(), nil
}

// ouvrirConsole (hôte console) consomme le passage et ouvre la session web. Ce point n'est PAS gardé
// par les permissions : il n'est atteignable que sur l'hôte console et
// n'accorde rien de plus que ce que /console a déjà vérifié, via le passage à usage unique. La
// liveness de la session du portail est revérifiée à chaque requête de la console par la passerelle
// (webAutoriser) ; ici on ne fait que transformer le passage en jeton de session web.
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
	t := r.URL.Query().Get("t")
	if t == "" {
		refus(http.StatusBadRequest, "lien d'ouverture invalide")
		return
	}
	var webHash, reason string
	var machine, grant, expires int64
	var mfa bool
	// DELETE ... RETURNING : le passage est consommé en une seule fois, même si l'ouverture échoue
	// ensuite. Un lien rejoué ne trouve plus rien (ErrNoRows).
	err := p.db.QueryRowContext(r.Context(),
		`DELETE FROM web_handoff WHERE hash=? RETURNING web_hash,machine_id,grant_id,expires,reason,mfa`,
		auth.Hash(t)).Scan(&webHash, &machine, &grant, &expires, &reason, &mfa)
	if errors.Is(err, sql.ErrNoRows) {
		refus(http.StatusForbidden, "lien d'ouverture inconnu ou déjà utilisé")
		return
	}
	if err != nil {
		slog.Error("ouverture console", "err", err)
		refus(http.StatusInternalServerError, "erreur interne")
		return
	}
	if time.Now().Unix() > expires {
		refus(http.StatusForbidden, "lien d'ouverture expiré")
		return
	}
	// L'adresse d'un équipement ne sert qu'à lui. La passerelle le revérifie à chaque requête.
	cible, ok := gateway.HoteConsole(r.Host)
	if !ok || (cible != 0 && cible != machine) {
		refus(http.StatusForbidden, "cette adresse est celle d'un autre équipement")
		return
	}
	// La session web vit au plus aussi longtemps que la durée maximale de l'autorisation. La
	// passerelle revérifie de toute façon tout à chaque requête (liveness, droit, plage horaire).
	var maxMin int64
	if err := p.db.QueryRowContext(r.Context(), `SELECT max_min FROM grants WHERE id=?`, grant).Scan(&maxMin); err != nil {
		slog.Error("ouverture console", "err", err)
		refus(http.StatusInternalServerError, "erreur interne")
		return
	}
	now := time.Now()
	tok := gateway.PrefixeJeton(cible) + auth.Token()
	if _, err := p.db.ExecContext(r.Context(),
		`INSERT INTO web_tokens(hash,web_hash,machine_id,grant_id,started,expires,kill,reason,mfa) VALUES(?,?,?,?,?,?,0,?,?)`,
		auth.Hash(tok), webHash, machine, grant, now.Unix(), now.Add(time.Duration(maxMin)*time.Minute).Unix(), reason, mfa); err != nil {
		slog.Error("ouverture console", "err", err)
		refus(http.StatusInternalServerError, "erreur interne")
		return
	}
	// Ce que la console précédente a laissé à cette adresse dans le navigateur (cookies lisibles, stockage
	// local, cache) est effacé : sur l'adresse commune, il viendrait d'un autre équipement. Une console
	// ouverte à une autre adresse garde tout. « cookies » n'est pas demandé : il viserait tout le site,
	// portail et autres consoles compris.
	w.Header().Set("Clear-Site-Data", `"cache", "storage"`)
	w.Header().Set("Cache-Control", "no-store")
	for _, c := range r.Cookies() {
		if c.Name != gateway.WebCookie {
			http.SetCookie(w, &http.Cookie{Name: c.Name, Path: "/", Secure: true, MaxAge: -1})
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
