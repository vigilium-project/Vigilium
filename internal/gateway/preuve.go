package gateway

// Ouverture d'un accès et déblocage exceptionnel : c'est la passerelle qui vérifie le droit, le motif et le
// facteur frais, puis qui écrit la ligne correspondante (ticket VNC ou SSH, passage vers une console, jeton
// de console, déblocage). Le portail transmet la saisie de la personne et rien d'autre.
//
// Chaque ligne porte une preuve : un sceau du coffre lié au genre d'action, à la session, à la personne, à
// la cible, à l'autorisation, au motif, à l'échéance et au fait qu'un facteur frais a été présenté. Le
// portail partage la base sans avoir la clé : une ligne qu'il écrirait, recopierait ou modifierait ne vaut
// rien. Un ticket ou un passage déjà consommé, remis en base, est refusé aussi (consommer).
//
// Limite : le portail garde l'écriture des comptes, des rôles et des autorisations. La preuve n'empêche pas
// un portail compromis de changer ces droits.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/vigilium-project/vigilium/internal/access"
	"github.com/vigilium-project/vigilium/internal/audit"
	"github.com/vigilium-project/vigilium/internal/auth"
	"github.com/vigilium-project/vigilium/internal/vault"
)

const (
	ticketVie  = 15 * time.Second // le temps d'ouvrir le websocket
	passageVie = 30 * time.Second // le temps d'une redirection de navigateur
	// DeblocageDuree borne un déblocage exceptionnel hors plage horaire.
	DeblocageDuree = 60 * time.Minute
	maxMotif       = 300 // octets
)

const preuveValeur = "accordé"

func (g *Gateway) sceller(contexte string) []byte {
	return g.Vault.Seal(contexte, []byte(preuveValeur))
}

// prouve dit si le sceau est bien celui de la passerelle pour ce contexte. Sans coffre ou sans sceau : non.
func (g *Gateway) prouve(contexte string, sceau []byte) bool {
	if g.Vault == nil {
		return false
	}
	clair, err := g.Vault.Open(contexte, sceau)
	return err == nil && string(clair) == preuveValeur
}

// acces est ce qu'une preuve d'ouverture atteste.
type acces struct {
	hash, session  string // empreintes du jeton et de la session du portail
	personne       int64  // à qui la session appartient
	machine, grant int64
	motif          string
	facteur        bool // facteur frais présenté
	debut, expire  int64
	hote           string // console : nom d'hôte exact où elle a été ouverte
}

// contexteBref est celui d'un ticket ou d'un passage. Il est lié aussi à ce démarrage de la passerelle : la
// mémoire des jetons consommés ne survit pas à un redémarrage.
func (g *Gateway) contexteBref(genre string, a acces) string {
	g.instanceUne.Do(func() { g.instance = auth.Token() })
	return vault.PreuveContext(genre, g.instance, a.hash, a.session, a.personne, a.machine, a.grant, a.motif, a.facteur, a.expire)
}

func contexteConsole(a acces) string {
	return vault.PreuveContext("console", a.hash, a.session, a.personne, a.machine, a.grant, a.motif, a.facteur, a.debut, a.expire, a.hote)
}

func contexteDeblocage(user, grant, machine int64, motif string, cree, expire int64) string {
	return vault.PreuveContext("deblocage", user, grant, machine, motif, cree, expire)
}

// consommer note qu'un jeton à usage unique a servi et dit si c'est la première fois. La ligne est déjà
// effacée de la base ; cette mémoire couvre le cas où elle y serait remise.
func (g *Gateway) consommer(hash string, expire int64) bool {
	g.consommesMu.Lock()
	defer g.consommesMu.Unlock()
	now := time.Now().Unix()
	for h, e := range g.consommes {
		if e < now {
			delete(g.consommes, h)
		}
	}
	if _, vu := g.consommes[hash]; vu {
		return false
	}
	if g.consommes == nil {
		g.consommes = map[string]int64{}
	}
	g.consommes[hash] = expire
	return true
}

// droits est access.Check, plus la preuve du déblocage : une ligne de déblocage que la passerelle n'a pas
// écrite ne lève pas la plage horaire. À employer partout dans la passerelle à la place d'access.Check.
func (g *Gateway) droits(ctx context.Context, user, grant, machine int64) (*access.Grant, error) {
	now := time.Now()
	d, err := access.Check(ctx, g.DB, user, grant, machine, now)
	if err != nil || !d.BreakGlass {
		return d, err
	}
	rows, err := g.DB.QueryContext(ctx, `SELECT reason,created,expires,preuve FROM breakglass
WHERE user_id=? AND grant_id=? AND machine_id=? AND expires>?`, user, grant, machine, now.Unix())
	if err != nil {
		return d, err
	}
	defer rows.Close()
	for rows.Next() {
		var motif string
		var cree, expire int64
		var sceau []byte
		if err := rows.Scan(&motif, &cree, &expire, &sceau); err != nil {
			return d, err
		}
		if g.prouve(contexteDeblocage(user, grant, machine, motif, cree, expire), sceau) {
			return d, nil
		}
	}
	if err := rows.Err(); err != nil {
		return d, err
	}
	return d, access.ErrHours
}

// refusAcces répond par un message destiné à la personne (409), que le portail affiche tel quel.
func refusAcces(w http.ResponseWriter, texte string) {
	reply(w, http.StatusConflict, map[string]string{"error": texte})
}

// accesOuvrir délivre de quoi ouvrir une session : un ticket pour le VNC et le SSH, un passage vers l'hôte
// des consoles pour le web. Le code n'est consommé qu'une fois tout le reste contrôlé.
func (g *Gateway) accesOuvrir(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	s, err := g.session(r)
	if err != nil {
		g.fail(w, err)
		return
	}
	if s == nil {
		refusAcces(w, "Accès refusé.")
		return
	}
	var in struct {
		Console              bool
		Machine, Grant       int64
		Motif, Code, Facteur string
	}
	if !body(w, r, &in) {
		return
	}
	motif := strings.TrimSpace(in.Motif)
	if len(motif) > maxMotif {
		refusAcces(w, "Le motif est trop long.")
		return
	}
	d, err := g.droits(ctx, s.UserID, in.Grant, in.Machine)
	if cause := causeDroits(err); cause != "" {
		g.noterRefus(ctx, s, clientIP(r), in.Machine, cause)
	}
	switch {
	case errors.Is(err, access.ErrHours):
		refusAcces(w, "Accès refusé : hors plage horaire.")
		return
	case errors.Is(err, access.ErrDenied):
		refusAcces(w, "Accès refusé.")
		return
	case err != nil:
		g.fail(w, err)
		return
	}
	var kind, nom string
	if err := g.DB.QueryRowContext(ctx, `SELECT kind,name FROM machines WHERE id=?`, in.Machine).Scan(&kind, &nom); err != nil {
		g.fail(w, err)
		return
	}
	if (kind == "web") != in.Console {
		refusAcces(w, "Cette cible ne s'ouvre pas de cette façon.")
		return
	}
	if d.NeedReason && motif == "" {
		refusAcces(w, "Indiquez un motif.")
		return
	}
	if in.Console { // dit ici, avant d'user un code ; ouvrirWeb tranche
		if err := g.consolesPleines(ctx, g.DB, s.Name); err != nil {
			var plein pleinWeb
			if !errors.As(err, &plein) {
				g.fail(w, err)
				return
			}
			g.noterPlein(ctx, "ouvrir|"+s.Name, s.Name, clientIP(r), nom, plein)
			refusAcces(w, plein.texte)
			return
		}
	}
	if d.NeedMFA && !g.facteurAcces(w, r, s, in.Machine, "", in.Code, in.Facteur) {
		return
	}
	table, genre, vie := "tickets", "ticket", ticketVie
	if in.Console {
		table, genre, vie = "web_handoff", "passage", passageVie
	}
	jeton := auth.Token()
	a := acces{hash: auth.Hash(jeton), session: s.Hash, personne: s.UserID, machine: in.Machine, grant: in.Grant, motif: motif,
		facteur: d.NeedMFA, expire: time.Now().Add(vie).Unix()}
	if _, err := g.DB.ExecContext(ctx, `INSERT INTO `+table+`(hash,web_hash,machine_id,grant_id,reason,mfa,expires,preuve) VALUES(?,?,?,?,?,?,?,?)`,
		a.hash, a.session, a.machine, a.grant, a.motif, a.facteur, a.expire, g.sceller(g.contexteBref(genre, a))); err != nil {
		g.fail(w, err)
		return
	}
	reply(w, 200, map[string]string{"jeton": jeton})
}

// prendre consomme un ticket ou un passage : effacé de la base en une seule fois, preuve et échéance
// contrôlées, jamais accepté deux fois. ErrDenied pour tout ce qui ne vaut rien.
func (g *Gateway) prendre(ctx context.Context, table, genre, jeton string) (acces, error) {
	a := acces{hash: auth.Hash(jeton)}
	var sceau []byte
	err := g.DB.QueryRowContext(ctx, `DELETE FROM `+table+` WHERE hash=? RETURNING web_hash,machine_id,grant_id,reason,mfa,expires,preuve`, a.hash).
		Scan(&a.session, &a.machine, &a.grant, &a.motif, &a.facteur, &a.expire, &sceau)
	if errors.Is(err, sql.ErrNoRows) {
		return a, access.ErrDenied
	}
	if err != nil {
		return a, err
	}
	// La personne vient de la session, et le sceau dit pour qui l'accès a été accordé : une session changée de
	// main entre les deux ne vaut rien.
	if err := g.DB.QueryRowContext(ctx, `SELECT user_id FROM web_sessions WHERE hash=?`, a.session).Scan(&a.personne); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return a, err
	}
	if !g.prouve(g.contexteBref(genre, a), sceau) {
		slog.Warn("jeton d'accès sans preuve de la passerelle : refusé", "genre", genre, "machine", a.machine)
		return a, access.ErrDenied
	}
	if time.Now().Unix() > a.expire || !g.consommer(a.hash, a.expire) {
		return a, access.ErrDenied
	}
	return a, nil
}

// consoleOuvrir échange un passage contre un jeton de console, à la demande du portail, pour l'hôte où le
// navigateur se présente. La session du portail n'est pas présentée sur cet hôte : c'est celle inscrite
// dans le passage qui doit vivre encore. La suite est revérifiée à chaque requête (webControle).
func (g *Gateway) consoleOuvrir(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var in struct{ Passage, Hote string }
	if !body(w, r, &in) {
		return
	}
	a, err := g.prendre(ctx, "web_handoff", "passage", in.Passage)
	if errors.Is(err, access.ErrDenied) {
		refusAcces(w, "lien d'ouverture inconnu, expiré ou déjà utilisé")
		return
	}
	if err != nil {
		g.fail(w, err)
		return
	}
	cible, ok := HoteConsole(in.Hote)
	if !ok || (cible != 0 && cible != a.machine) {
		refusAcces(w, "cette adresse est celle d'un autre équipement")
		return
	}
	s, err := auth.Lookup(ctx, g.DB, a.session)
	if err != nil {
		g.fail(w, err)
		return
	}
	if s == nil || s.Stage != auth.StageFull || s.UserID != a.personne {
		refusAcces(w, "session du portail terminée")
		return
	}
	d, err := g.droits(ctx, s.UserID, a.grant, a.machine)
	if cause := causeDroits(err); cause != "" {
		g.noterRefus(ctx, s, clientIP(r), a.machine, cause)
		refusAcces(w, "accès refusé")
		return
	}
	if err != nil {
		g.fail(w, err)
		return
	}
	jeton := PrefixeJeton(cible) + auth.Token()
	a.hash, a.hote, a.debut = auth.Hash(jeton), strings.ToLower(in.Hote), time.Now().Unix()
	a.expire = a.debut + int64(d.MaxMin)*60 // au plus la durée maximale de l'autorisation
	if _, err := g.DB.ExecContext(ctx, `INSERT INTO web_tokens(hash,web_hash,machine_id,grant_id,started,expires,kill,reason,mfa,hote,preuve) VALUES(?,?,?,?,?,?,0,?,?,?,?)`,
		a.hash, a.session, a.machine, a.grant, a.debut, a.expire, a.motif, a.facteur, a.hote, g.sceller(contexteConsole(a))); err != nil {
		g.fail(w, err)
		return
	}
	reply(w, 200, map[string]string{"jeton": jeton})
}

// accesDebloquer pose un déblocage exceptionnel hors plage horaire. Il ne lève que la plage, exige un motif
// et un facteur TOUJOURS renouvelé, est borné (DeblocageDuree) et inscrit au journal avant de valoir.
func (g *Gateway) accesDebloquer(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	s, err := g.session(r)
	if err != nil {
		g.fail(w, err)
		return
	}
	if s == nil {
		refusAcces(w, "Accès refusé.")
		return
	}
	var in struct {
		Machine, Grant       int64
		Motif, Code, Facteur string
	}
	if !body(w, r, &in) {
		return
	}
	motif := strings.TrimSpace(in.Motif)
	switch {
	case motif == "":
		refusAcces(w, "Indiquez le motif du déblocage exceptionnel.")
		return
	case len(motif) > maxMotif:
		refusAcces(w, "Le motif est trop long.")
		return
	}
	d, err := access.EligibleBreakGlass(ctx, g.DB, s.UserID, in.Grant, in.Machine)
	if errors.Is(err, access.ErrDenied) {
		g.noterRefus(ctx, s, clientIP(r), in.Machine, "déblocage exceptionnel non autorisé")
		refusAcces(w, "Déblocage refusé : cet accès n'existe pas, n'est plus autorisé, ou n'autorise pas le déblocage exceptionnel.")
		return
	}
	if err != nil {
		g.fail(w, err)
		return
	}
	now := time.Now()
	if access.InHours(d.Hours, now) {
		reply(w, 200, map[string]bool{"inutile": true})
		return
	}
	var cible string
	if err := g.DB.QueryRowContext(ctx, `SELECT name FROM machines WHERE id=?`, in.Machine).Scan(&cible); err != nil {
		g.fail(w, err)
		return
	}
	if !g.facteurAcces(w, r, s, in.Machine, "déblocage exceptionnel, ", in.Code, in.Facteur) {
		return
	}
	cree, expire := now.Unix(), now.Add(DeblocageDuree).Unix()
	if err := audit.Log(ctx, g.DB, s.Name, clientIP(r), "acces.debloque",
		fmt.Sprintf("%s vers %s, %d min, motif : %s", d.Name, cible, int(DeblocageDuree.Minutes()), motif)); err != nil {
		g.fail(w, err)
		return
	}
	if _, err := g.DB.ExecContext(ctx, `INSERT INTO breakglass(user_id,grant_id,machine_id,reason,created,expires,preuve) VALUES(?,?,?,?,?,?,?)`,
		s.UserID, in.Grant, in.Machine, motif, cree, expire,
		g.sceller(contexteDeblocage(s.UserID, in.Grant, in.Machine, motif, cree, expire))); err != nil {
		if e := audit.Log(ctx, g.DB, s.Name, clientIP(r), "acces.debloque.annule", cible); e != nil {
			slog.Error("journal", "err", e)
		}
		g.fail(w, err)
		return
	}
	reply(w, 200, map[string]bool{"ok": true})
}
