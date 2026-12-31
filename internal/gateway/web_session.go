package gateway

// Vie d'une console web. Une console n'a pas de connexion unique comme le VNC ou le SSH : c'est une
// suite de requêtes portées par un jeton. Les mêmes conditions s'y appliquent pourtant (motif, TOTP,
// plage horaire, durée, inactivité, coupure par un administrateur), et toutes sont exigées ici, côté
// passerelle :
//
//   - webControle dit si un jeton vaut encore, et sinon pourquoi. Il sert à chaque requête, pendant
//     une requête qui dure (écran d'équipement en websocket) et au contrôle périodique ;
//   - ouvrirWeb inscrit la console dans vnc_sessions et au journal à la première requête ;
//   - finirWeb la clôt, une seule fois.
//
// Une console web n'est pas filmée : l'écran se dessine dans le navigateur, le bastion ne le voit pas.
// Son enregistrement est le relevé de ses requêtes au journal, obligatoire pour toutes les consoles,
// déblocage exceptionnel compris. Ce qui peut agir sur l'équipement y est inscrit AVANT d'y partir
// (inscrireAction), et une console dont le journal ne répond plus est refusée ou close.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vigilium-project/vigilium/internal/access"
	"github.com/vigilium-project/vigilium/internal/audit"
	"github.com/vigilium-project/vigilium/internal/auth"
)

// finWeb est la raison pour laquelle une console est refusée ou close, montrée à l'utilisateur.
type finWeb string

func (f finWeb) Error() string        { return string(f) }
func (f finWeb) Is(target error) bool { return target == access.ErrDenied }

// jetonWeb est l'état d'un jeton de console lu en base.
type jetonWeb struct {
	hash            string
	session         int64 // ligne de vnc_sessions, 0 tant que rien n'est ouvert
	debut, activite int64
	hote            string // nom d'hôte où elle a été ouverte
}

// CoupureSoi est la valeur de vnc_sessions.kill quand la personne ferme elle-même sa console.
const CoupureSoi = 2

// webControle refait toutes les vérifications d'un jeton de console. Une erreur finWeb signifie que la
// console ne vaut plus ; toute autre erreur est technique. Le plan rendu porte ce qui a pu être lu.
func (g *Gateway) webControle(ctx context.Context, hash string) (*plan, error) {
	p := &plan{web: jetonWeb{hash: hash}}
	var close string
	a := acces{hash: hash}
	var sceau []byte
	var kill int
	var coupe, fermee, active bool
	err := g.DB.QueryRowContext(ctx, `SELECT t.web_hash,t.machine_id,t.grant_id,t.started,t.expires,t.kill,t.reason,t.mfa,t.last_seen,t.session_id,t.hote,t.preuve,
 coalesce(s.kill,0),s.ended IS NOT NULL,coalesce(s.end_reason,''),coalesce(m.enabled,1)
FROM web_tokens t LEFT JOIN vnc_sessions s ON s.id=t.session_id LEFT JOIN machine_web m ON m.machine_id=t.machine_id WHERE t.hash=?`, hash).
		Scan(&a.session, &a.machine, &a.grant, &a.debut, &a.expire, &coupe, &a.motif, &a.facteur, &p.web.activite, &p.web.session, &a.hote, &sceau, &kill, &fermee, &close, &active)
	if errors.Is(err, sql.ErrNoRows) {
		return p, finWeb("session du portail terminée")
	}
	if err != nil {
		return p, err
	}
	p.machine, p.reason, p.web.debut, p.web.hote = a.machine, a.motif, a.debut, a.hote
	// Le cookie du portail n'est pas présenté sur l'origine de la console : on vérifie que la session
	// du portail d'où vient le jeton vit toujours.
	if p.sess, err = auth.Lookup(ctx, g.DB, a.session); err != nil {
		return p, err
	}
	if p.sess != nil {
		a.personne = p.sess.UserID
	}
	now := time.Now()
	switch {
	case fermee:
		return p, finWeb(close)
	case kill == CoupureSoi:
		return p, finWeb("fermée par son utilisateur")
	case coupe || kill != 0:
		return p, finWeb("coupée par un administrateur")
	case p.sess == nil || p.sess.Stage != auth.StageFull:
		return p, finWeb("session du portail terminée")
	case !active:
		return p, finWeb("console désactivée sur cette cible")
	case !g.prouve(contexteConsole(a), sceau):
		return p, finWeb("ouverture non attestée par la passerelle")
	case now.Unix() > a.expire:
		return p, finWeb("durée maximale atteinte")
	}
	if err = g.DB.QueryRowContext(ctx, `SELECT name,host,port,auth,allow_weak,kind,scheme FROM machines WHERE id=?`, p.machine).
		Scan(&p.mName, &p.host, &p.port, &p.mode, &p.weak, &p.kind, &p.scheme); err != nil {
		return p, err
	}
	p.grant, err = g.droits(ctx, p.sess.UserID, a.grant, p.machine)
	switch {
	case errors.Is(err, access.ErrHours):
		return p, finWeb("fin de la plage horaire")
	case errors.Is(err, access.ErrDenied):
		return p, finWeb("droits modifiés")
	case err != nil:
		return p, err
	case p.kind != "web":
		return p, finWeb("la cible n'est pas une console web")
	case p.grant.NeedMFA && !a.facteur:
		return p, finWeb("code TOTP requis")
	case p.grant.NeedReason && strings.TrimSpace(p.reason) == "":
		return p, finWeb("motif requis")
	case now.Sub(time.Unix(p.web.debut, 0)) > time.Duration(p.grant.MaxMin)*time.Minute:
		return p, finWeb("durée maximale atteinte")
	case now.Sub(time.Unix(max(p.web.debut, p.web.activite), 0)) > time.Duration(p.grant.IdleMin)*time.Minute:
		return p, finWeb("inactivité")
	}
	return p, nil
}

// ouvrirWeb inscrit la console dans les sessions et au journal à sa première requête, puis note
// l'activité. Si l'inscription échoue, la console n'a pas lieu.
func (g *Gateway) ouvrirWeb(ctx context.Context, p *plan, ip string) error {
	g.webMu.Lock() // le navigateur lance plusieurs requêtes à la fois : une seule ouvre la session
	defer g.webMu.Unlock()
	tx, err := g.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	now := time.Now().Unix()
	if err := tx.QueryRowContext(ctx, `UPDATE web_tokens SET last_seen=max(last_seen,?) WHERE hash=? RETURNING session_id`, now, p.web.hash).
		Scan(&p.web.session); err != nil {
		return err
	}
	if p.web.session != 0 {
		return tx.Commit()
	}
	if err := g.consolesPleines(ctx, tx, p.sess.Name); err != nil {
		return err
	}
	// Les fonctions VNC (presse-papiers, chat, fichiers...) n'ont pas de sens pour une console web : on
	// ne garde que le droit « Clavier et souris » (access.Input), qui dit lecture seule ou non. Ainsi
	// Sessions et Tableau de bord affichent l'état réel au lieu de toujours « Lecture seule ».
	res, err := tx.ExecContext(ctx, `INSERT INTO vnc_sessions(user_name,machine_name,account_name,grant_name,ip,features,reason,started,web,protocole) VALUES(?,?,?,?,?,?,?,?,1,'web')`,
		p.sess.Name, p.mName, p.account, p.grant.Name, ip, int64(p.grant.Features&access.Input), p.reason, now)
	if err != nil {
		return err
	}
	if p.web.session, err = res.LastInsertId(); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE web_tokens SET session_id=? WHERE hash=?`, p.web.session, p.web.hash); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	cadre := ""
	if p.grant.BreakGlass {
		cadre = ", hors plage par déblocage exceptionnel"
	}
	if err := audit.Log(ctx, g.DB, p.sess.Name, ip, "session.web.ouverte",
		fmt.Sprintf("n° %d, %s, autorisation « %s »%s, motif : %s", p.web.session, p.mName, p.grant.Name, cadre, p.reason)); err != nil {
		g.end(ctx, p.web.session, "journal indisponible")
		return err
	}
	return nil
}

// finirWeb clôt la console dans les sessions et au journal. Sans effet si elle l'est déjà : la requête
// en cours, la suivante et le contrôle périodique peuvent la constater finie en même temps.
func (g *Gateway) finirWeb(ctx context.Context, id int64, raison string) {
	g.jeterBocal(id)
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 6*time.Second)
	defer cancel()
	var name, ip, machine string
	err := g.DB.QueryRowContext(ctx, `UPDATE vnc_sessions SET ended=?,end_reason=? WHERE id=? AND ended IS NULL RETURNING user_name,ip,machine_name`,
		time.Now().Unix(), raison, id).Scan(&name, &ip, &machine)
	if errors.Is(err, sql.ErrNoRows) {
		return
	}
	if err == nil {
		err = audit.Log(ctx, g.DB, name, ip, "session.web.fermee", fmt.Sprintf("n° %d, %s : %s", id, machine, raison))
	}
	if err != nil {
		slog.Error("fin de console web", "id", id, "err", err)
	}
}

// suivreWeb refait les vérifications tant qu'une requête dure, et appelle couper dès que la console ne
// vaut plus, ou que l'adresse jointe sort des réseaux autorisés (plage réduite entre-temps).
func (g *Gateway) suivreWeb(ctx context.Context, p *plan, act *activiteWeb, couper func()) {
	t := time.NewTicker(g.periode())
	defer t.Stop()
	var note int64
	fails := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if n := act.vu.Load(); n > note {
			note = n
			if _, err := g.DB.ExecContext(ctx, `UPDATE web_tokens SET last_seen=max(last_seen,?) WHERE hash=?`, n, p.web.hash); err != nil {
				slog.Warn("activité de console web", "id", p.web.session, "err", err)
			}
		}
		q, err := g.webControle(ctx, p.web.hash)
		if err == nil {
			err = g.adresseEncorePermise(ctx, q, act)
		}
		// Le droit « Clavier et souris » n'est jugé qu'au début d'une requête : une connexion continue
		// ouverte avec ce droit ne doit pas lui survivre.
		if err == nil && q.grant.Features.Has(access.Input) != p.grant.Features.Has(access.Input) {
			err = finWeb("droits modifiés")
		}
		var fin finWeb
		switch {
		case err == nil:
			fails = 0
			continue
		case ctx.Err() != nil:
			return
		case !errors.As(err, &fin):
			slog.Error("contrôle de console web", "id", p.web.session, "err", err)
			if fails++; fails < 3 {
				continue
			}
			fin = "contrôle des droits impossible"
		}
		couper()
		g.finirWeb(ctx, p.web.session, string(fin))
		return
	}
}

// adresseEncorePermise refait le contrôle anti-SSRF sur l'adresse jointe par une requête en cours.
func (g *Gateway) adresseEncorePermise(ctx context.Context, p *plan, act *activiteWeb) error {
	ip := act.adresse.Load()
	if ip == nil {
		return nil // pas encore connectée : dialPort fera le contrôle
	}
	err := g.reseauxWeb(ctx, p, p.grant.AccountID)
	var raison Raison
	if errors.As(err, &raison) || (err == nil && !g.allowedEx(*ip, p, true)) {
		return finWeb("adresse de l'équipement hors de la plage autorisée")
	}
	return err
}

// SurveillerWeb clôt les consoles qui ne valent plus, même si le navigateur ne demande plus rien.
func (g *Gateway) SurveillerWeb(ctx context.Context) {
	t := time.NewTicker(g.periode())
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			g.balayerWeb(ctx)
		}
	}
}

func (g *Gateway) balayerWeb(ctx context.Context) {
	// Un jeton disparaît avec la session du portail, l'autorisation ou la cible : sa console est finie.
	rows, err := g.DB.QueryContext(ctx, `SELECT s.id,coalesce(t.hash,'') FROM vnc_sessions s
LEFT JOIN web_tokens t ON t.session_id=s.id WHERE s.web=1 AND s.ended IS NULL`)
	if err != nil {
		slog.Error("contrôle des consoles web", "err", err)
		return
	}
	ouvertes := map[int64]string{}
	for rows.Next() {
		var id int64
		var hash string
		if err = rows.Scan(&id, &hash); err != nil {
			break
		}
		ouvertes[id] = hash
	}
	rows.Close()
	if err = errors.Join(err, rows.Err()); err != nil {
		slog.Error("contrôle des consoles web", "err", err)
		return
	}
	for id, hash := range ouvertes {
		var fin finWeb
		if _, err := g.webControle(ctx, hash); errors.As(err, &fin) {
			g.finirWeb(ctx, id, string(fin))
		} else if err != nil && ctx.Err() == nil {
			slog.Error("contrôle de console web", "id", id, "err", err)
		}
	}
}

func (g *Gateway) periode() time.Duration {
	if g.Poll > 0 {
		return g.Poll
	}
	return 3 * time.Second
}

// activiteWeb suit ce qui passe sur la connexion d'une requête vers la cible.
type activiteWeb struct {
	vu           atomic.Int64               // instant du dernier envoi vers la cible
	recu, envoye atomic.Int64               // octets
	adresse      atomic.Pointer[netip.Addr] // adresse de l'équipement réellement jointe

	mu    sync.Mutex // protège conns et finie
	conns []net.Conn
	finie bool
}

// suivre note l'adresse jointe et garde la connexion, pour la fermer avec la requête.
func (a *activiteWeb) suivre(c net.Conn) {
	if t, ok := c.RemoteAddr().(*net.TCPAddr); ok {
		ip := t.AddrPort().Addr().Unmap()
		a.adresse.Store(&ip)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.finie { // la requête s'est arrêtée pendant la connexion
		c.Close()
		return
	}
	a.conns = append(a.conns, c)
}

// fermer ferme les connexions de la requête vers l'équipement.
func (a *activiteWeb) fermer() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.finie = true
	for _, c := range a.conns {
		c.Close()
	}
}

// connActive note chaque envoi vers la cible. Sur une connexion longue, c'est la seule trace de ce que
// fait l'utilisateur ; ce que la cible envoie d'elle-même ne compte pas comme activité.
type connActive struct {
	net.Conn
	a *activiteWeb
}

func (c connActive) Write(b []byte) (int, error) {
	c.a.vu.Store(time.Now().Unix())
	n, err := c.Conn.Write(b)
	c.a.envoye.Add(int64(n))
	return n, err
}

func (c connActive) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.a.recu.Add(int64(n))
	return n, err
}

// inscrireAction inscrit une requête qui peut agir sur l'équipement avant de la relayer : envoi de
// données (POST, PUT, DELETE...) ou connexion continue (écran, clavier). Une simple lecture n'est
// inscrite qu'à sa réponse. Une erreur doit empêcher le relais.
func (g *Gateway) inscrireAction(ctx context.Context, p *plan, ip string, r *http.Request) error {
	nature := ""
	switch {
	case r.Header.Get("Upgrade") != "":
		nature = " (connexion continue)"
	case r.Method == http.MethodGet, r.Method == http.MethodHead, r.Method == http.MethodOptions:
		return nil
	}
	return audit.Log(ctx, g.DB, p.sess.Name, ip, "session.web.action",
		fmt.Sprintf("n° %d, %s %s %s%s", p.web.session, p.mName, r.Method, abreger(cheminWeb(r)), nature))
}
