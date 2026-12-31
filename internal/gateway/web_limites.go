package gateway

// Plafonds des consoles web, comptés à part des sessions VNC et SSH : une console très bavarde ou une
// personne qui en ouvre trop ne prend rien aux autres. Deux familles :
//
//   - consoles ouvertes, par personne et au total (consolesPleines), jugées à l'ouverture ;
//   - requêtes en même temps, par console et au total (placeWeb), dont les connexions continues.
//
// Un navigateur demande souvent plus de fichiers à la fois que le plafond d'une console : une requête en
// trop attend son tour au lieu d'échouer. Elle n'est refusée qu'après Attente, ou si trop d'autres
// attendent déjà. Une connexion continue (écran, terminal) dure : elle n'attend pas, elle est refusée.
// Rien de ce qui est en cours n'est coupé par un plafond.

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/vigilium-project/vigilium/internal/audit"
)

// LimitesWeb règle les plafonds des consoles web. Une valeur nulle ou négative prend celle par défaut.
type LimitesWeb struct {
	ParPersonne int           // consoles ouvertes par personne
	Consoles    int           // consoles ouvertes au total
	Requetes    int           // requêtes en même temps par console, connexions continues comprises
	Continues   int           // connexions continues par console
	Total       int           // requêtes en même temps, toutes consoles confondues
	Reponse     time.Duration // attente des en-têtes de réponse de l'équipement
	Attente     time.Duration // attente d'une place avant refus
}

func (l LimitesWeb) effectives() LimitesWeb {
	d := func(v *int, def int) {
		if *v <= 0 {
			*v = def
		}
	}
	d(&l.ParPersonne, 5)
	d(&l.Consoles, 50)
	d(&l.Requetes, 20)
	d(&l.Continues, 4)
	d(&l.Total, 200)
	if l.Reponse <= 0 {
		l.Reponse = 30 * time.Second
	}
	if l.Attente <= 0 {
		l.Attente = 10 * time.Second
	}
	return l
}

const (
	// maxFileWeb borne ce qui est en cours ou attend pour une console : un navigateur ouvre au plus 250 flux
	// HTTP/2 par connexion.
	maxFileWeb = 250
	// Un dépassement est inscrit au journal une fois par période et par console, pas à chaque requête.
	periodePlein = time.Minute
)

// pleinWeb est un plafond atteint, avec le message à montrer.
type pleinWeb struct {
	code  int
	texte string
}

func (p pleinWeb) Error() string { return p.texte }

type lignes interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

// consolesPleines rend un pleinWeb si la personne, ou le bastion, a déjà toutes ses consoles ouvertes.
func (g *Gateway) consolesPleines(ctx context.Context, q lignes, personne string) error {
	l := g.LimitesWeb.effectives()
	var siennes, total int
	if err := q.QueryRowContext(ctx, `SELECT count(*),count(*) FILTER (WHERE user_name=?) FROM vnc_sessions WHERE web=1 AND ended IS NULL`, personne).
		Scan(&total, &siennes); err != nil {
		return err
	}
	switch {
	case siennes >= l.ParPersonne:
		return pleinWeb{http.StatusTooManyRequests, fmt.Sprintf("Vous avez déjà %d consoles web ouvertes, le maximum. Fermez-en une dans « Mes accès », puis réessayez.", siennes)}
	case total >= l.Consoles:
		return pleinWeb{http.StatusServiceUnavailable, "Le bastion a atteint son nombre maximal de consoles web ouvertes. Réessayez dans quelques minutes."}
	}
	return nil
}

// fileWeb compte ce qui passe et ce qui attend pour une console.
type fileWeb struct {
	places              chan struct{}
	continues, inscrits int
}

// placeWeb réserve de quoi relayer une requête de cette console. liberer est à appeler à la fin.
func (g *Gateway) placeWeb(ctx context.Context, console string, continu bool) (liberer func(), err error) {
	l := g.LimitesWeb.effectives()
	g.filesMu.Lock()
	if g.files == nil {
		g.files, g.placesWeb = map[string]*fileWeb{}, make(chan struct{}, l.Total)
	}
	f := g.files[console]
	if f == nil {
		f = &fileWeb{places: make(chan struct{}, l.Requetes)}
		g.files[console] = f
	}
	if (continu && f.continues >= l.Continues) || f.inscrits >= maxFileWeb {
		g.filesMu.Unlock()
		if continu {
			return nil, pleinWeb{http.StatusTooManyRequests, fmt.Sprintf("Trop de connexions continues dans cette console (%d au plus) : fermez un écran ou un terminal, puis réessayez.", l.Continues)}
		}
		return nil, pleinWeb{http.StatusTooManyRequests, "Trop de requêtes en même temps dans cette console. Réessayez dans un instant."}
	}
	f.inscrits++
	if continu {
		f.continues++
	}
	total := g.placesWeb
	g.filesMu.Unlock()
	sortir := func() {
		g.filesMu.Lock()
		defer g.filesMu.Unlock()
		if continu {
			f.continues--
		}
		if f.inscrits--; f.inscrits == 0 {
			delete(g.files, console)
		}
	}
	t := time.NewTimer(l.Attente)
	defer t.Stop()
	select {
	case f.places <- struct{}{}:
	case <-ctx.Done():
		sortir()
		return nil, ctx.Err()
	case <-t.C:
		sortir()
		return nil, pleinWeb{http.StatusTooManyRequests, "Cette console a trop de requêtes en cours. Réessayez dans un instant."}
	}
	select {
	case total <- struct{}{}:
	case <-ctx.Done():
		<-f.places
		sortir()
		return nil, ctx.Err()
	case <-t.C:
		<-f.places
		sortir()
		return nil, pleinWeb{http.StatusServiceUnavailable, "Le bastion relaie déjà trop de requêtes de consoles web. Réessayez dans un instant."}
	}
	return func() { <-total; <-f.places; sortir() }, nil
}

// noterPlein inscrit un dépassement au journal, une fois par période pour une même clé.
func (g *Gateway) noterPlein(ctx context.Context, cle, personne, ip, machine string, plein pleinWeb) {
	now := time.Now()
	g.filesMu.Lock()
	for k, t := range g.pleins {
		if now.Sub(t) > periodePlein {
			delete(g.pleins, k)
		}
	}
	_, deja := g.pleins[cle]
	if !deja {
		if g.pleins == nil {
			g.pleins = map[string]time.Time{}
		}
		g.pleins[cle] = now
	}
	g.filesMu.Unlock()
	if deja {
		return
	}
	if err := audit.Log(ctx, g.DB, personne, ip, "session.web.plafond", machine+" : "+plein.texte); err != nil {
		slog.Error("journal", "err", err)
	}
}

// refuserPlein répond au navigateur par le plafond atteint, sans fermer la console.
func (g *Gateway) refuserPlein(w http.ResponseWriter, r *http.Request, p *plan, plein pleinWeb) {
	g.noterPlein(r.Context(), p.web.hash, p.sess.Name, clientIP(r), p.mName, plein)
	w.Header().Set("Retry-After", "10")
	direWeb(w, plein.code, plein.texte)
}
