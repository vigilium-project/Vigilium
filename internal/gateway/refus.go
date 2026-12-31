package gateway

// Refus d'ouverture au journal. La décision est déjà prise quand on arrive ici : rien de ce fichier ne
// l'accorde ni ne la change.

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/vigilium-project/vigilium/internal/access"
	"github.com/vigilium-project/vigilium/internal/audit"
	"github.com/vigilium-project/vigilium/internal/auth"
)

const (
	periodeRefus = time.Minute
	// maxRefus borne les lignes d'une même personne par période : essayer un à un tous les équipements ne
	// doit pas remplir le journal.
	maxRefus = 20
)

// refusANoter dit si ce refus mérite une ligne : une par période pour une même personne, un même équipement
// et une même cause. trop signale que la personne a atteint maxRefus : une seule ligne le dit.
func (g *Gateway) refusANoter(personne int64, cle string, now time.Time) (noter, trop bool) {
	g.refusMu.Lock()
	defer g.refusMu.Unlock()
	for p, vus := range g.refus {
		for k, t := range vus {
			if now.Sub(t) >= periodeRefus {
				delete(vus, k)
			}
		}
		if len(vus) == 0 {
			delete(g.refus, p)
		}
	}
	vus := g.refus[personne]
	if _, deja := vus[cle]; deja {
		return false, false
	}
	if len(vus) >= maxRefus {
		cle, trop = "", true
		if _, deja := vus[cle]; deja {
			return false, true
		}
	}
	if vus == nil {
		vus = map[string]time.Time{}
		if g.refus == nil {
			g.refus = map[int64]map[string]time.Time{}
		}
		g.refus[personne] = vus
	}
	vus[cle] = now
	return true, trop
}

// noterRefus inscrit au journal un accès refusé à une personne identifiée. Un journal indisponible ne
// transforme pas le refus en accord : il est signalé, et la réponse reste un refus.
func (g *Gateway) noterRefus(ctx context.Context, s *auth.Session, ip string, machine int64, cause string) {
	var nom string
	if err := g.DB.QueryRowContext(ctx, `SELECT name FROM machines WHERE id=?`, machine).Scan(&nom); err != nil {
		machine, nom = 0, "équipement inconnu" // une seule clé : les numéros inventés ne font pas autant de lignes
	}
	noter, trop := g.refusANoter(s.UserID, strconv.FormatInt(machine, 10)+"|"+cause, time.Now())
	if !noter {
		return
	}
	detail := nom + " : " + cause
	if trop {
		detail = "nombreux refus en une minute, les suivants ne sont pas détaillés"
	}
	if err := audit.Log(ctx, g.DB, s.Name, ip, "acces.refuse", detail); err != nil {
		slog.Error("journal", "err", err)
	}
}

// causeDroits nomme un refus d'access.Check, ou "" si l'erreur n'en est pas un.
func causeDroits(err error) string {
	switch {
	case errors.Is(err, access.ErrHours):
		return "hors plage horaire"
	case errors.Is(err, access.ErrDenied):
		return "accès non autorisé"
	}
	return ""
}

// reponseVue retient le code de la réponse, pour savoir pourquoi un facteur frais a été refusé.
type reponseVue struct {
	http.ResponseWriter
	code int
}

func (v *reponseVue) WriteHeader(code int) {
	v.code = code
	v.ResponseWriter.WriteHeader(code)
}

// facteurAcces est facteurFrais pour un accès, avec le refus inscrit au journal.
func (g *Gateway) facteurAcces(w http.ResponseWriter, r *http.Request, s *auth.Session, machine int64, cadre, code, facteur string) bool {
	v := &reponseVue{ResponseWriter: w}
	if g.facteurFrais(v, r, s.UserID, code, facteur) {
		return true
	}
	cause := map[int]string{
		http.StatusUnauthorized:    "code refusé",
		http.StatusTooManyRequests: "trop d'essais de code",
		http.StatusForbidden:       "aucun facteur utilisable sur ce compte",
	}[v.code]
	if cause != "" { // sinon une panne : ce n'est pas un refus
		g.noterRefus(r.Context(), s, clientIP(r), machine, cadre+cause)
	}
	return false
}
