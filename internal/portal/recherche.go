package portal

// Recherche globale : équipements, utilisateurs et sessions, chaque catégorie avec le droit de sa page.

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/vigilium-project/vigilium/internal/access"
)

const resultatsMax = 5 // par catégorie

func (c *req) peutChercher() bool {
	return c.perms["targets"] >= access.View || c.perms["users"] >= access.View || c.lisSante()
}

type resultats struct {
	Titre, Vide string
	Lignes      []resultat
	Tout        string // page complète de la catégorie
}

type resultat struct{ Nom, Detail, URL string }

// recherche n'interroge une catégorie que si la personne peut ouvrir la page correspondante. instr plutôt
// que LIKE : « % » et « _ » n'ont aucun sens particulier.
func (p *Portal) recherche(c *req) error {
	if !c.peutChercher() {
		return errForbidden
	}
	q := borne(c.r.URL.Query().Get("q"))
	d := map[string]any{"Q": q, "Court": len([]rune(q)) < 2, "Listes": []resultats(nil)}
	if d["Court"] == false {
		var listes []resultats
		chercher := func(permis bool, r resultats, sql string, args ...any) error {
			if !permis {
				return nil
			}
			l, err := c.rows(sql, append(args, resultatsMax)...)
			if err != nil {
				return err
			}
			for _, x := range l {
				r.Lignes = append(r.Lignes, resultat{x["nom"].(string), x["detail"].(string), x["url"].(string)})
			}
			listes = append(listes, r)
			return nil
		}
		if err := chercher(c.perms["targets"] >= access.View, resultats{Titre: "Équipements", Vide: "Aucun équipement.", Tout: "/targets"},
			`SELECT name AS nom,upper(kind)||', '||host AS detail,'/targets/'||id AS url FROM machines WHERE instr(lower(name||' '||host),lower(?))>0 ORDER BY name LIMIT ?`, q); err != nil {
			return err
		}
		if err := chercher(c.perms["users"] >= access.View, resultats{Titre: "Utilisateurs", Vide: "Aucun utilisateur.", Tout: "/users"},
			`SELECT display AS nom,name||CASE WHEN disabled=1 THEN ', désactivé' ELSE '' END AS detail,'/users/'||id AS url FROM users WHERE instr(lower(name||' '||display),lower(?))>0 ORDER BY display LIMIT ?`, q); err != nil {
			return err
		}
		if c.lisSante() {
			r := resultats{Titre: "Sessions", Vide: "Aucune session.", Tout: versAvec("/sessions", nil, "q", q)}
			// Un numéro de session écrit seul mène d'abord à cette session.
			numero, _ := strconv.ParseInt(strings.TrimSpace(strings.TrimPrefix(q, "n°")), 10, 64)
			cond, args := filtreSessions("", q)
			l, err := c.rows(`SELECT id,machine_name,user_name,started,ended FROM vnc_sessions WHERE id=?`, numero)
			if err != nil {
				return err
			}
			suite, err := c.rows(`SELECT id,machine_name,user_name,started,ended FROM vnc_sessions WHERE `+cond+` AND id<>? ORDER BY id DESC LIMIT ?`, append(args, numero, resultatsMax-len(l))...)
			if err != nil {
				return err
			}
			for _, x := range append(l, suite...) {
				etat := ", en cours"
				if x["ended"] != nil {
					etat = ""
				}
				r.Lignes = append(r.Lignes, resultat{fmt.Sprintf("n° %d · %v", x["id"], x["machine_name"]),
					fmt.Sprintf("%v, %s%s", x["user_name"], time.Unix(x["started"].(int64), 0).Format("02/01/2006 15:04"), etat), fmt.Sprintf("/sessions/%d", x["id"])})
			}
			listes = append(listes, r)
		}
		d["Listes"] = listes
	}
	return c.render("recherche", "", "Recherche", "Équipements, utilisateurs et sessions, selon vos droits.", d)
}
