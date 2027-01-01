package portal

import (
	"fmt"
	"net/http"
	"time"
)

// Revue des habilitations : à un pas trimestriel, un administrateur confirme que les autorisations en
// cours restent justifiées. La confirmation inscrit une ligne d'audit « habilitations.revue », protégée
// par la chaîne de hachage : c'est la preuve. La date de la dernière revue se lit par correspondance
// exacte sur cet événement (pas d'analyse du détail), et l'écran signale quand elle est à refaire.
const revueTrimestre = 91 * 24 * time.Hour

func (p *Portal) revuePage(c *req) error {
	l, err := c.rows(grantSQL + ` ORDER BY g.name`)
	if err != nil {
		return err
	}
	m, err := c.one(`SELECT coalesce(max(ts),0) AS ts,` +
		`coalesce((SELECT actor FROM audit WHERE event='habilitations.revue' ORDER BY id DESC LIMIT 1),'') AS qui ` +
		`FROM audit WHERE event='habilitations.revue'`)
	if err != nil {
		return err
	}
	ts := m["ts"].(int64)
	d := map[string]any{"Rows": l, "N": len(l), "Jamais": ts == 0, "Arefaire": true}
	if ts > 0 {
		d["Derniere"] = time.Unix(ts, 0).Format("02/01/2006 à 15:04")
		d["Qui"] = m["qui"]
		d["Arefaire"] = time.Since(time.Unix(ts, 0)) > revueTrimestre
	}
	return c.render("revue", "revue", "Revue des habilitations",
		"Revue trimestrielle des autorisations en cours, tracée au journal.", d)
}

// revueMarquer inscrit la revue au journal. Aucune autre écriture : la ligne d'audit est la preuve.
func (p *Portal) revueMarquer(c *req) error {
	n, err := c.one(`SELECT count(*) AS n FROM grants`)
	if err != nil {
		return err
	}
	if err := c.audit("habilitations.revue", fmt.Sprintf("%d habilitations en cours revues", n["n"])); err != nil {
		return err
	}
	c.say(fmt.Sprintf("Revue des %d habilitations enregistrée au journal.", n["n"]), false)
	http.Redirect(c.w, c.r, "/revue", http.StatusSeeOther)
	return nil
}
