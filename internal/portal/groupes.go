package portal

import (
	"database/sql"
	"fmt"
	"slices"

	"github.com/vigilium-project/vigilium/internal/access"
)

// Fiche d'un groupe : voir ce qu'il contient, y ajouter des éléments existants, en retirer. Chaque geste ne
// touche que les éléments désignés : deux administrateurs qui travaillent en même temps ne s'effacent rien.
//
// Un groupe ouvre des accès. Les règles sont donc celles des fiches « utilisateur » et « équipement » :
// personne ne change ses propres groupes, et sortir un équipement d'un groupe qui porte des conditions demande
// le droit de modifier les autorisations. La passerelle relit les groupes à chaque contrôle (access.Check).

// sorteGroupe décrit l'un des deux types de groupes. Ses textes SQL sont des constantes, jamais une saisie.
type sorteGroupe struct {
	groupes, membres, colonne string // tables du groupe et de ses membres, colonne du membre
	elements, lister          string // table des éléments, et lecture de tous avec leur appartenance (?1 = groupe)
	perm, evenement, sous     string // droit de la page, préfixe au journal, sous-titre
}

var (
	groupePersonnes = sorteGroupe{"ugroups", "ugroup_members", "user_id", "users",
		`SELECT u.id AS id,u.display AS nom,u.name AS detail,u.disabled AS disabled,'' AS kind,
 EXISTS(SELECT 1 FROM ugroup_members x WHERE x.group_id=?1 AND x.user_id=u.id) AS dedans FROM users u ORDER BY u.display COLLATE NOCASE,u.name`,
		"users", "groupe", "Groupe d'utilisateurs"}
	groupeEquipements = sorteGroupe{"mgroups", "mgroup_members", "machine_id", "machines",
		`SELECT m.id AS id,m.name AS nom,m.host||':'||m.port AS detail,0 AS disabled,m.kind AS kind,
 EXISTS(SELECT 1 FROM mgroup_members x WHERE x.group_id=?1 AND x.machine_id=m.id) AS dedans FROM machines m ORDER BY m.name COLLATE NOCASE`,
		"targets", "groupe_cibles", "Groupe d'équipements"}
)

func (k sorteGroupe) page(c *req) error {
	g, err := c.one(`SELECT id,name FROM `+k.groupes+` WHERE id=?`, c.id())
	if err != nil {
		return err
	}
	tous, err := c.rows(k.lister, c.id())
	if err != nil {
		return err
	}
	var dedans, dehors []row
	for _, x := range tous {
		if x["dedans"] == int64(1) {
			dedans = append(dedans, x)
		} else if k.perm != "users" || x["id"] != c.s.UserID {
			dehors = append(dehors, x)
		}
	}
	return c.render("groupe", k.perm, g["name"].(string), k.sous, map[string]any{"Dedans": dedans, "Dehors": dehors, "N": int64(len(dedans)),
		"Personnes": k.perm == "users", "Liste": "/" + k.perm, "Edit": c.perms[k.perm] >= access.Edit, "Moi": c.s.UserID})
}

func (k sorteGroupe) post(c *req) error {
	g, err := c.one(`SELECT name FROM `+k.groupes+` WHERE id=?`, c.id())
	if err != nil {
		return err
	}
	presents, err := c.rows(`SELECT `+k.colonne+` AS id FROM `+k.membres+` WHERE group_id=?`, c.id())
	if err != nil {
		return err
	}
	l := c.ids("membre")
	if k.perm == "users" && slices.Contains(l, c.s.UserID) {
		return bad("Personne ne change ses propres groupes : demandez à un autre administrateur.")
	}
	slices.Sort(l)
	l = slices.Compact(l)
	membre := func(id int64) bool {
		return slices.ContainsFunc(presents, func(r row) bool { return r["id"] == id })
	}
	var event, requete, fait string
	switch c.f("do") {
	case "ajouter":
		// Le journal ne doit citer que les ajouts réels.
		l = slices.DeleteFunc(l, membre)
		if len(l) == 0 {
			return bad("Rien à ajouter : cochez au moins un élément qui n'est pas déjà dans le groupe.")
		}
		event, fait = ".ajout", "Ajout enregistré."
		// IGNORE : un collègue a pu faire le même ajout entre-temps. Un élément disparu reste refusé.
		requete = `INSERT OR IGNORE INTO ` + k.membres + `(group_id,` + k.colonne + `) VALUES(?,?)`
	case "retirer":
		l = slices.DeleteFunc(l, func(id int64) bool { return !membre(id) })
		if len(l) == 0 {
			return bad("Rien à retirer : cet élément n'est plus dans le groupe.")
		}
		if k.groupes == "mgroups" {
			if err := c.allegerGroupes([]int64{c.id()}); err != nil {
				return err
			}
		}
		event, fait = ".retrait", "Retrait enregistré."
		requete = `DELETE FROM ` + k.membres + ` WHERE group_id=? AND ` + k.colonne + `=?`
	default:
		return bad("Action inconnue.")
	}
	if err := c.change(k.evenement+event, fmt.Sprintf("%s : %s", g["name"], c.names(k.elements, l...)), func(tx *sql.Tx) error {
		for _, id := range l {
			if _, err := tx.ExecContext(c.ctx(), requete, c.id(), id); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return err
	}
	return c.done(fait, c.r.URL.Path)
}
