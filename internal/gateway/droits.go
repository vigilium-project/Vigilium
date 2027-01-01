package gateway

// Sceau des règles de droits (table droits_sceau). La passerelle détient la clé du coffre : elle seule
// peut poser un sceau, et seulement après un facteur frais (routes d'écriture, à venir). Un portail
// compromis qui écrirait une règle de droits directement en base, ou modifierait une règle déjà scellée,
// produit une règle sans sceau ou au sceau invalide : la décision d'accès la refuse (reglesScellees).
//
// Chaque contexte lie le contenu AUTORISANT de la règle : Open ne réussit que si la règle en base est
// encore exactement celle qui a été scellée. Limite connue : un sceau atteste le CONTENU d'une règle
// présente, pas l'absence d'une règle supprimée. Supprimer une règle retire un accès (échec fermé), ce
// qui n'est pas une élévation de privilège ; ce n'est donc pas couvert par le sceau.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/vigilium-project/vigilium/internal/access"
	"github.com/vigilium-project/vigilium/internal/vault"
)

// execRegle couvre *sql.DB et *sql.Tx : poser un sceau dans la transaction de l'écriture qui le justifie.
type execRegle interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// Contextes de chaque genre de règle. Un champ qui change le droit accordé entre dans le contexte.
func ctxUserRole(userID, roleID int64) string {
	return vault.PreuveContext("user_role", userID, roleID)
}

func ctxRolePerm(roleID int64, perm string, level int64) string {
	return vault.PreuveContext("role_perm", roleID, perm, level)
}

func ctxUgroupMembre(groupID, userID int64) string {
	return vault.PreuveContext("ugroup_member", groupID, userID)
}

func ctxMgroupMembre(groupID, machineID int64) string {
	return vault.PreuveContext("mgroup_member", groupID, machineID)
}

func ctxTimeframe(id int64, hours string) string { return vault.PreuveContext("timeframe", id, hours) }

func ctxMgroupFlags(id, needReason, needMFA int64) string {
	return vault.PreuveContext("mgroup", id, needReason, needMFA)
}

func ctxGrant(id int64, name string, enabled, ugroup, mgroup, account, timeframe, features, needReason, needMFA, record, maxMin, idleMin int64) string {
	return vault.PreuveContext("grant", id, name, enabled, ugroup, mgroup, account, timeframe, features, needReason, needMFA, record, maxMin, idleMin)
}

func cle1(a int64) string            { return fmt.Sprintf("%d", a) }
func cle2(a, b int64) string         { return fmt.Sprintf("%d:%d", a, b) }
func cle2s(a int64, b string) string { return fmt.Sprintf("%d:%s", a, b) }

// scellerRegle pose ou remplace le sceau d'une règle.
func (g *Gateway) scellerRegle(ctx context.Context, q execRegle, genre, cle, contexte string) error {
	_, err := q.ExecContext(ctx, `INSERT INTO droits_sceau(genre,cle,sceau) VALUES(?,?,?)
ON CONFLICT(genre,cle) DO UPDATE SET sceau=excluded.sceau`, genre, cle, g.sceller(contexte))
	return err
}

// effacerRegle retire le sceau d'une règle supprimée (ménage ; un sceau absent vaut déjà refus).
func (g *Gateway) effacerRegle(ctx context.Context, q execRegle, genre, cle string) error {
	_, err := q.ExecContext(ctx, `DELETE FROM droits_sceau WHERE genre=? AND cle=?`, genre, cle)
	return err
}

// prouveRegle dit si la règle nommée porte, pour ce contenu, un sceau valide de la passerelle. Sans sceau,
// ou sceau d'un autre contenu : non (échec fermé).
func (g *Gateway) prouveRegle(ctx context.Context, genre, cle, contexte string) bool {
	var sceau []byte
	if err := g.DB.QueryRowContext(ctx, `SELECT sceau FROM droits_sceau WHERE genre=? AND cle=?`, genre, cle).Scan(&sceau); err != nil {
		return false
	}
	return g.prouve(contexte, sceau)
}

// AmorcerDroits scelle toutes les règles de droits présentes. Lancé UNE fois au démarrage de la passerelle,
// clé du coffre en main, avant de servir : une base d'avant le scellement, ou une règle qu'un
// administrateur aurait changée alors que la passerelle était arrêtée, est ainsi scellée sans verrouiller
// personne. Idempotent : reposer un sceau identique ne change rien. Sans coffre, ne fait rien.
func (g *Gateway) AmorcerDroits(ctx context.Context) error {
	if g.Vault == nil {
		return nil
	}
	tx, err := g.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if err := amorcerUn(ctx, tx, `SELECT user_id,role_id FROM user_roles`, func(rs *sql.Rows) error {
		var u, r int64
		if err := rs.Scan(&u, &r); err != nil {
			return err
		}
		return g.scellerRegle(ctx, tx, "user_role", cle2(u, r), ctxUserRole(u, r))
	}); err != nil {
		return err
	}
	if err := amorcerUn(ctx, tx, `SELECT role_id,perm,level FROM role_perms`, func(rs *sql.Rows) error {
		var r, lvl int64
		var perm string
		if err := rs.Scan(&r, &perm, &lvl); err != nil {
			return err
		}
		return g.scellerRegle(ctx, tx, "role_perm", cle2s(r, perm), ctxRolePerm(r, perm, lvl))
	}); err != nil {
		return err
	}
	if err := amorcerUn(ctx, tx, `SELECT group_id,user_id FROM ugroup_members`, func(rs *sql.Rows) error {
		var grp, u int64
		if err := rs.Scan(&grp, &u); err != nil {
			return err
		}
		return g.scellerRegle(ctx, tx, "ugroup_member", cle2(grp, u), ctxUgroupMembre(grp, u))
	}); err != nil {
		return err
	}
	if err := amorcerUn(ctx, tx, `SELECT group_id,machine_id FROM mgroup_members`, func(rs *sql.Rows) error {
		var grp, m int64
		if err := rs.Scan(&grp, &m); err != nil {
			return err
		}
		return g.scellerRegle(ctx, tx, "mgroup_member", cle2(grp, m), ctxMgroupMembre(grp, m))
	}); err != nil {
		return err
	}
	if err := amorcerUn(ctx, tx, `SELECT id,need_reason,need_mfa FROM mgroups`, func(rs *sql.Rows) error {
		var id, nr, nm int64
		if err := rs.Scan(&id, &nr, &nm); err != nil {
			return err
		}
		return g.scellerRegle(ctx, tx, "mgroup", cle1(id), ctxMgroupFlags(id, nr, nm))
	}); err != nil {
		return err
	}
	if err := amorcerUn(ctx, tx, `SELECT id,hours FROM timeframes`, func(rs *sql.Rows) error {
		var id int64
		var hours string
		if err := rs.Scan(&id, &hours); err != nil {
			return err
		}
		return g.scellerRegle(ctx, tx, "timeframe", cle1(id), ctxTimeframe(id, hours))
	}); err != nil {
		return err
	}
	if err := amorcerUn(ctx, tx, `SELECT id,name,enabled,ugroup_id,mgroup_id,account_id,timeframe_id,features,need_reason,need_mfa,record,max_min,idle_min FROM grants`, func(rs *sql.Rows) error {
		var id, enabled, ug, mg, tf, feat, nr, nm, rec, mx, idl int64
		var name string
		var acc sql.NullInt64
		if err := rs.Scan(&id, &name, &enabled, &ug, &mg, &acc, &tf, &feat, &nr, &nm, &rec, &mx, &idl); err != nil {
			return err
		}
		return g.scellerRegle(ctx, tx, "grant", cle1(id), ctxGrant(id, name, enabled, ug, mg, acc.Int64, tf, feat, nr, nm, rec, mx, idl))
	}); err != nil {
		return err
	}
	return tx.Commit()
}

// reglesScellees vérifie que TOUTES les règles qui donnent à cet utilisateur l'accès à cette autorisation
// vers cette cible portent un sceau valide : le droit « se connecter » (un rôle scellé portant la
// permission connect=Edit elle-même scellée), l'autorisation, l'appartenance de l'utilisateur et de la
// cible aux groupes de l'autorisation, et la plage horaire. Une seule règle non scellée ou altérée vaut
// refus (échec fermé). C'est le pendant, pour les droits, des preuves d'accès de preuve.go. À appeler
// depuis g.droits une fois l'accès accordé par access.Check.
func (g *Gateway) reglesScellees(ctx context.Context, userID, grantID, machineID int64) error {
	// 1) Droit « se connecter » : au moins un rôle de l'utilisateur, scellé, portant connect=Edit scellé.
	rows, err := g.DB.QueryContext(ctx, `SELECT r.role_id FROM user_roles r
JOIN role_perms p ON p.role_id=r.role_id WHERE r.user_id=? AND p.perm='connect' AND p.level=?`, userID, access.Edit)
	if err != nil {
		return err
	}
	connectOK := false
	for rows.Next() {
		var roleID int64
		if err := rows.Scan(&roleID); err != nil {
			rows.Close()
			return err
		}
		if g.prouveRegle(ctx, "user_role", cle2(userID, roleID), ctxUserRole(userID, roleID)) &&
			g.prouveRegle(ctx, "role_perm", cle2s(roleID, "connect"), ctxRolePerm(roleID, "connect", int64(access.Edit))) {
			connectOK = true
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	if !connectOK {
		return access.ErrDenied
	}
	// 2) L'autorisation et ses rattachements (groupes).
	var name string
	var enabled, ug, mg, tf, feat, nr, nm, rec, mx, idl int64
	var acc sql.NullInt64
	if err := g.DB.QueryRowContext(ctx, `SELECT name,enabled,ugroup_id,mgroup_id,account_id,timeframe_id,features,need_reason,need_mfa,record,max_min,idle_min FROM grants WHERE id=?`, grantID).
		Scan(&name, &enabled, &ug, &mg, &acc, &tf, &feat, &nr, &nm, &rec, &mx, &idl); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return access.ErrDenied
		}
		return err
	}
	if !g.prouveRegle(ctx, "grant", cle1(grantID), ctxGrant(grantID, name, enabled, ug, mg, acc.Int64, tf, feat, nr, nm, rec, mx, idl)) {
		return access.ErrDenied
	}
	if !g.prouveRegle(ctx, "ugroup_member", cle2(ug, userID), ctxUgroupMembre(ug, userID)) {
		return access.ErrDenied
	}
	if !g.prouveRegle(ctx, "mgroup_member", cle2(mg, machineID), ctxMgroupMembre(mg, machineID)) {
		return access.ErrDenied
	}
	// 3) La plage horaire de l'autorisation.
	var hours string
	if err := g.DB.QueryRowContext(ctx, `SELECT hours FROM timeframes WHERE id=?`, tf).Scan(&hours); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return access.ErrDenied
		}
		return err
	}
	if !g.prouveRegle(ctx, "timeframe", cle1(tf), ctxTimeframe(tf, hours)) {
		return access.ErrDenied
	}
	return nil
}

func amorcerUn(ctx context.Context, tx *sql.Tx, requete string, scelle func(*sql.Rows) error) error {
	rows, err := tx.QueryContext(ctx, requete)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		if err := scelle(rows); err != nil {
			return err
		}
	}
	return rows.Err()
}
