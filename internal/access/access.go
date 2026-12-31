// Package access porte les deux modèles de droits, volontairement distincts :
//   - les rôles (RBAC) disent ce qu'on administre dans le bastion ;
//   - les autorisations disent quelle cible on atteint, quand et avec quelles fonctions.
//
// Tout est refusé par défaut. Le portail s'en sert pour l'affichage, la passerelle pour décider.
package access

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"strings"
	"time"
)

// Features : fonctions d'une autorisation, une par bit (fonctions VNC, et accès SSH et console web HTTPS).
type Features uint32

const (
	Input      Features = 1 << iota // clavier et souris
	CtrlAltDel                      // Ctrl+Alt+Suppr
	Screen                          // choix de l'écran
	Chat
	FileSend  // vers le poste
	FileRecv  // depuis le poste
	Clipboard // presse-papiers
	BlockInput
	SSHShell   // terminal SSH vers la cible
	WebHTTPS   // console web HTTPS de la cible
	BreakGlass // déblocage exceptionnel hors plage horaire, sur MFA renouvelé
)

func (f Features) Has(x Features) bool { return f&x == x }

const (
	View = 1
	Edit = 2
)

// Full marque le rôle d'administrateur complet. Il ne se donne que depuis la console du serveur.
const Full = "full"

var Perms = []string{"users", "targets", "accounts", "grants", "sessions", "recordings", "audit", "roles", "connect"}

// Level rend le niveau de l'utilisateur pour une permission (0 = aucun).
func Level(ctx context.Context, d *sql.DB, userID int64, perm string) (int, error) {
	var l int
	err := d.QueryRowContext(ctx, `SELECT coalesce(max(p.level),0) FROM user_roles r
JOIN role_perms p ON p.role_id=r.role_id JOIN users u ON u.id=r.user_id
WHERE r.user_id=? AND p.perm=? AND u.disabled=0`, userID, perm).Scan(&l)
	return l, err
}

// Conflict refuse les cumuls qui permettraient de se donner un accès seul. L'administrateur
// complet y échappe : ses connexions sont signalées et tracées au journal.
func Conflict(perms map[string]int) error {
	if perms[Full] > 0 {
		return nil
	}
	if perms["grants"] == Edit && perms["roles"] == Edit {
		return errors.New("cumul refusé : modifier les autorisations et modifier les rôles")
	}
	if perms["recordings"] > 0 && perms["connect"] == Edit {
		return errors.New("cumul refusé : ouvrir des sessions et relire les enregistrements")
	}
	return nil
}

type Grant struct {
	ID, AccountID               int64
	Name, Hours                 string
	Features                    Features
	MaxMin, IdleMin             int
	NeedReason, NeedMFA, Record bool
	BreakGlass                  bool // la session est ouverte par un déblocage exceptionnel hors plage
}

var (
	ErrDenied = errors.New("accès refusé")
	ErrHours  = errors.New("hors plage horaire")
)

// Check vérifie UNE autorisation précise : les droits de plusieurs autorisations ne s'additionnent pas.
//
// Le motif et le facteur frais peuvent aussi être exigés par un groupe de cibles. La règle la plus stricte
// l'emporte : il suffit que l'autorisation OU un seul des groupes de la cible l'exige, y compris un groupe que
// cette autorisation ne vise pas. Aucun réglage ne peut donc en lever un autre.
func Check(ctx context.Context, d *sql.DB, userID, grantID, machineID int64, now time.Time) (*Grant, error) {
	l, err := Level(ctx, d, userID, "connect")
	if err != nil {
		return nil, err
	}
	if l != Edit {
		return nil, ErrDenied
	}
	g := &Grant{ID: grantID}
	var acc sql.NullInt64
	err = d.QueryRowContext(ctx, `
SELECT g.name,g.features,g.account_id,g.max_min,g.idle_min,
 g.need_reason OR EXISTS(SELECT 1 FROM mgroup_members x JOIN mgroups q ON q.id=x.group_id WHERE x.machine_id=mm.machine_id AND q.need_reason),
 g.need_mfa OR EXISTS(SELECT 1 FROM mgroup_members x JOIN mgroups q ON q.id=x.group_id WHERE x.machine_id=mm.machine_id AND q.need_mfa),
 g.record,t.hours
FROM grants g JOIN timeframes t ON t.id=g.timeframe_id
JOIN ugroup_members um ON um.group_id=g.ugroup_id AND um.user_id=?
JOIN mgroup_members mm ON mm.group_id=g.mgroup_id AND mm.machine_id=?
WHERE g.id=? AND g.enabled=1`, userID, machineID, grantID).
		Scan(&g.Name, &g.Features, &acc, &g.MaxMin, &g.IdleMin, &g.NeedReason, &g.NeedMFA, &g.Record, &g.Hours)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrDenied
	}
	if err != nil {
		return nil, err
	}
	g.AccountID = acc.Int64
	if !InHours(g.Hours, now) {
		// Déblocage exceptionnel : une ligne active (posée après un MFA renouvelé, bornée dans le
		// temps) lève la plage horaire, et SEULEMENT elle. Le motif et les réseaux restent exigés
		// par ailleurs. L'enregistrement est forcé pour une session débloquée. Retirer la fonction à
		// l'autorisation met fin aux déblocages en cours.
		var n int
		if err := d.QueryRowContext(ctx, `SELECT count(*) FROM breakglass
WHERE user_id=? AND grant_id=? AND machine_id=? AND expires>?`, userID, grantID, machineID, now.Unix()).Scan(&n); err != nil {
			return g, err
		}
		if n == 0 || !g.Features.Has(BreakGlass) {
			return g, ErrHours
		}
		g.BreakGlass = true
		g.Record = true
	}
	return g, nil
}

// EligibleBreakGlass dit si l'utilisateur possède bien cette autorisation vers cette cible (groupes,
// autorisation active, droit « se connecter ») et qu'elle porte la fonction de déblocage exceptionnel.
// Il sert à décider si l'on peut POSER un déblocage ; la plage horaire n'entre pas en compte ici.
func EligibleBreakGlass(ctx context.Context, d *sql.DB, userID, grantID, machineID int64) (*Grant, error) {
	g, err := Check(ctx, d, userID, grantID, machineID, time.Now())
	if err != nil && !errors.Is(err, ErrHours) {
		return nil, err
	}
	if g == nil || !g.Features.Has(BreakGlass) {
		return nil, ErrDenied
	}
	return g, nil
}

// InHours : sept masques (lundi d'abord) de 24 bits, un bit par heure. Un format invalide refuse.
func InHours(hours string, now time.Time) bool {
	p := strings.Split(hours, ",")
	if len(p) != 7 {
		return false
	}
	m, err := strconv.ParseUint(p[(int(now.Weekday())+6)%7], 10, 24)
	return err == nil && m&(1<<now.Hour()) != 0
}
