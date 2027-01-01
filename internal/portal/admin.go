package portal

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/vigilium-project/vigilium/internal/access"
	"github.com/vigilium-project/vigilium/internal/auth"
	"github.com/vigilium-project/vigilium/internal/chemin"
	"github.com/vigilium-project/vigilium/internal/confiance"
)

const tempLife = 24 * time.Hour

var (
	loginRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,31}$`)
	hostRe  = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)
)

// TempPassword : 100 bits d'aléa, lisible au téléphone.
func TempPassword() string {
	s := rand.Text()[:20]
	return s[:5] + "-" + s[5:10] + "-" + s[10:15] + "-" + s[15:]
}

// CreateUser sert au portail et à la console du serveur.
func CreateUser(ctx context.Context, tx *sql.Tx, name, display, hash string) (int64, error) {
	if !loginRe.MatchString(name) {
		return 0, bad("Identifiant : 2 à 32 caractères, lettres minuscules, chiffres, point, tiret.")
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO users(name,display,pw_hash,pw_expires,created) VALUES(?,?,?,?,?)`,
		name, display, hash, time.Now().Add(tempLife).Unix(), time.Now().Unix())
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// ResetUser remet un compte à l'état initial : mot de passe provisoire, TOTP à refaire, clés FIDO2
// effacées (sinon l'ancien détenteur garderait un second facteur valide) et sessions ouvertes coupées.
func ResetUser(ctx context.Context, tx *sql.Tx, id int64, hash string) error {
	if _, err := tx.ExecContext(ctx, `UPDATE users SET pw_hash=?,must_change=1,pw_expires=?,totp_ok=0,totp_enc=NULL WHERE id=?`,
		hash, time.Now().Add(tempLife).Unix(), id); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM webauthn_creds WHERE user_id=?`, id); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `DELETE FROM web_sessions WHERE user_id=?`, id)
	return err
}

// Unlock efface les blocages d'un compte après trop d'essais.
func Unlock(ctx context.Context, tx *sql.Tx, id int64, name string) error {
	_, err := tx.ExecContext(ctx, `DELETE FROM throttle WHERE key IN(?1,?2) OR substr(key,1,length(?3))=?3`,
		fmt.Sprintf("totp|%d", id), "user|"+name, "login|"+name+"|")
	return err
}

// SetRoles remplace les rôles d'un compte et refuse les cumuls interdits.
func SetRoles(ctx context.Context, tx *sql.Tx, id int64, roles []int64, needAdmins bool) error {
	if err := set(ctx, tx, "user_roles", "user_id", "role_id", id, roles); err != nil {
		return err
	}
	return checkRoles(ctx, tx, needAdmins)
}

func set(ctx context.Context, tx *sql.Tx, table, owner, member string, id int64, l []int64) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM `+table+` WHERE `+owner+`=?`, id); err != nil {
		return err
	}
	for _, x := range l {
		if _, err := tx.ExecContext(ctx, `INSERT INTO `+table+`(`+owner+`,`+member+`) VALUES(?,?)`, id, x); err != nil {
			return err
		}
	}
	return nil
}

// checkRoles contrôle, avant validation, les cumuls interdits et qu'il reste quelqu'un pour administrer.
func checkRoles(ctx context.Context, tx *sql.Tx, needAdmins bool) error {
	us, err := rows(ctx, tx, `SELECT id,name,disabled FROM users`)
	if err != nil {
		return err
	}
	admins := map[string]bool{}
	for _, u := range us {
		m, err := perms(ctx, tx, u["id"].(int64))
		if err != nil {
			return err
		}
		if err := access.Conflict(m); err != nil {
			return bad(fmt.Sprintf("%s : %s.", u["name"], err))
		}
		if u["disabled"].(int64) == 0 {
			for _, k := range []string{"users", "roles", "grants"} {
				admins[k] = admins[k] || m[k] == access.Edit
			}
		}
	}
	if needAdmins && !(admins["users"] && admins["roles"] && admins["grants"]) {
		return bad("Il doit rester au moins une personne active pour gérer les utilisateurs, les rôles et les autorisations.")
	}
	return nil
}

// protected dit si ce compte échappe au gestionnaire de comptes : sans cette règle, il pourrait
// réinitialiser un responsable sécurité et prendre sa place. L'administrateur complet peut agir
// sur tous, sauf sur un autre administrateur complet.
func (c *req) protected(id int64) (bool, error) {
	m, err := perms(c.ctx(), c.p.db, id)
	if err != nil {
		return true, err
	}
	if m[access.Full] > 0 {
		return true, nil
	}
	if c.perms[access.Full] > 0 {
		return false, nil
	}
	for k, l := range m {
		if k != "connect" && l > 0 {
			return true, nil
		}
	}
	return false, nil
}

// ---- Utilisateurs et groupes

func (p *Portal) usersPage(c *req) error { return c.users(nil) }

func (c *req) users(once map[string]string) error {
	us, err := c.rows(`SELECT u.id AS id,u.name AS name,u.display AS display,u.disabled AS disabled,u.totp_ok AS totp_ok,u.must_change AS must_change,
 coalesce((SELECT group_concat(r.name,', ') FROM user_roles x JOIN roles r ON r.id=x.role_id WHERE x.user_id=u.id),'') AS roles,
 coalesce((SELECT group_concat(g.name,', ') FROM ugroup_members x JOIN ugroups g ON g.id=x.group_id WHERE x.user_id=u.id),'') AS groups,
 EXISTS(SELECT 1 FROM throttle t WHERE t.until>unixepoch() AND (t.key='totp|'||u.id OR t.key='user|'||u.name OR substr(t.key,1,length(u.name)+7)='login|'||u.name||'|')) AS blocked
FROM users u ORDER BY u.name`)
	if err != nil {
		return err
	}
	gs, err := c.rows(`SELECT g.id AS id,g.name AS name,(SELECT count(*) FROM ugroup_members WHERE group_id=g.id) AS n FROM ugroups g ORDER BY g.name`)
	if err != nil {
		return err
	}
	return c.render("users", "users", "Utilisateurs et groupes", "Un compte par personne. Un nouveau compte n'a aucun droit.", map[string]any{"Users": us, "Groups": gs, "Once": once})
}

func (p *Portal) usersPost(c *req) error {
	switch c.f("do") {
	case "user":
		display, err := c.label("display")
		if err != nil {
			return err
		}
		name, pw := c.f("name"), TempPassword()
		h, err := auth.HashPassword(c.ctx(), pw)
		if err != nil {
			return err
		}
		if err := c.change("utilisateur.cree", name, func(tx *sql.Tx) error {
			_, err := CreateUser(c.ctx(), tx, name, display, h)
			return err
		}); err != nil {
			return err
		}
		return c.users(map[string]string{"Name": name, "Password": pw})
	case "group":
		return c.addGroup("ugroups", "groupe.cree", "/users")
	case "delgroup":
		return c.delGroup("ugroups", "groupe.supprime", "/users")
	}
	return bad("Action inconnue.")
}

func (c *req) addGroup(table, event, to string) error {
	n, err := c.label("name")
	if err != nil {
		return err
	}
	if err := c.change(event, n, c.sql(`INSERT INTO `+table+`(name) VALUES(?)`, n)); err != nil {
		return err
	}
	return c.done("Groupe créé.", to)
}

func (c *req) delGroup(table, event, to string) error {
	g, err := c.one(`SELECT name FROM `+table+` WHERE id=?`, c.num("id"))
	if err != nil {
		return err
	}
	if table == "mgroups" {
		if err := c.allegerGroupes([]int64{c.num("id")}); err != nil {
			return err
		}
	}
	if err := c.change(event, g["name"].(string), c.sql(`DELETE FROM `+table+` WHERE id=?`, c.num("id"))); err != nil {
		return err
	}
	return c.done("Groupe supprimé.", to)
}

// sql prépare une modification d'une seule requête.
func (c *req) sql(q string, args ...any) func(*sql.Tx) error {
	return func(tx *sql.Tx) error { _, err := tx.ExecContext(c.ctx(), q, args...); return err }
}

func (p *Portal) userPage(c *req) error { return c.user(nil) }

func (c *req) user(once map[string]string) error {
	u, err := c.one(`SELECT id,name,display,disabled,totp_ok,must_change,created,auth_source,email,mfa_kind,email_sensible,
 coalesce((SELECT group_concat(role_id) FROM user_roles WHERE user_id=users.id),'') AS roles,
 coalesce((SELECT group_concat(group_id) FROM ugroup_members WHERE user_id=users.id),'') AS groups FROM users WHERE id=?`, c.id())
	if err != nil {
		return err
	}
	rs, err := c.rows(`SELECT id,name,` + isFull + ` AS full FROM roles ORDER BY id`)
	if err != nil {
		return err
	}
	gs, err := c.rows(`SELECT id,name FROM ugroups ORDER BY name`)
	if err != nil {
		return err
	}
	prot, err := c.protected(c.id())
	if err != nil {
		return err
	}
	// Noms des annuaires AD/LDAP configurés, pour le choix de la source d'authentification.
	noms := make([]string, 0, len(c.p.Annuaires))
	for n := range c.p.Annuaires {
		noms = append(noms, n)
	}
	slices.Sort(noms)
	return c.render("user", "users", u["display"].(string), "Compte "+u["name"].(string), map[string]any{"U": u, "Roles": rs, "Groups": gs, "Once": once,
		"Self": u["id"].(int64) == c.s.UserID, "Protected": prot, "Annuaires": noms, "Source": u["auth_source"]})
}

const isFull = `EXISTS(SELECT 1 FROM role_perms WHERE role_id=roles.id AND perm='full')`

func (p *Portal) userPost(c *req) error {
	id := c.id()
	u, err := c.one(`SELECT name,coalesce((SELECT group_concat(role_id) FROM user_roles WHERE user_id=users.id),'') AS roles FROM users WHERE id=?`, id)
	if err != nil {
		return err
	}
	name, self, do := u["name"].(string), id == c.s.UserID, c.f("do")
	if do == "roles" {
		if c.perms["roles"] != access.Edit {
			return errForbidden
		}
		if self {
			return bad("Personne ne modifie ses propres rôles.")
		}
		l := c.ids("role")
		full, err := c.rows(`SELECT id FROM roles WHERE ` + isFull)
		if err != nil {
			return err
		}
		held := strings.Split(u["roles"].(string), ",")
		for _, r := range full {
			fid := r["id"].(int64)
			if slices.Contains(l, fid) != slices.Contains(held, strconv.FormatInt(fid, 10)) {
				return bad("Le rôle d'administrateur complet se donne et se retire depuis la console du serveur.")
			}
		}
		if err := c.change("role.attribue", fmt.Sprintf("%s : %s", name, c.names("roles", l...)), func(tx *sql.Tx) error {
			return SetRoles(c.ctx(), tx, id, l, true)
		}); err != nil {
			return err
		}
		return c.done("Rôles enregistrés.", c.r.URL.Path)
	}
	if c.perms["users"] != access.Edit {
		return errForbidden
	}
	prot, err := c.protected(id)
	if err != nil {
		return err
	}
	switch do {
	case "profile":
		display, err := c.label("display")
		if err != nil {
			return err
		}
		l := c.ids("group")
		if self {
			// Un groupe ouvre des accès : personne ne se les donne.
			miens, err := c.rows(`SELECT group_id FROM ugroup_members WHERE user_id=?`, id)
			if err != nil {
				return err
			}
			if len(miens) != len(l) || slices.ContainsFunc(miens, func(r row) bool { return !slices.Contains(l, r["group_id"].(int64)) }) {
				return bad("Personne ne change ses propres groupes : demandez à un autre administrateur.")
			}
		}
		if err := c.change("utilisateur.modifie", fmt.Sprintf("%s, « %s », groupes : %s", name, display, c.names("ugroups", l...)), func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(c.ctx(), `UPDATE users SET display=? WHERE id=?`, display, id); err != nil {
				return err
			}
			return set(c.ctx(), tx, "ugroup_members", "user_id", "group_id", id, l)
		}); err != nil {
			return err
		}
	case "disable", "enable":
		if self {
			return bad("Vous ne pouvez pas désactiver votre propre compte.")
		}
		if prot {
			return bad("Ce compte a un rôle d'administration : retirez d'abord ses rôles, ou agissez depuis la console du serveur.")
		}
		off, event := do == "disable", "utilisateur.reactive"
		if off {
			event = "utilisateur.desactive"
		}
		if err := c.change(event, name, func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(c.ctx(), `UPDATE users SET disabled=? WHERE id=?`, off, id); err != nil {
				return err
			}
			if _, err := tx.ExecContext(c.ctx(), `DELETE FROM web_sessions WHERE user_id=?`, id); err != nil {
				return err
			}
			return checkRoles(c.ctx(), tx, true)
		}); err != nil {
			return err
		}
	case "delete":
		// Suppression d'un utilisateur. Garde-fous : jamais soi-même, jamais un compte porteur d'un
		// rôle d'administration (dont l'administrateur complet, qui ne se gère que depuis la console
		// du serveur) ; et checkRoles, dans la même transaction, garantit qu'il reste au moins une
		// personne active pour gérer utilisateurs, rôles et autorisations. L'historique d'audit est
		// conservé : il enregistre l'acteur par son nom (texte, en ajout seul), sans clé vers users,
		// donc la suppression ne l'efface pas. Les sessions, rôles, groupes, clés FIDO2 et favoris
		// de l'utilisateur disparaissent en cascade (ses sessions sont donc fermées).
		if self {
			return bad("Vous ne pouvez pas supprimer votre propre compte.")
		}
		if prot {
			return bad("Ce compte a un rôle d'administration : retirez d'abord ses rôles, ou agissez depuis la console du serveur.")
		}
		if err := c.change("utilisateur.supprime", name, func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(c.ctx(), `DELETE FROM users WHERE id=?`, id); err != nil {
				return err
			}
			return checkRoles(c.ctx(), tx, true)
		}); err != nil {
			return err
		}
		return c.done("Utilisateur supprimé.", "/users")
	case "reset":
		if prot || self {
			return bad("Ce compte a un rôle d'administration : la réinitialisation se fait depuis la console du serveur.")
		}
		pw := TempPassword()
		h, err := auth.HashPassword(c.ctx(), pw)
		if err != nil {
			return err
		}
		if err := c.change("utilisateur.reinitialise", name, func(tx *sql.Tx) error { return ResetUser(c.ctx(), tx, id, h) }); err != nil {
			return err
		}
		return c.user(map[string]string{"Name": name, "Password": pw})
	case "unlock":
		if err := c.change("utilisateur.debloque", name, func(tx *sql.Tx) error { return Unlock(c.ctx(), tx, id, name) }); err != nil {
			return err
		}
	case "source":
		if self {
			return bad("Vous ne pouvez pas changer la source d'authentification de votre propre compte.")
		}
		if prot {
			return bad("Ce compte a un rôle d'administration : seul un administrateur complet peut changer sa source. S'il l'est lui-même, retirez-lui d'abord ce rôle depuis la console du serveur.")
		}
		src := c.f("source")
		if src == "" {
			src = "local"
		}
		if src != "local" {
			if _, ok := p.Annuaires[src]; !ok {
				return bad("Annuaire inconnu : configurez-le d'abord dans le fichier des annuaires.")
			}
		}
		pw, h := "", ""
		if src == "local" {
			// Retour en local : le mot de passe vivait dans l'annuaire, le bastion en donne un provisoire.
			pw = TempPassword()
			if h, err = auth.HashPassword(c.ctx(), pw); err != nil {
				return err
			}
		}
		if err := c.change("utilisateur.source", name+" : "+src, func(tx *sql.Tx) error { return changerSource(c.ctx(), tx, id, src, h) }); err != nil {
			return err
		}
		if pw != "" {
			return c.user(map[string]string{"Name": name, "Password": pw})
		}
	case "facteur":
		// Deuxième facteur du compte, fixé par l'administrateur : TOTP, code e-mail, ou les deux (au
		// moins un). L'e-mail ne vaut pour les actions sensibles que si on l'autorise ici. On ne change
		// jamais ses propres facteurs (anti-contournement), ni ceux d'un compte d'administration par le
		// web. Changer l'adresse prévient l'ancienne adresse (aussi sensible que changer le TOTP).
		if self {
			return bad("Vous ne pouvez pas changer vos propres facteurs : demandez à un autre administrateur.")
		}
		if prot {
			return bad("Ce compte a un rôle d'administration : seul un administrateur complet peut changer ses facteurs. S'il l'est lui-même, retirez-lui d'abord ce rôle depuis la console du serveur.")
		}
		email := strings.TrimSpace(c.f("email"))
		if len(email) > 254 || (email != "" && !strings.Contains(email, "@")) {
			return bad("Adresse e-mail invalide.")
		}
		kind := c.f("mfa_kind")
		if kind != "totp" && kind != "email" && kind != "both" {
			return bad("Facteur invalide.")
		}
		if (kind == "email" || kind == "both") && email == "" {
			return bad("Une adresse e-mail est nécessaire pour le facteur par e-mail.")
		}
		sensible := 0
		if c.f("sensible") != "" {
			sensible = 1
		}
		old, err := c.one(`SELECT email FROM users WHERE id=?`, id)
		if err != nil {
			return err
		}
		ancienne, _ := old["email"].(string)
		detail := fmt.Sprintf("%s : facteur=%s, e-mail sensible=%t", name, kind, sensible == 1)
		if err := c.change("utilisateur.facteur", detail, func(tx *sql.Tx) error {
			return changerFacteurs(c.ctx(), tx, id, email, kind, sensible)
		}); err != nil {
			return err
		}
		// Avis à l'ANCIENNE adresse si elle change : au mieux, ne bloque pas la modification. L'envoi est
		// fait côté passerelle (seule détentrice du SMTP), et ne porte aucun texte libre.
		if ancienne != "" && ancienne != email {
			c.call("/email-notice", map[string]any{"To": ancienne})
		}
		return c.done("Deuxième facteur enregistré.", c.r.URL.Path)
	default:
		return bad("Action inconnue.")
	}
	return c.done("Modification enregistrée.", c.r.URL.Path)
}

// ---- Cibles

func (p *Portal) targetsPage(c *req) error {
	ms, err := c.rows(`SELECT m.id AS id,m.name AS name,m.host AS host,m.port AS port,m.auth AS auth,m.allow_weak AS allow_weak,m.kind AS kind,m.scheme AS scheme,m.ultravnc AS ultravnc,m.ssh_anciens AS ssh_anciens,
 coalesce((SELECT group_concat(g.name,', ') FROM mgroup_members x JOIN mgroups g ON g.id=x.group_id WHERE x.machine_id=m.id),'') AS groups FROM machines m ORDER BY m.name`)
	if err != nil {
		return err
	}
	gs, err := c.rows(`SELECT g.id AS id,g.name AS name,g.need_reason=1 AS need_reason,g.need_mfa=1 AS need_mfa,(SELECT count(*) FROM mgroup_members WHERE group_id=g.id) AS n FROM mgroups g ORDER BY g.name`)
	if err != nil {
		return err
	}
	return c.render("targets", "targets", "Équipements et groupes", "Un équipement devient accessible seulement par une autorisation.", map[string]any{"Machines": ms, "Groups": gs})
}

type machine struct {
	name, host, auth, kind, scheme string
	dossier                        string // dossier autorisé pour les transferts, vide : celui par défaut
	port                           int64
	weak                           bool
	ultravnc                       bool
	anciens                        bool // algorithmes SSH en SHA-1 acceptés
	vncChiffre                     bool // flux VNC chiffré par VeNCrypt + TLS (cible TigerVNC/x11vnc)
}

// machine lit et valide une cible depuis le formulaire. Le TYPE (vnc, ssh ou web) décide des champs :
// VNC a une authentification de poste et peut accepter MS-Logon III ; SSH et Web n'ont pas
// d'authentification VNC (auth='none') ; Web exige un protocole, HTTP ou HTTPS.
func (c *req) machine() (m machine, err error) {
	if m.name, err = c.label("name"); err != nil {
		return
	}
	m.kind, m.host, m.port = c.f("kind"), c.f("host"), c.num("port")
	if m.kind == "" {
		m.kind = "vnc"
	}
	if _, e := netip.ParseAddr(m.host); e != nil && !hostRe.MatchString(m.host) {
		return m, bad("Adresse ou nom de machine invalide.")
	}
	if m.port < 1 || m.port > 65535 {
		return m, bad("Port invalide.")
	}
	switch m.kind {
	case "vnc":
		m.auth, m.weak = c.f("auth"), c.on("weak")
		if m.auth != "mslogon" && m.auth != "vnc" && m.auth != "none" {
			return m, bad("Type d'authentification VNC invalide.")
		}
		// Poste UltraVNC : active les fonctions avancées même en authentification par mot de passe.
		// MS-Logon implique déjà UltraVNC, donc le drapeau est surtout utile pour l'auth 'vnc'.
		m.ultravnc = c.on("ultravnc") || m.auth == "mslogon"
		// Chiffrement VeNCrypt + TLS vers la cible (opt-in). La passerelle refusera l'accès tant
		// qu'aucune empreinte n'est épinglée : l'administrateur doit inspecter puis épingler le
		// certificat de la cible. N'aide que les serveurs VNC qui proposent VeNCrypt (TigerVNC,
		// x11vnc) ; un poste UltraVNC classique ne le propose pas et reste en clair.
		m.vncChiffre = c.on("vnc_chiffre")
	case "ssh":
		m.auth, m.anciens = "none", c.on("ssh_anciens")
	case "web":
		m.auth, m.scheme = "none", c.f("scheme")
		if m.scheme != "http" && m.scheme != "https" {
			return m, bad("Choisissez le protocole de la console web, HTTP ou HTTPS.")
		}
	default:
		return m, bad("Type de cible invalide.")
	}
	if m.kind != "web" {
		genre := chemin.VNC
		if m.kind == "ssh" {
			genre = chemin.SSH
		}
		if m.dossier, err = chemin.Dossier(genre, c.f("dossier")); err != nil {
			return m, bad("Dossier autorisé pour les transferts : " + err.Error() + ".")
		}
	}
	return m, nil
}

func (p *Portal) targetsPost(c *req) error {
	switch c.f("do") {
	case "group":
		return c.addGroup("mgroups", "groupe_cibles.cree", "/targets")
	case "delgroup":
		return c.delGroup("mgroups", "groupe_cibles.supprime", "/targets")
	case "conditions":
		return c.conditionsGroupe()
	case "machine":
		m, err := c.machine()
		if err != nil {
			return err
		}
		// Identifiants saisis sur la cible : s'ils sont renseignés, on crée un compte et on le relie
		// à la cible (1 pour 1). Validé avant toute écriture pour ne rien créer en cas d'erreur.
		accName, accUser, accNets, accSecret, creerCompte, err := c.compteOptionnel(m)
		if err != nil {
			return err
		}
		var mid int64
		if err := c.change("cible.creee", fmt.Sprintf("%s (%s), %s:%d", m.name, m.kind, m.host, m.port), func(tx *sql.Tx) error {
			if mid, err = numeroMachine(c.ctx(), tx); err != nil {
				return err
			}
			if _, err = tx.ExecContext(c.ctx(), `INSERT INTO machines(id,name,host,port,auth,allow_weak,kind,scheme,ultravnc,ssh_anciens,dossier,vnc_chiffre) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`,
				mid, m.name, m.host, m.port, m.auth, m.weak, m.kind, m.scheme, m.ultravnc, m.anciens, m.dossier, m.vncChiffre); err != nil {
				return err
			}
			// Le port de service vit aussi dans la table par protocole, que la passerelle lit.
			switch m.kind {
			case "ssh":
				_, err = tx.ExecContext(c.ctx(), `INSERT INTO machine_ssh(machine_id,port) VALUES(?,?)`, mid, m.port)
			case "web":
				_, err = tx.ExecContext(c.ctx(), `INSERT INTO machine_web(machine_id,port,enabled) VALUES(?,?,1)`, mid, m.port)
			}
			return err
		}); err != nil {
			return err
		}
		if creerCompte {
			// Le compte (secret chiffré par la passerelle) est créé puis relié à la cible, pour que
			// l'autorisation n'ait plus à choisir de compte. La notion reste disponible côté comptes.
			var aid int64
			if err := c.change("compte.cree", fmt.Sprintf("%s, réseaux %s", accName, accNets), func(tx *sql.Tx) error {
				res, e := tx.ExecContext(c.ctx(), `INSERT INTO accounts(name,username,networks) VALUES(?,?,?)`, accName, accUser, accNets)
				if e == nil {
					aid, e = res.LastInsertId()
				}
				if e == nil {
					_, e = tx.ExecContext(c.ctx(), `UPDATE machines SET account_id=? WHERE id=?`, aid, mid)
				}
				return e
			}); err != nil {
				return err
			}
			if accSecret != "" {
				code, _, e := c.call("/account/secret", map[string]any{"Account": aid, "Secret": accSecret})
				if e == nil && code != 200 {
					e = bad("Cible créée, mais la passerelle a refusé le mot de passe. Renseignez-le depuis la fiche de la cible.")
				}
				if e != nil {
					return e
				}
			}
			return c.done("Cible créée avec ses identifiants. Ajoutez-la à un groupe, puis à une autorisation.", "/targets")
		}
		return c.done("Cible créée. Ajoutez-la à un groupe.", "/targets")
	}
	return bad("Action inconnue.")
}

// conditionsGroupe règle les conditions d'accès d'un groupe de cibles. Elles pèsent sur les autorisations,
// donc le droit de les modifier est exigé, en plus de celui sur les cibles que la route contrôle déjà.
func (c *req) conditionsGroupe() error {
	if c.perms["grants"] < access.Edit {
		return errForbidden
	}
	g, err := c.one(`SELECT name FROM mgroups WHERE id=?`, c.num("id"))
	if err != nil {
		return err
	}
	motif, code := c.on("reason"), c.on("mfa")
	if err := c.change("groupe_cibles.conditions", fmt.Sprintf("%s, motif %s, code %s", g["name"], exige(motif), exige(code)),
		c.sql(`UPDATE mgroups SET need_reason=?,need_mfa=? WHERE id=?`, motif, code, c.num("id"))); err != nil {
		return err
	}
	return c.done("Conditions enregistrées. Elles s'appliquent dès la prochaine connexion.", "/targets")
}

func exige(oui bool) string {
	if oui {
		return "exigé"
	}
	return "non exigé"
}

// allegerGroupes refuse de sortir une cible d'un groupe qui porte des conditions, ou de supprimer ce
// groupe, à qui ne peut pas modifier les autorisations : ce serait lever ces conditions par un détour.
func (c *req) allegerGroupes(groupes []int64) error {
	if c.perms["grants"] >= access.Edit {
		return nil
	}
	for _, id := range groupes {
		g, err := c.one(`SELECT name,need_reason+need_mfa AS n FROM mgroups WHERE id=?`, id)
		if err != nil {
			return err
		}
		if g["n"] != int64(0) {
			return bad(fmt.Sprintf("Le groupe « %s » impose des conditions d'accès : en retirer une cible ou le supprimer demande le droit de modifier les autorisations.", g["name"]))
		}
	}
	return nil
}

func (p *Portal) targetPage(c *req) error { return c.target(nil) }

// target affiche la page d'une cible. extra ajoute des valeurs ponctuelles au gabarit (p. ex. une
// empreinte tout juste inspectée à proposer à l'épinglage).
func (c *req) target(extra map[string]any) error {
	m, err := c.one(`SELECT id,name,host,port,auth,allow_weak,kind,scheme,ultravnc,ssh_anciens,vnc_chiffre,echange,echange_le,dossier,coalesce((SELECT group_concat(group_id) FROM mgroup_members WHERE machine_id=machines.id),'') AS groups FROM machines WHERE id=?`, c.id())
	if err != nil {
		return err
	}
	gs, err := c.rows(`SELECT id,name FROM mgroups ORDER BY name`)
	if err != nil {
		return err
	}
	web, err := c.one(`SELECT coalesce((SELECT port FROM machine_web WHERE machine_id=?1),0) AS port,coalesce((SELECT enabled FROM machine_web WHERE machine_id=?1),0) AS enabled`, c.id())
	if err != nil {
		return err
	}
	certs, err := c.rows(`SELECT fingerprint,note,pinned_by,pinned_at,cert_expires FROM machine_certs WHERE machine_id=? ORDER BY pinned_at`, c.id())
	if err != nil {
		return err
	}
	// Identifiants reliés à la cible (compte en coulisse), pour les afficher et les corriger ici.
	cred, err := c.one(`SELECT coalesce(ac.username,'') AS username, (ac.secret_enc IS NOT NULL) AS ready, coalesce(ac.coffre_fiche,0) AS fiche, (SELECT actif FROM coffre WHERE id=1) AS coffre, (ac.secret_pending_enc IS NOT NULL) AS pending, (mc.account_id IS NOT NULL) AS linked FROM machines mc LEFT JOIN accounts ac ON ac.id=mc.account_id WHERE mc.id=?`, c.id())
	if err != nil {
		return err
	}
	fr, err := c.frais()
	if err != nil {
		return err
	}
	cle, err := c.rows(`SELECT algo,fingerprint,first_seen,valide_par,valide_le FROM ssh_host_keys WHERE machine_id=?`, c.id())
	if err != nil {
		return err
	}
	d := map[string]any{"CleSSH": cle, "Presentee": map[string]any(nil), "M": m, "Groups": gs, "Web": web, "Certs": certs, "Cred": cred, "Inspected": "", "Expire": int64(0), "Rotation": c.p.Rotation, "Frais": fr}
	for k, v := range extra {
		d[k] = v
	}
	sous := map[string]string{"vnc": "Équipement VNC", "ssh": "Équipement SSH", "web": "Équipement web"}[m["kind"].(string)]
	return c.render("target", "targets", m["name"].(string), sous, d)
}

// creerCompteCible crée le compte d'un équipement qui n'en a pas et le relie, sans mot de passe.
func (c *req) creerCompteCible(t map[string]any, user string) (id int64, err error) {
	nets, err := reseauDepuisHote(t["host"].(string), c.f("acc_nets"))
	if err != nil {
		return 0, err
	}
	name := t["name"].(string)
	return id, c.change("compte.cree", fmt.Sprintf("%s, réseaux %s", name, nets), func(tx *sql.Tx) error {
		res, e := tx.ExecContext(c.ctx(), `INSERT INTO accounts(name,username,networks) VALUES(?,?,?)`, name, user, nets)
		if e == nil {
			id, e = res.LastInsertId()
		}
		if e == nil {
			_, e = tx.ExecContext(c.ctx(), `UPDATE machines SET account_id=? WHERE id=?`, id, c.id())
		}
		return e
	})
}

// coffreLier relie l'équipement à une fiche de TeamPass, ou retire le lien (numéro 0). La passerelle décide et
// écrit tout : administrateur complet, facteur frais, fiche lue, identifiant comparé, compte créé au besoin.
func (c *req) coffreLier() error {
	if c.perms[access.Full] < access.Edit {
		return bad("Relier un équipement à TeamPass est réservé à un administrateur complet.")
	}
	fiche := c.num("fiche")
	if c.f("sens") == "retirer" {
		fiche = 0
	} else if fiche < 1 {
		return bad("Indiquez le numéro de la fiche TeamPass.")
	}
	code, out, err := c.call("/coffre/lier", map[string]any{"Machine": c.id(), "Fiche": fiche, "Nets": c.f("acc_nets"), "Code": c.f("code"), "Facteur": c.f("facteur")})
	if err != nil {
		return err
	}
	if code != http.StatusOK {
		return bad("Lien avec TeamPass refusé : " + raison(out, "code refusé") + ".")
	}
	if fiche == 0 {
		return c.done("Lien avec TeamPass retiré : saisissez le mot de passe de l'équipement.", c.r.URL.Path)
	}
	return c.done(fmt.Sprintf("Mot de passe tenu par la fiche TeamPass n° %d, lu à chaque connexion.", fiche), c.r.URL.Path)
}

func (p *Portal) targetPost(c *req) error {
	old, err := c.one(`SELECT name,host,kind,(account_id IS NOT NULL) AS liee FROM machines WHERE id=?`, c.id())
	if err != nil {
		return err
	}
	if c.f("do") == "adresse" {
		// Changement d'adresse : seule voie, la passerelle revérifie droits, motif, facteur frais et réseaux,
		// puis écrit tout en une fois (adresse, réseaux du compte, secret re-scellé).
		code, out, err := c.call("/target/rehome", map[string]any{"Machine": c.id(), "Host": c.f("newhost"), "Nets": c.f("acc_nets"),
			"Motif": c.f("motif"), "Code": c.f("code"), "Facteur": c.f("facteur"), "Secret": c.r.PostFormValue("secret")})
		if err != nil {
			return err
		}
		if code != 200 {
			msg, _ := out["error"].(string)
			if msg == "" {
				msg = "Changement d'adresse refusé."
			}
			return bad(msg)
		}
		return c.done("Adresse de la cible changée : réseaux du compte recalculés, secret re-scellé.", c.r.URL.Path)
	}
	if c.f("do") == "delete" {
		if err := c.change("cible.supprimee", old["name"].(string), c.sql(`DELETE FROM machines WHERE id=?`, c.id())); err != nil {
			return err
		}
		return c.done("Cible supprimée.", "/targets")
	}
	if c.f("do") == "web" {
		port, enabled := c.num("port"), c.on("enabled")
		if port < 1 || port > 65535 {
			return bad("Port invalide.")
		}
		if err := c.change("cible.console_web", fmt.Sprintf("%s, port %d, activée : %s", old["name"], port, yes(enabled)), c.sql(
			`INSERT INTO machine_web(machine_id,port,enabled) VALUES(?1,?2,?3) ON CONFLICT(machine_id) DO UPDATE SET port=?2,enabled=?3`, c.id(), port, enabled)); err != nil {
			return err
		}
		return c.done("Console web enregistrée.", c.r.URL.Path)
	}
	if c.f("do") == "cle-ssh" {
		code, out, err := c.call("/cible/cle-ssh", map[string]any{"Machine": c.id()})
		if err != nil {
			return err
		}
		if code != http.StatusOK {
			return bad(texteRefus(code, out, "Inspection refusée."))
		}
		return c.target(map[string]any{"Presentee": out})
	}
	if c.f("do") == "cle-ssh-valider" {
		// La passerelle relit la clé sur la cible, vérifie le facteur, inscrit le journal et scelle.
		code, out, err := c.call("/cible/cle-ssh/valider", map[string]any{"Machine": c.id(), "Empreinte": c.f("empreinte"),
			"Motif": c.f("motif"), "Code": c.f("code"), "Facteur": c.f("facteur")})
		if err != nil {
			return err
		}
		if code != http.StatusOK {
			return bad(texteRefus(code, out, "Code refusé : la clé n'est pas validée. Attendez le code suivant et réessayez."))
		}
		return c.done("Clé SSH validée : elle est exigée à chaque connexion.", c.r.URL.Path)
	}
	if c.f("do") == "inspect" {
		// Compte facultatif : sans compte, la passerelle borne l'inspection sur la plage globale.
		code, out, err := c.call("/cible/empreinte", map[string]any{"Machine": c.id(), "Account": c.num("account")})
		if err != nil {
			return err
		}
		if code != 200 {
			msg, _ := out["error"].(string)
			if msg == "" {
				msg = "Inspection impossible."
			}
			return bad(msg)
		}
		fp, _ := out["empreinte"].(string)
		exp, _ := out["expire"].(float64)
		return c.target(map[string]any{"Inspected": fp, "Expire": int64(exp)})
	}
	if c.f("do") == "inspect-vnc" {
		// Inspection VeNCrypt : la passerelle borne l'accès sur les réseaux du compte relié à la
		// cible VNC (un compte est donc requis). L'empreinte lue est proposée à l'épinglage (do=pin),
		// qui écrit la même table machine_certs que les consoles web.
		code, out, err := c.call("/cible/empreinte-vnc", map[string]any{"Machine": c.id()})
		if err != nil {
			return err
		}
		if code != 200 {
			msg, _ := out["error"].(string)
			if msg == "" {
				msg = "Inspection impossible."
			}
			return bad(msg)
		}
		fp, _ := out["empreinte"].(string)
		exp, _ := out["expire"].(float64)
		return c.target(map[string]any{"Inspected": fp, "Expire": int64(exp)})
	}
	if c.f("do") == "pin" {
		fp := c.f("fingerprint")
		if _, err := confiance.ParseEmpreinte(fp); err != nil {
			return bad("Empreinte invalide.")
		}
		if err := c.change("cible.cert_epingle", fmt.Sprintf("%s : %s", old["name"], fp), c.sql(
			`INSERT INTO machine_certs(machine_id,fingerprint,pinned_by,pinned_at,cert_expires) VALUES(?,?,?,?,?)`, c.id(), fp, c.s.Name, time.Now().Unix(), c.num("expires"))); err != nil {
			return err
		}
		return c.done("Empreinte épinglée.", c.r.URL.Path)
	}
	if c.f("do") == "unpin" {
		fp := c.f("fingerprint")
		if err := c.change("cible.cert_retire", fmt.Sprintf("%s : %s", old["name"], fp), c.sql(
			`DELETE FROM machine_certs WHERE machine_id=? AND fingerprint=?`, c.id(), fp)); err != nil {
			return err
		}
		return c.done("Empreinte retirée.", c.r.URL.Path)
	}
	if c.f("do") == "coffre" {
		return c.coffreLier()
	}
	if c.f("do") == "creds" {
		// Identifiants saisis directement sur la fiche de la cible (SSH/VNC). Si la cible n'a pas
		// encore de compte relié, on en crée un et on le relie ; sinon on met à jour l'identifiant
		// (ce qui efface le secret, lié à l'identifiant) puis on pose le nouveau mot de passe.
		t, err := c.one(`SELECT name,host,kind,coalesce(account_id,0) AS account_id FROM machines WHERE id=?`, c.id())
		if err != nil {
			return err
		}
		kind := t["kind"].(string)
		if kind == "web" {
			return bad("Une cible web n'utilise pas d'identifiants : l'utilisateur s'authentifie sur la console de l'équipement.")
		}
		user := strings.TrimSpace(c.f("acc_user"))
		secret := c.r.PostFormValue("acc_secret")
		if kind == "ssh" && user == "" {
			return bad("Un identifiant est requis pour une cible SSH.")
		}
		if len(user) > 200 {
			return bad("Identifiant trop long.")
		}
		if len(secret) > 63 {
			return bad("Mot de passe trop long : UltraVNC accepte 63 octets.")
		}
		aid := t["account_id"].(int64)
		if aid == 0 && user == "" && secret == "" {
			return bad("Renseignez l'identifiant et/ou le mot de passe à enregistrer.")
		}
		if aid == 0 {
			if aid, err = c.creerCompteCible(t, user); err != nil {
				return err
			}
		} else {
			o, err := c.one(`SELECT username FROM accounts WHERE id=?`, aid)
			if err != nil {
				return err
			}
			ecrire := c.sql(`UPDATE accounts SET username=? WHERE id=?`, user, aid)
			if user != o["username"].(string) {
				// Le secret est scellé avec l'identifiant : en changer l'efface. Refusé tant qu'une
				// rotation est en attente, dont le secret deviendrait illisible. La condition est dans
				// l'écriture elle-même : une rotation peut démarrer à tout instant côté passerelle.
				ecrire = func(tx *sql.Tx) error {
					r, err := tx.ExecContext(c.ctx(), `UPDATE accounts SET username=?,secret_enc=NULL,coffre_fiche=0,coffre_sceau=NULL WHERE id=? AND secret_pending_enc IS NULL`, user, aid)
					if err != nil {
						return err
					}
					if n, _ := r.RowsAffected(); n != 1 {
						return bad("Une rotation de mot de passe est en attente pour ce compte : relancez-la avant de changer l'identifiant.")
					}
					return nil
				}
			}
			if err := c.change("compte.modifie", fmt.Sprintf("identifiant de %s", t["name"]), ecrire); err != nil {
				return err
			}
		}
		if secret != "" {
			code, _, e := c.call("/account/secret", map[string]any{"Account": aid, "Secret": secret})
			if e == nil && code != 200 {
				e = bad("La passerelle a refusé le mot de passe.")
			}
			if e != nil {
				return e
			}
		}
		return c.done("Identifiants enregistrés.", c.r.URL.Path)
	}
	m, err := c.machine()
	if err != nil {
		return err
	}
	if m.kind != old["kind"].(string) && old["liee"].(int64) == 1 {
		// Passer par le type « web », dont l'adresse se corrige ici, éviterait le motif et le code exigés pour
		// changer l'adresse d'un équipement dont le bastion détient le mot de passe.
		return bad("Le type d'un équipement qui a des identifiants enregistrés ne se change pas : créez un nouvel équipement.")
	}
	if m.host != old["host"].(string) && old["liee"].(int64) == 1 && (old["kind"].(string) != "web" || m.kind != "web") {
		// Un compte est relié : ses réseaux et son secret suivent l'adresse, et la passerelle seule peut les
		// changer. Une cible sans compte, ou une console web (dont la passerelle n'envoie aucun secret et
		// vérifie l'adresse à chaque ouverture), se corrige ici.
		return bad("Pour changer l'adresse, utilisez le bloc « Changer l'adresse » (motif et code de validation exigés).")
	}
	l := c.ids("group")
	avant, err := c.rows(`SELECT group_id FROM mgroup_members WHERE machine_id=?`, c.id())
	if err != nil {
		return err
	}
	var quittes []int64
	for _, x := range avant {
		if g := x["group_id"].(int64); !slices.Contains(l, g) {
			quittes = append(quittes, g)
		}
	}
	if err := c.allegerGroupes(quittes); err != nil {
		return err
	}
	detail := fmt.Sprintf("%s (%s), %s:%d, groupes : %s", m.name, m.kind, m.host, m.port, c.names("mgroups", l...))
	if m.dossier != "" {
		detail += ", dossier de transfert : " + m.dossier
	}
	if m.anciens {
		detail += ", anciens algorithmes SSH acceptés"
	}
	if m.vncChiffre {
		detail += ", VNC chiffré (VeNCrypt)"
	}
	if err := c.change("cible.modifiee", detail, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(c.ctx(), `UPDATE machines SET name=?,host=?,port=?,auth=?,allow_weak=?,kind=?,scheme=?,ultravnc=?,ssh_anciens=?,dossier=?,vnc_chiffre=? WHERE id=?`, m.name, m.host, m.port, m.auth, m.weak, m.kind, m.scheme, m.ultravnc, m.anciens, m.dossier, m.vncChiffre, c.id()); err != nil {
			return err
		}
		// Garder le port de service de la table par protocole en phase avec celui de la cible.
		switch m.kind {
		case "ssh":
			if _, err := tx.ExecContext(c.ctx(), `INSERT INTO machine_ssh(machine_id,port) VALUES(?1,?2) ON CONFLICT(machine_id) DO UPDATE SET port=?2`, c.id(), m.port); err != nil {
				return err
			}
		case "web":
			if _, err := tx.ExecContext(c.ctx(), `INSERT INTO machine_web(machine_id,port,enabled) VALUES(?1,?2,1) ON CONFLICT(machine_id) DO UPDATE SET port=?2`, c.id(), m.port); err != nil {
				return err
			}
		}
		return set(c.ctx(), tx, "mgroup_members", "machine_id", "group_id", c.id(), l)
	}); err != nil {
		return err
	}
	return c.done("Cible enregistrée.", c.r.URL.Path)
}

// targetRotate fait tourner le mot de passe du compte relié à une cible SSH. Le portail ne fait que
// relayer : il lit le motif et le code TOTP, appelle la passerelle (qui revérifie verrou, droit,
// TOTP frais et motif, change le mot de passe sur la cible, le vérifie et le re-scelle), puis pose
// un flash avec le résultat et revient à la fiche de la cible. Jamais de secret ici.
func (p *Portal) targetRotate(c *req) error {
	to := fmt.Sprintf("/targets/%d", c.id())
	flash := func(text string, isBad bool) error {
		c.say(text, isBad)
		http.Redirect(c.w, c.r, to, http.StatusSeeOther)
		return nil
	}
	if !c.p.Rotation {
		return flash("La rotation du mot de passe est désactivée sur ce bastion.", true)
	}
	motif := c.f("motif")
	if motif == "" {
		return flash("Indiquez un motif pour la rotation.", true)
	}
	code, out, err := c.callDelai("/account/rotate", map[string]any{"Machine": c.id(), "Code": c.f("code"), "Motif": motif, "Facteur": c.f("facteur")}, rotationDelai)
	if errors.Is(err, context.DeadlineExceeded) {
		return flash("La passerelle n'a pas encore répondu. La rotation continue peut-être : consultez le journal d'audit avant de relancer.", true)
	}
	if err != nil {
		return err
	}
	if code != 200 {
		msg, _ := out["error"].(string)
		if msg == "" {
			msg = "Rotation refusée par la passerelle."
		}
		return flash("Rotation refusée : "+msg+".", true)
	}
	if ok, _ := out["ok"].(bool); ok {
		return flash("Mot de passe changé sur la cible et vérifié par reconnexion.", false)
	}
	etat, _ := out["etat"].(string)
	raison, _ := out["raison"].(string)
	msg := "Rotation non effectuée : " + etat
	if raison != "" {
		msg += " (" + raison + ")"
	}
	return flash(msg+".", true)
}

// ---- Identifiants de la cible (le compte est scellé en coulisse par la passerelle)

// compteOptionnel lit les champs facultatifs de compte cible du formulaire de création de
// cible (préfixe acc_). Si tous sont vides, creer vaut false et rien n'est créé. Sinon il
// valide ces champs comme un compte normal, pour créer le compte en même temps que la cible.
func (c *req) compteOptionnel(m machine) (name, user, nets, secret string, creer bool, err error) {
	user = strings.TrimSpace(c.f("acc_user"))
	brut := strings.TrimSpace(c.f("acc_nets"))
	secret = c.r.PostFormValue("acc_secret")
	name = strings.TrimSpace(c.f("acc_name"))
	// Une cible SSH exige un identifiant DÈS SA CRÉATION : la passerelle en a besoin, et sans lui le
	// terminal refuse de s'ouvrir. On n'autorise donc pas la création d'une cible SSH sans identifiant
	// (le mot de passe, lui, peut être renseigné plus tard sur la fiche de la cible).
	if m.kind == "ssh" && user == "" {
		return "", "", "", "", false, bad("Un identifiant est requis pour une cible SSH.")
	}
	// Rien saisi (hors SSH) : pas de compte, la cible est créée seule.
	if user == "" && brut == "" && secret == "" && name == "" {
		return "", "", "", "", false, nil
	}
	if name == "" {
		name = m.name // le compte reprend le nom de la cible par défaut (invisible pour l'utilisateur).
	}
	if len(name) > 64 {
		return "", "", "", "", false, bad("Nom de cible trop long pour nommer le compte.")
	}
	if len(user) > 200 {
		return "", "", "", "", false, bad("Identifiant trop long.")
	}
	if m.kind == "ssh" && user == "" {
		return "", "", "", "", false, bad("Un identifiant est requis pour une cible SSH.")
	}
	if len(secret) > 63 {
		return "", "", "", "", false, bad("Mot de passe trop long : UltraVNC accepte 63 octets.")
	}
	nets, err = reseauDepuisHote(m.host, brut)
	if err != nil {
		return "", "", "", "", false, err
	}
	return name, user, nets, secret, true, nil
}

// reseauDepuisHote donne les réseaux autorisés d'un compte. Si champ est vide, il les déduit de
// l'hôte : l'adresse exacte (/32 ou /128) quand c'est une IP, plus stricte qu'une plage ; pour un
// nom DNS, un réseau explicite est demandé. Sinon il valide le champ fourni (une ou plusieurs
// plages CIDR, /16 au plus).
func reseauDepuisHote(host, champ string) (string, error) {
	champ = strings.TrimSpace(champ)
	if champ == "" {
		if a, e := netip.ParseAddr(host); e == nil {
			return netip.PrefixFrom(a, a.BitLen()).Masked().String(), nil
		}
		return "", bad("Hôte en nom DNS : indiquez le réseau autorisé (ex. 10.0.10.0/24).")
	}
	var l []string
	for _, s := range strings.FieldsFunc(champ, func(r rune) bool { return strings.ContainsRune(", ;\r\n\t", r) }) {
		n, e := netip.ParsePrefix(s)
		if e != nil {
			return "", bad("Réseau invalide : " + s + ". Exemple : 10.0.10.0/24.")
		}
		if (n.Addr().Is4() && n.Bits() < 16) || (n.Addr().Is6() && n.Bits() < 48) {
			return "", bad("Réseau trop large : " + s + ". Limitez-le à /16 au plus.")
		}
		l = append(l, n.Masked().String())
	}
	return strings.Join(l, " "), nil
}

// ---- Plages horaires

var days = []string{"Lundi", "Mardi", "Mercredi", "Jeudi", "Vendredi", "Samedi", "Dimanche"}

func (p *Portal) timeframesPage(c *req) error {
	l, err := c.rows(`SELECT t.id AS id,t.name AS name,(SELECT count(*) FROM grants WHERE timeframe_id=t.id) AS n FROM timeframes t ORDER BY t.name`)
	if err != nil {
		return err
	}
	return c.render("timeframes", "timeframes", "Plages horaires", "Une session ouverte est coupée à la fin de la plage.", map[string]any{"Rows": l})
}

func (p *Portal) timeframesPost(c *req) error {
	n, err := c.label("name")
	if err != nil {
		return err
	}
	if err := c.change("plage.creee", n, c.sql(`INSERT INTO timeframes(name,hours) VALUES(?,'0,0,0,0,0,0,0')`, n)); err != nil {
		return err
	}
	return c.done("Plage créée, vide pour l'instant. Ouvrez-la pour choisir les heures.", "/timeframes")
}

type cell struct {
	Key, Name string
	On        bool
}

type hourLine struct {
	Day   string
	Cells []cell
}

func (p *Portal) timeframePage(c *req) error {
	t, err := c.one(`SELECT id,name,hours FROM timeframes WHERE id=?`, c.id())
	if err != nil {
		return err
	}
	masks := strings.Split(t["hours"].(string), ",")
	var grid []hourLine
	for d, day := range days {
		var m uint64
		if d < len(masks) {
			m, _ = strconv.ParseUint(masks[d], 10, 24)
		}
		l := hourLine{Day: day}
		for h := range 24 {
			l.Cells = append(l.Cells, cell{fmt.Sprintf("%d-%d", d, h), fmt.Sprintf("%s, de %d h à %d h", day, h, h+1), m&(1<<h) != 0})
		}
		grid = append(grid, l)
	}
	hours := make([]int, 24)
	for i := range hours {
		hours[i] = i
	}
	return c.render("timeframe", "timeframes", t["name"].(string), "Heure du serveur : "+time.Now().Format("15:04"), map[string]any{"T": t, "Grid": grid, "Hours": hours})
}

func (p *Portal) timeframePost(c *req) error {
	n, err := c.label("name")
	if err != nil {
		return err
	}
	if c.f("do") == "delete" {
		if err := c.change("plage.supprimee", n, c.sql(`DELETE FROM timeframes WHERE id=?`, c.id())); err != nil {
			return err
		}
		return c.done("Plage supprimée.", "/timeframes")
	}
	masks := make([]string, 7)
	c.r.ParseForm()
	for d := range 7 {
		m := 0
		for h := range 24 {
			if slices.Contains(c.r.PostForm["h"], fmt.Sprintf("%d-%d", d, h)) {
				m |= 1 << h
			}
		}
		masks[d] = strconv.Itoa(m)
	}
	v := strings.Join(masks, ",")
	if err := c.change("plage.modifiee", n+" : "+v, c.sql(`UPDATE timeframes SET name=?,hours=? WHERE id=?`, n, v, c.id())); err != nil {
		return err
	}
	return c.done("Plage enregistrée.", c.r.URL.Path)
}

// ---- Autorisations

const grantSQL = `SELECT g.id AS id,g.name AS name,g.enabled AS enabled,g.ugroup_id AS ugroup_id,g.mgroup_id AS mgroup_id,coalesce(g.account_id,0) AS account_id,
 g.timeframe_id AS timeframe_id,g.features AS features,g.need_reason AS need_reason,g.need_mfa AS need_mfa,
 g.record AS record,g.max_min AS max_min,g.idle_min AS idle_min,u.name AS ugroup,m.name AS mgroup,coalesce(a.name,'') AS account,t.name AS timeframe
FROM grants g JOIN ugroups u ON u.id=g.ugroup_id JOIN mgroups m ON m.id=g.mgroup_id JOIN timeframes t ON t.id=g.timeframe_id LEFT JOIN accounts a ON a.id=g.account_id`

func (p *Portal) grantsPage(c *req) error {
	l, err := c.rows(grantSQL + ` ORDER BY g.name`)
	if err != nil {
		return err
	}
	return c.render("grants", "grants", "Autorisations", "Sans autorisation, tout accès est refusé.", map[string]any{"Rows": l})
}

// L'identifiant 0 sert à créer.
func (p *Portal) grantPage(c *req) error {
	g := row{"id": int64(0), "name": "", "enabled": int64(1), "ugroup_id": int64(0), "mgroup_id": int64(0), "account_id": int64(0), "timeframe_id": int64(2),
		"features": int64(0), "need_reason": int64(1), "need_mfa": int64(0), "record": int64(1), "max_min": int64(120), "idle_min": int64(15)}
	title, sub := "Nouvelle autorisation", "Par défaut : lecture seule, motif obligatoire, session enregistrée"
	var err error
	if c.id() != 0 {
		if g, err = c.one(grantSQL+` WHERE g.id=?`, c.id()); err != nil {
			return err
		}
		title, sub = g["name"].(string), "Autorisation"
	}
	d := map[string]any{"G": g, "Features": featureNames}
	for k, t := range map[string]string{"UGroups": "ugroups", "MGroups": "mgroups", "Timeframes": "timeframes"} {
		if d[k], err = c.rows(`SELECT id,name FROM ` + t + ` ORDER BY name`); err != nil {
			return err
		}
	}
	return c.render("grant", "grants", title, sub, d)
}

func null(n int64) any {
	if n == 0 {
		return nil
	}
	return n
}

func (p *Portal) grantPost(c *req) error {
	id := c.id()
	if c.f("do") == "delete" {
		g, err := c.one(`SELECT name FROM grants WHERE id=?`, id)
		if err != nil {
			return err
		}
		if err := c.change("autorisation.supprimee", g["name"].(string), c.sql(`DELETE FROM grants WHERE id=?`, id)); err != nil {
			return err
		}
		return c.done("Autorisation supprimée, les sessions en cours sont coupées.", "/grants")
	}
	name, err := c.label("name")
	if err != nil {
		return err
	}
	var f access.Features
	for _, x := range featureNames {
		if x.Ready && c.on(fmt.Sprintf("f%d", x.Bit)) {
			f |= x.Bit
		}
	}
	if f.Has(access.CtrlAltDel) && !f.Has(access.Input) {
		return bad("Ctrl+Alt+Suppr demande aussi le clavier et la souris.")
	}
	// Le déblocage exceptionnel est une condition de l'autorisation (pas une fonction VNC) : il
	// permet, sur MFA renouvelé, de lever la plage horaire de cette autorisation.
	if c.on("breakglass") {
		f |= access.BreakGlass
	}
	args := []any{name, c.on("enabled"), c.num("ugroup"), c.num("mgroup"), null(c.num("account")), c.num("timeframe"), int64(f),
		c.on("reason"), c.on("mfa"), c.on("record"), c.num("max"), c.num("idle")}
	event := "autorisation.modifiee"
	q := `UPDATE grants SET name=?,enabled=?,ugroup_id=?,mgroup_id=?,account_id=?,timeframe_id=?,features=?,need_reason=?,need_mfa=?,record=?,max_min=?,idle_min=? WHERE id=?`
	if id == 0 {
		event = "autorisation.creee"
		q = `INSERT INTO grants(name,enabled,ugroup_id,mgroup_id,account_id,timeframe_id,features,need_reason,need_mfa,record,max_min,idle_min) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`
	} else {
		args = append(args, id)
	}
	detail := fmt.Sprintf("%s : %s vers %s, compte %s, plage %s, droits : %s, motif : %s, TOTP : %s, enregistrée : %s, %d min au plus, coupure après %d min, active : %s",
		name, c.names("ugroups", c.num("ugroup")), c.names("mgroups", c.num("mgroup")), c.names("accounts", c.num("account")), c.names("timeframes", c.num("timeframe")),
		strings.Join(features(f), ", "), yes(c.on("reason")), yes(c.on("mfa")), yes(c.on("record")), c.num("max"), c.num("idle"), yes(c.on("enabled")))
	if err := c.change(event, detail, c.sql(q, args...)); err != nil {
		return err
	}
	return c.done("Autorisation enregistrée.", "/grants")
}

// ---- Rôles

type roleCol struct {
	Role  row
	Level int64
}

type roleLine struct {
	Key, Name string
	Cols      []roleCol
}

func (p *Portal) rolesPage(c *req) error {
	rs, err := c.rows(`SELECT id,name,(SELECT count(*) FROM user_roles WHERE role_id=roles.id) AS n,`+isFull+` AS full,
 EXISTS(SELECT 1 FROM user_roles WHERE role_id=roles.id AND user_id=?) AS mine FROM roles ORDER BY id`, c.s.UserID)
	if err != nil {
		return err
	}
	l, err := c.rows(`SELECT role_id,perm,level FROM role_perms`)
	if err != nil {
		return err
	}
	lv := map[string]int64{}
	for _, x := range l {
		lv[fmt.Sprintf("%d %s", x["role_id"], x["perm"])] = x["level"].(int64)
	}
	var grid []roleLine
	for _, pm := range permNames {
		x := roleLine{Key: pm.Key, Name: pm.Name}
		for _, r := range rs {
			x.Cols = append(x.Cols, roleCol{r, lv[fmt.Sprintf("%d %s", r["id"], pm.Key)]})
		}
		grid = append(grid, x)
	}
	return c.render("roles", "roles", "Rôles", "Le rôle dit ce qu'on administre dans le bastion. Il ne donne accès à aucun équipement.", map[string]any{"Roles": rs, "Grid": grid})
}

func (p *Portal) rolesPost(c *req) error {
	if c.f("do") == "create" {
		n, err := c.label("name")
		if err != nil {
			return err
		}
		if err := c.change("role.cree", n, c.sql(`INSERT INTO roles(name) VALUES(?)`, n)); err != nil {
			return err
		}
		return c.done("Rôle créé, sans aucune permission.", "/roles")
	}
	id := c.num("id")
	r, err := c.one(`SELECT name,`+isFull+` AS full,EXISTS(SELECT 1 FROM user_roles WHERE role_id=roles.id AND user_id=?) AS mine FROM roles WHERE id=?`, c.s.UserID, id)
	if err != nil {
		return err
	}
	if r["mine"].(int64) != 0 {
		return bad("Personne ne modifie un rôle qu'il porte lui-même.")
	}
	if r["full"].(int64) != 0 {
		return bad("Le rôle d'administrateur complet n'est pas modifiable.")
	}
	name := r["name"].(string)
	if c.f("do") == "delete" {
		if err := c.change("role.supprime", name, func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(c.ctx(), `DELETE FROM roles WHERE id=?`, id); err != nil {
				return err
			}
			return checkRoles(c.ctx(), tx, true)
		}); err != nil {
			return err
		}
		return c.done("Rôle supprimé.", "/roles")
	}
	detail := name + " :"
	for _, pm := range permNames {
		if l := c.num("p-" + pm.Key); l > 0 {
			detail += fmt.Sprintf(" %s=%d", pm.Key, l)
		}
	}
	if err := c.change("role.modifie", detail, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(c.ctx(), `DELETE FROM role_perms WHERE role_id=?`, id); err != nil {
			return err
		}
		for _, pm := range permNames {
			if l := c.num("p-" + pm.Key); l > 0 {
				if _, err := tx.ExecContext(c.ctx(), `INSERT INTO role_perms VALUES(?,?,?)`, id, pm.Key, l); err != nil {
					return err
				}
			}
		}
		return checkRoles(c.ctx(), tx, true)
	}); err != nil {
		return err
	}
	return c.done("Rôle enregistré.", "/roles")
}
