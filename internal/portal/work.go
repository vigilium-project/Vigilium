package portal

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/vigilium-project/vigilium/internal/access"
	"github.com/vigilium-project/vigilium/internal/gateway"
)

func (p *Portal) home(c *req) error {
	to := "/password"
	switch {
	case c.perms["sessions"] > 0:
		to = "/dashboard"
	case c.perms["connect"] > 0:
		to = "/access"
	case c.perms["audit"] > 0:
		to = "/audit"
	}
	http.Redirect(c.w, c.r, to, http.StatusSeeOther)
	return nil
}

func (p *Portal) state() chainState {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.chain
}

func (p *Portal) dashboard(c *req) error {
	st, err := c.one(`SELECT (SELECT count(*) FROM vnc_sessions WHERE ended IS NULL) AS open,
 (SELECT count(*) FROM machines) AS machines,
 (SELECT count(*) FROM users WHERE disabled=0) AS users,
 (SELECT count(*) FROM throttle WHERE until>unixepoch()) AS blocked`)
	if err != nil {
		return err
	}
	open, err := c.rows(sessionSQL + ` WHERE ended IS NULL ORDER BY id DESC`)
	if err != nil {
		return err
	}
	watch := []row{} // le détail du journal demande le droit de le lire
	if c.perms["audit"] > 0 {
		if watch, err = c.rows(`SELECT ts,actor,ip,event,detail FROM audit WHERE event IN
 ('connexion.refusee','connexion.administrateur_complet','session.refusee','session.echec','acces.refuse') OR event LIKE 'autorisation.%' OR event LIKE 'role%' OR event LIKE 'console.%' ORDER BY id DESC LIMIT 8`); err != nil {
			return err
		}
	}
	return c.render("dashboard", "dashboard", "Tableau de bord", time.Now().Format("02/01/2006, 15:04"),
		map[string]any{"Stats": st, "Open": open, "Watch": watch, "Chain": p.state()})
}

// mine liste les accès de l'utilisateur ?1. La colonne favorite (0/1) vient d'un LEFT JOIN
// sur favorites : c'est un marque-page PUREMENT VISUEL ET PERSONNEL qui n'accorde AUCUN droit.
// La jointure ne filtre donc rien et n'élargit jamais les accès : access.Check reste la seule
// porte. Paramètres numérotés (?1 = user_id) pour que mineOne puisse ajouter g.id/m.id en ?2/?3.
const mine = `SELECT g.id AS grant_id,g.name AS grant_name,m.id AS machine_id,m.name AS machine,m.host AS host,m.auth AS auth,m.kind AS kind,m.ultravnc AS ultravnc,mg.id AS mgroup_id,mg.name AS mgroup,
 coalesce(a.name,'') AS account,g.features AS features,
 g.need_reason OR EXISTS(SELECT 1 FROM mgroup_members x JOIN mgroups q ON q.id=x.group_id WHERE x.machine_id=m.id AND q.need_reason) AS need_reason,
 g.need_mfa OR EXISTS(SELECT 1 FROM mgroup_members x JOIN mgroups q ON q.id=x.group_id WHERE x.machine_id=m.id AND q.need_mfa) AS need_mfa,
 g.max_min AS max_min,g.record AS record,t.name AS timeframe,t.hours AS hours,
 (f.user_id IS NOT NULL) AS favorite,
 coalesce((SELECT max(b.expires) FROM breakglass b WHERE b.user_id=?1 AND b.grant_id=g.id AND b.machine_id=m.id AND b.expires>unixepoch()),0) AS debloque
FROM grants g JOIN ugroup_members um ON um.group_id=g.ugroup_id AND um.user_id=?1
JOIN mgroups mg ON mg.id=g.mgroup_id JOIN mgroup_members mm ON mm.group_id=g.mgroup_id
JOIN machines m ON m.id=mm.machine_id JOIN timeframes t ON t.id=g.timeframe_id
LEFT JOIN accounts a ON a.id=g.account_id
LEFT JOIN favorites f ON f.user_id=?1 AND f.grant_id=g.id AND f.machine_id=m.id WHERE g.enabled=1`

func (p *Portal) accessPage(c *req) error {
	// Les favoris s'affichent d'abord (favorite DESC), puis l'ordre habituel par nom.
	l, err := c.rows(mine+` ORDER BY favorite DESC,m.name,g.name`, c.s.UserID)
	if err != nil {
		return err
	}
	f, groupes, protos := filtresAcces(c.r.URL.Query(), l)
	out := []row{}
	for _, r := range l {
		if !retenu(f, r) {
			continue
		}
		// Hors plage, un déblocage exceptionnel est proposé si l'autorisation porte cette fonction. Une
		// fois posé, l'accès s'ouvre jusqu'à son échéance. access.Check tranche à l'ouverture.
		plage := access.InHours(r["hours"].(string), time.Now())
		permis := access.Features(r["features"].(int64)).Has(access.BreakGlass)
		r["exception"] = !plage && permis && r["debloque"].(int64) > 0
		r["open"] = plage || r["exception"].(bool)
		r["bg"] = !r["open"].(bool) && permis
		r["proto"] = protocole(r["kind"].(string))
		out = append(out, r)
	}
	// Ses consoles ouvertes comptent dans son plafond : elle les voit et les ferme ici.
	consoles, err := c.rows(`SELECT id,machine_name,started FROM vnc_sessions WHERE web=1 AND ended IS NULL AND kill=0 AND user_name=? ORDER BY id`, c.s.Name)
	if err != nil {
		return err
	}
	return c.render("access", "access", "Mes accès", "Seuls les équipements autorisés pour vos groupes sont affichés.", map[string]any{
		"Rows": out, "Total": len(l), "Filtre": f, "Filtres": len(f) > 0, "Favoris": puceAcces(f, "favoris", "1", "Favoris"),
		"Groupes": groupes, "Protos": protos, "Conditions": conditions(out), "Consoles": consoles})
}

// puce est un choix de filtre. Son lien garde les autres filtres ; cliquer le choix en cours le retire.
type puce struct {
	Nom, URL string
	Choisi   bool
}

func puceAcces(f url.Values, cle, valeur, nom string) puce {
	u := maps.Clone(f)
	choisi := f.Get(cle) == valeur
	if choisi {
		u.Del(cle)
	} else {
		u.Set(cle, valeur)
	}
	return puce{nom, strings.TrimSuffix("/access?"+u.Encode(), "?"), choisi}
}

// filtresAcces garde, de l'adresse, les seuls filtres qui ont un sens pour la liste l, déjà limitée aux
// accès de la personne. Groupes et protocoles proposés viennent de cette liste : le nom ou l'existence
// d'un groupe non autorisé ne se devine donc pas, une valeur inconnue étant ignorée comme les autres.
func filtresAcces(v url.Values, l []row) (f url.Values, groupes, protos []puce) {
	f = url.Values{}
	if q := strings.TrimSpace(v.Get("q")); q != "" {
		f.Set("q", q)
	}
	if v.Get("favoris") == "1" {
		f.Set("favoris", "1")
	}
	noms, kinds := map[string]string{}, map[string]string{}
	for _, r := range l {
		noms[fmt.Sprint(r["mgroup_id"])] = r["mgroup"].(string)
		kinds[r["kind"].(string)] = protocole(r["kind"].(string))
	}
	for cle, choix := range map[string]map[string]string{"groupe": noms, "proto": kinds} {
		if x := v.Get(cle); choix[x] != "" {
			f.Set(cle, x)
		}
	}
	puces := func(cle string, choix map[string]string) (p []puce) {
		for valeur, nom := range choix {
			p = append(p, puceAcces(f, cle, valeur, nom))
		}
		slices.SortFunc(p, func(a, b puce) int {
			return cmp.Or(strings.Compare(strings.ToLower(a.Nom), strings.ToLower(b.Nom)), strings.Compare(a.URL, b.URL))
		})
		return
	}
	return f, puces("groupe", noms), puces("proto", kinds)
}

// retenu dit si l'accès r passe tous les filtres.
func retenu(f url.Values, r row) bool {
	return (!f.Has("favoris") || r["favorite"] == int64(1)) &&
		(!f.Has("groupe") || f.Get("groupe") == fmt.Sprint(r["mgroup_id"])) &&
		(!f.Has("proto") || f.Get("proto") == r["kind"]) &&
		strings.Contains(strings.ToLower(fmt.Sprint(r["machine"], " ", r["host"], " ", r["mgroup"])), strings.ToLower(f.Get("q")))
}

func protocole(kind string) string {
	switch kind {
	case "ssh":
		return "SSH"
	case "web":
		return "Web"
	}
	return "VNC"
}

// conditions résume ce que la passerelle exige et garde pour les accès affichés, sans rien promettre de
// plus : une condition qui ne vaut que pour certains le dit. Une session VNC ou SSH est enregistrée si
// l'autorisation le demande, ou pendant un déblocage (access.Check) ; une console web ne l'est jamais, son
// relevé au journal en tient lieu.
func conditions(l []row) (out []string) {
	n, total := map[string]int{}, map[string]int{"motif": len(l), "code": len(l)}
	for _, r := range l {
		k := protocole(r["kind"].(string))
		total[k]++
		if r["record"] == int64(1) || r["exception"] == true {
			n[k]++
		}
		if r["need_reason"] == int64(1) {
			n["motif"]++
		}
		if r["need_mfa"] == int64(1) {
			n["code"]++
		}
	}
	dire := func(cle, texte string) {
		if n[cle] == 0 {
			return
		}
		if n[cle] < total[cle] {
			texte += fmt.Sprintf(" (%d accès sur %d)", n[cle], total[cle])
		}
		out = append(out, texte)
	}
	dire("motif", "Motif obligatoire")
	dire("code", "Code redemandé à la connexion")
	if n["SSH"] > 0 && n["SSH"] == total["SSH"] && n["VNC"] > 0 && n["VNC"] == total["VNC"] {
		out = append(out, "Sessions SSH et VNC enregistrées")
	} else {
		dire("SSH", "Sessions SSH enregistrées")
		dire("VNC", "Sessions VNC enregistrées")
	}
	if total["Web"] > 0 {
		out = append(out, "Consoles web journalisées (sans vidéo)")
	}
	return
}

// favori bascule l'étoile « favori » de l'utilisateur courant sur un de ses accès (couple
// autorisation+cible), puis revient sur la page des accès.
//
// PUREMENT VISUEL ET PERSONNEL : un favori n'accorde AUCUN droit. Ce n'est PAS une fonction
// d'accès ; il n'y a donc rien à exiger côté passerelle (access.Check reste la seule porte) et
// il ne crée aucune autorisation. Comme c'est cosmétique, l'action n'est pas journalisée.
// On n'enregistre qu'un couple réellement autorisé (contrôle par mineOne), ce qui n'élargit
// jamais les droits : c'est seulement l'ensemble déjà visible sur « Mes accès ».
func (p *Portal) favori(c *req) error {
	grant, machine := c.num("grant"), c.num("machine")
	if _, err := c.mineOne(grant, machine); err != nil {
		return err
	}
	// Bascule : on supprime le favori s'il existe, sinon on l'ajoute.
	res, err := c.p.db.ExecContext(c.ctx(),
		`DELETE FROM favorites WHERE user_id=? AND grant_id=? AND machine_id=?`, c.s.UserID, grant, machine)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		if _, err := c.p.db.ExecContext(c.ctx(),
			`INSERT INTO favorites(user_id,grant_id,machine_id) VALUES(?,?,?)`, c.s.UserID, grant, machine); err != nil {
			return err
		}
	}
	http.Redirect(c.w, c.r, "/access", http.StatusSeeOther)
	return nil
}

func (c *req) mineOne(grant, machine int64) (row, error) {
	l, err := c.rows(mine+` AND g.id=?2 AND m.id=?3`, c.s.UserID, grant, machine)
	if err != nil {
		return nil, err
	}
	if len(l) == 0 {
		return nil, bad("Cet accès n'existe pas ou n'est plus autorisé.")
	}
	return l[0], nil
}

func (c *req) queried() (row, error) {
	q := c.r.URL.Query()
	g, _ := strconv.ParseInt(q.Get("grant"), 10, 64)
	m, _ := strconv.ParseInt(q.Get("machine"), 10, 64)
	return c.mineOne(g, m)
}

func (p *Portal) vncPage(c *req) error {
	r, err := c.queried()
	if err != nil {
		return err
	}
	return p.write(c.w, 200, "vnc", map[string]any{"R": r, "Replay": int64(0)})
}

// sshPage affiche le terminal SSH d'une cible autorisée (même modèle que vncPage). La CSP de cette
// page est assouplie sur le SEUL style-src ('unsafe-inline') : xterm.js injecte au runtime des
// feuilles <style> (dimensions des cellules, thème) calculées dynamiquement, qu'un style-src 'self'
// strict bloquerait, cassant le rendu du terminal. script-src reste 'self' (aucun script inline ;
// xterm 5.5 n'offre pas de nonce). Décision contestable, notée pour le mémoire : variante plus
// stricte possible = style-src-elem 'self' 'unsafe-inline' (écarte les attributs style="" en ligne),
// non retenue ici pour la compatibilité navigateur et faute de pouvoir la valider sans la VM.
func (p *Portal) sshPage(c *req) error {
	r, err := c.queried()
	if err != nil {
		return err
	}
	c.w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self' data:; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
	// Affichage seulement : la passerelle contrôle le sceau de la validation et tient le journal.
	cle, err := c.one(`SELECT EXISTS(SELECT 1 FROM ssh_host_keys WHERE machine_id=? AND valide_le<>0) AS validee`, r["machine_id"])
	if err != nil {
		return err
	}
	return p.write(c.w, 200, "ssh", map[string]any{"R": r, "Validee": cle["validee"] == int64(1)})
}

// ticket demande à la passerelle un ticket d'ouverture VNC ou SSH. Elle seule décide, vérifie le code et
// scelle le ticket : le portail transmet, et dit pourquoi elle refuse.
func (p *Portal) ticket(c *req) error {
	jeton, refus, err := c.ouvrirAcces(false)
	if err != nil {
		return err
	}
	if refus != "" {
		reply(c.w, http.StatusForbidden, map[string]string{"error": refus})
		return nil
	}
	reply(c.w, http.StatusOK, map[string]string{"ticket": jeton})
	return nil
}

// ouvrirAcces présente à la passerelle le motif et le facteur du formulaire. Il rend un jeton à usage
// unique et de très courte vie, ou le message de refus à montrer.
func (c *req) ouvrirAcces(console bool) (jeton, refus string, err error) {
	code, out, err := c.call("/acces/ouvrir", map[string]any{"Console": console, "Machine": c.num("machine"), "Grant": c.num("grant"),
		"Motif": c.f("reason"), "Code": c.f("code"), "Facteur": c.f("facteur")})
	if err != nil {
		return "", "", err
	}
	if code != http.StatusOK {
		return "", texteRefus(code, out, "Code TOTP refusé. Attendez le code suivant et réessayez."), nil
	}
	jeton, _ = out["jeton"].(string)
	if jeton == "" {
		return "", "", errors.New("passerelle : réponse sans jeton")
	}
	return jeton, "", nil
}

// ---- Déblocage exceptionnel hors plage horaire (« bris de glace »)
//
// Garde-fous (voir aussi access.Check et la table breakglass) : il ne lève QUE la plage horaire,
// jamais le motif ; il exige un MFA RENOUVELÉ au moment du déblocage ; il est BORNÉ
// (gateway.DeblocageDuree) ; il force l'enregistrement de la session ; il est JOURNALISÉ comme exceptionnel ;
// et il n'est offert que par les autorisations portant la fonction access.BreakGlass. La décision
// est prise par la passerelle, qui vérifie le facteur elle-même, inscrit le journal et scelle la ligne : une
// ligne écrite ici ne vaudrait rien.

func (p *Portal) breakGlassPage(c *req) error {
	r, err := c.queried()
	if err != nil {
		return err
	}
	if !access.Features(r["features"].(int64)).Has(access.BreakGlass) {
		return bad("Cette autorisation n'autorise pas le déblocage exceptionnel.")
	}
	if access.InHours(r["hours"].(string), time.Now()) {
		return c.done("Vous êtes déjà dans la plage horaire : aucun déblocage n'est nécessaire.", "/access")
	}
	fr, err := c.frais()
	if err != nil {
		return err
	}
	return c.render("breakglass", "access", "Déblocage exceptionnel", "Hors plage horaire, à utiliser exceptionnellement et sous votre responsabilité.", map[string]any{"R": r, "Min": int(gateway.DeblocageDuree.Minutes()), "Frais": fr})
}

func (p *Portal) breakGlassPost(c *req) error {
	code, out, err := c.call("/acces/debloquer", map[string]any{"Machine": c.num("machine"), "Grant": c.num("grant"),
		"Motif": c.f("reason"), "Code": c.f("code"), "Facteur": c.f("facteur")})
	if err != nil {
		return err
	}
	if code != http.StatusOK {
		return bad(texteRefus(code, out, "Code TOTP refusé. Le déblocage exige un code d'authentification valable et récent."))
	}
	if out["inutile"] == true {
		return c.done("Vous êtes déjà dans la plage horaire : aucun déblocage n'est nécessaire.", "/access")
	}
	suite := "La session sera enregistrée."
	if r, e := c.mineOne(c.num("grant"), c.num("machine")); e == nil && r["kind"] == "web" {
		suite = "Chaque page et chaque action seront inscrites au journal."
	}
	return c.done(fmt.Sprintf("Accès débloqué pour %d minutes. %s", int(gateway.DeblocageDuree.Minutes()), suite), "/access")
}

// ---- Sessions, relecture, journal

const sessionSQL = `SELECT id,user_name,machine_name,account_name,grant_name,ip,features,reason,started,ended,end_reason,recording,kill,hold,web FROM vnc_sessions`

func (p *Portal) sessionsPage(c *req) error {
	if c.perms["sessions"] == 0 && c.perms["recordings"] == 0 {
		return errForbidden
	}
	l, err := c.rows(sessionSQL + ` ORDER BY ended IS NOT NULL,id DESC LIMIT 200`)
	if err != nil {
		return err
	}
	return c.render("sessions", "sessions", "Sessions", "Les 200 dernières sessions.", map[string]any{"Rows": l})
}

func (p *Portal) kill(c *req) error {
	id := c.num("id")
	if err := c.change("session.coupee", fmt.Sprintf("n° %d", id), func(tx *sql.Tx) error {
		res, err := tx.ExecContext(c.ctx(), `UPDATE vnc_sessions SET kill=1 WHERE id=? AND ended IS NULL`, id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return bad("Cette session est déjà terminée.")
		}
		return nil
	}); err != nil {
		return err
	}
	return c.done("Coupure demandée, effective en quelques secondes.", "/sessions")
}

// hold gèle ou dégèle l'enregistrement d'une session terminée pour qu'il échappe à la
// suppression automatique après la durée de conservation. C'est une écriture : elle demande
// le droit « sessions » ou « recordings » au niveau édition.
func (p *Portal) hold(c *req) error {
	if c.perms["sessions"] < access.Edit && c.perms["recordings"] < access.Edit {
		return errForbidden
	}
	id := c.num("id")
	geler := c.on("hold")
	event, v := "enregistrement.degele", int64(0)
	if geler {
		event, v = "enregistrement.gele", int64(1)
	}
	if err := c.change(event, fmt.Sprintf("n° %d", id), func(tx *sql.Tx) error {
		res, err := tx.ExecContext(c.ctx(), `UPDATE vnc_sessions SET hold=? WHERE id=? AND ended IS NOT NULL AND recording<>''`, v, id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return bad("Session introuvable, encore en cours, ou sans enregistrement.")
		}
		return nil
	}); err != nil {
		return err
	}
	if geler {
		return c.done("Enregistrement gelé : il ne sera pas supprimé automatiquement.", "/sessions")
	}
	return c.done("Enregistrement dégelé : il pourra de nouveau être supprimé après la durée de conservation.", "/sessions")
}

// baseEcrit dit si la base accepte une écriture, sans rien changer : l'essai est annulé.
func (p *Portal) baseEcrit(ctx context.Context) bool {
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return false
	}
	defer tx.Rollback()
	_, err = tx.ExecContext(ctx, `UPDATE smtp SET id=id WHERE id=1`)
	return err == nil
}

// supervision montre l'occupation des enregistrements et l'espace disque. Le dossier des
// enregistrements n'est lisible que par la passerelle (0700) : le portail l'interroge par la
// socket. Si la passerelle ne répond pas, la page s'affiche quand même, sans les chiffres.
func (p *Portal) supervision(c *req) error {
	if c.perms["sessions"] < access.View && c.perms["recordings"] < access.View {
		return errForbidden
	}
	d := map[string]any{"OK": false, "Err": "", "Nombre": 0, "Taille": "", "Libre": "", "Jours": 0, "Purge": false,
		"Version": "", "Installe": int64(0), "Controle": int64(0), "Verdict": "",
		"MajConnu": false, "MajSecurite": 0, "MajTotal": 0, "MajCalcule": int64(0),
		"GwOK": false, "LibreBas": false, "Chain": p.state(),
		"CertBastion": int64(0), "CertBastionProche": false, "CertsExpirants": []row{},
		"BaseOK": p.baseEcrit(c.ctx()), "Serveur": []verif{}, "ServeurAt": int64(0)}
	// Services et heure du système : contrôlés en root sur le serveur, le portail ne fait que lire. Le
	// constat nomme des services et des sources de temps, donc la page ne le montre qu'à l'administrateur
	// complet ; les autres ne voient que l'état.
	if v := p.verifsServeur(); v != nil {
		var l []verif
		for _, x := range v.Points {
			if x.Nom == "Services" || x.Nom == "Heure du serveur" {
				l = append(l, x)
			}
		}
		d["Serveur"], d["ServeurAt"] = l, v.Calcule
	}
	d["Version"], d["Installe"] = p.installee()
	if e := p.etat(); e != nil {
		d["Controle"], d["Verdict"] = e.Controle, e.Verdict
	}
	if m := p.majSysteme(); m != nil {
		d["MajConnu"], d["MajSecurite"], d["MajTotal"], d["MajCalcule"] = true, m.Securite, m.Total, m.Calcule
	}
	switch code, out, err := c.call("/stockage", map[string]any{}); {
	case err != nil:
		d["Err"] = "Passerelle injoignable : information de stockage momentanément indisponible."
	case code != http.StatusOK:
		d["Err"] = "Information de stockage indisponible."
	default:
		jours := int(jnum(out["jours"]))
		libres := uint64(jnum(out["libres"]))
		d["OK"] = true
		d["GwOK"] = true
		d["Nombre"] = int(jnum(out["nombre"]))
		d["Taille"] = humanBytes(uint64(jnum(out["octets"])))
		d["Libre"] = humanBytes(libres)
		d["LibreBas"] = libres < 2<<30 // moins de 2 Gio libres : espace disque à surveiller
		d["Jours"] = jours
		d["Purge"] = jours > 0
	}
	// Certificats proches de l'expiration : le certificat TLS du bastion lui-même et les empreintes
	// épinglées des cibles (seuil 30 jours ; les déjà expirés sont inclus).
	seuil := time.Now().Add(30 * 24 * time.Hour).Unix()
	if p.CertExpiry != nil {
		if t := p.CertExpiry(); !t.IsZero() {
			d["CertBastion"] = t.Unix()
			d["CertBastionProche"] = t.Unix() < seuil
		}
	}
	expirants, err := c.rows(`SELECT m.name AS machine,c.fingerprint AS fingerprint,c.cert_expires AS expire
FROM machine_certs c JOIN machines m ON m.id=c.machine_id WHERE c.cert_expires>0 AND c.cert_expires<? ORDER BY c.cert_expires`, seuil)
	if err != nil {
		return err
	}
	d["CertsExpirants"] = expirants
	return c.render("supervision", "supervision", "Santé du bastion", "Services, espace disque et certificats.", d)
}

// maj est la page « Mise à jour », réservée à l'administrateur complet. Par défaut, elle guide vers la
// procédure sur le serveur. Si BASTION_MAJ_WEB est activé, elle propose aussi de demander
// l'installation de la version déjà téléchargée et contrôlée.
func (p *Portal) maj(c *req) error {
	v, installe := p.installee()
	verifs, err := p.verifs(c)
	if err != nil {
		return err
	}
	fr, err := c.frais()
	if err != nil {
		return err
	}
	// La recherche sur GitHub peut être activée seule : la version trouvée s'affiche alors sans bouton.
	d := map[string]any{"Version": v, "Installe": installe, "MajWeb": p.MajWeb, "Dispo": gateway.LireVersionDisponible(p.MajDisponible), "Res": (*gateway.EtatMaj)(nil), "Verifs": verifs, "Frais": fr}
	if p.MajWeb {
		res := gateway.LireEtatMaj(p.MajResultat)
		d["Res"], d["EnCours"] = res, res.EnCours(time.Now())
		d["Interrompue"] = res != nil && res.Etat == "en_cours" && !res.EnCours(time.Now())
	}
	return c.render("maj", "maj", "Mise à jour", "État du bastion et nouvelles versions.", d)
}

// majDemander relaie la demande à la passerelle, qui seule décide et l'écrit.
func (p *Portal) majDemander(c *req) error {
	if !p.MajWeb {
		c.say("La mise à jour depuis le web est désactivée sur ce bastion.", true)
	} else if code, out, err := c.call("/maj/demander", map[string]any{"Version": c.f("version"), "Code": c.f("code"), "Facteur": c.f("facteur")}); err != nil {
		return err
	} else if code != 200 {
		c.say(fmt.Sprintf("Mise à jour refusée : %v.", out["error"]), true)
	} else {
		c.say(fmt.Sprintf("Installation de %v demandée. Le bastion va s'arrêter quelques instants : rechargez ensuite cette page pour voir le résultat.", out["version"]), false)
	}
	http.Redirect(c.w, c.r, "/maj", http.StatusSeeOther)
	return nil
}

func jnum(v any) float64 { f, _ := v.(float64); return f }

// humanBytes formate un nombre d'octets en Ko, Mo ou Go, virgule décimale française.
func humanBytes(n uint64) string {
	var s string
	switch {
	case n >= 1<<30:
		s = fmt.Sprintf("%.1f Go", float64(n)/(1<<30))
	case n >= 1<<20:
		s = fmt.Sprintf("%.1f Mo", float64(n)/(1<<20))
	case n >= 1<<10:
		s = fmt.Sprintf("%.1f Ko", float64(n)/(1<<10))
	default:
		return fmt.Sprintf("%d o", n)
	}
	return strings.Replace(s, ".", ",", 1)
}

func (p *Portal) replayPage(c *req) error {
	id, _ := strconv.ParseInt(c.r.URL.Query().Get("id"), 10, 64)
	r, err := c.one(sessionSQL+` WHERE id=? AND recording<>'' AND ended IS NOT NULL`, id)
	if err != nil {
		return err
	}
	r["machine"] = r["machine_name"]
	r["auth"] = "" // la relecture n'a pas de cible vivante : aucune fonction UltraVNC
	r["ultravnc"] = int64(0)
	// Le nom du fichier distingue le type de session : ssh-<id>.rec rejoue un terminal, sinon un
	// écran VNC. La relecture terminal reçoit la CSP de la page SSH (xterm injecte des <style>).
	if rec := fmt.Sprintf("%s", r["recording"]); strings.HasPrefix(rec, "ssh-") {
		c.w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self' data:; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
		return p.write(c.w, 200, "sshreplay", map[string]any{"R": r, "Replay": id})
	}
	return p.write(c.w, 200, "vnc", map[string]any{"R": r, "Replay": id})
}

const pageReleve = 500

// releve montre ce qui s'est fait dans une console web, ligne par ligne, d'après le journal : c'est ce
// qui tient lieu d'enregistrement, l'écran n'étant pas filmé. Même droit et même trace qu'une relecture.
func (p *Portal) releve(c *req) error {
	id, _ := strconv.ParseInt(c.r.URL.Query().Get("id"), 10, 64)
	apres, _ := strconv.ParseInt(c.r.URL.Query().Get("apres"), 10, 64)
	s, err := c.one(sessionSQL+` WHERE id=? AND web=1 AND ended IS NOT NULL`, id)
	if err != nil {
		return err
	}
	if apres <= 0 {
		if err := c.audit("enregistrement.relu", fmt.Sprintf("session n° %d, %v sur %v, relevé de console web", id, s["user_name"], s["machine_name"])); err != nil {
			return err
		}
	}
	prefixe := fmt.Sprintf("n° %d, ", id)
	l, err := c.rows(`SELECT id,ts,event,substr(detail,length(?1)+1) AS detail FROM audit
WHERE id>?2 AND event IN ('session.web.ouverte','session.web.action','session.web.requete','session.web.fermee') AND substr(detail,1,length(?1))=?1
ORDER BY id LIMIT ?3`, prefixe, apres, pageReleve+1)
	if err != nil {
		return err
	}
	suite := int64(0)
	if len(l) > pageReleve {
		l = l[:pageReleve]
		suite = l[pageReleve-1]["id"].(int64)
	}
	return c.render("releve", "sessions", fmt.Sprintf("Console web n° %d", id), "Relevé tiré du journal. L'écran n'est pas filmé.", map[string]any{"S": s, "Rows": l, "Suite": suite})
}

func (p *Portal) auditPage(c *req) error {
	q := c.r.URL.Query()
	before, _ := strconv.ParseInt(q.Get("before"), 10, 64)
	if before <= 0 {
		before = 1 << 62
	}
	text := q.Get("q")
	l, err := c.rows(`SELECT id,ts,actor,ip,event,detail FROM audit WHERE id<?1 AND (?2='' OR instr(lower(actor||' '||ip||' '||event||' '||detail),lower(?2))>0) ORDER BY id DESC LIMIT 100`, before, text)
	if err != nil {
		return err
	}
	next := ""
	if len(l) == 100 {
		next = "/audit?" + url.Values{"q": {text}, "before": {fmt.Sprint(l[99]["id"])}}.Encode()
	}
	return c.render("audit", "audit", "Journal d'audit", "Chaque ligne est liée à la précédente : une modification se voit.", map[string]any{"Rows": l, "Q": text, "Next": next, "Chain": p.state()})
}
