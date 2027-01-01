package portal

// Centre d'alertes. Une alerte est toujours recalculée depuis ce qui existe déjà (journal, mesures,
// certificats) : rien n'est stocké, sauf « vu par qui ». Elle porte une clé (de quoi il s'agit) et un fait
// (ce qui a été constaté) : un fait nouveau la fait reparaître même si elle avait été vue.

import (
	"crypto/sha256"
	"database/sql"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/vigilium-project/vigilium/internal/access"
)

// evAlertes est la condition exacte de l'index partiel audit_alertes (internal/db) : écrite autrement, SQLite
// ne s'en servirait plus et relirait tout le journal.
//
// auditAlertes impose cet index : sans statistiques, SQLite lui préfère celui des dates, qui relit tout.
const auditAlertes = `audit INDEXED BY audit_alertes`
const evAlertes = `event IN('acces.debloque','acces.refuse','cible.echange_affaibli','coffre.echec','connexion.administrateur_complet','connexion.refusee','enregistrement.dossier_refuse','journal.repere_different','session.refusee','session.ssh.refusee','session.web.refusee')`

const (
	echecsRepetes = 3   // échecs de connexion d'une même personne avant d'alerter
	alertesMax    = 200 // par lecture du journal : une attaque ne doit pas faire une page sans fin
	journalVie    = 30 * time.Second
	// Un état (disque, service, certificat) ne porte pas de numéro : sans limite, « vu » cacherait la même
	// panne revenue plus tard. Il est donc rappelé chaque jour tant qu'il dure.
	vueEtatVie = 24 * time.Hour
)

type alerte struct {
	Cle, Fait     string
	Titre, Detail string
	Qui           string
	Evenement     string // au journal ; vide pour un état mesuré
	Etat          string // bad ou warn
	Lien          string
	Quand         int64
	Vue           bool
	VuPar         string
	VuLe          int64
	Verrou        bool // ne peut pas être marquée vue
}

type alertesJournal struct {
	quand  time.Time
	lignes []alerte
}

// alertesJournal regroupe les événements sensibles par personne, sur les derniers jours. Le résultat est le
// même pour tous ceux qui ont le droit de lire le journal, donc gardé trente secondes ; frais le recalcule.
func (c *req) alertesJournal(jours int, frais bool) ([]alerte, error) {
	p := c.p
	p.mu.Lock()
	garde, ok := p.vusJ[jours]
	p.mu.Unlock()
	if ok && !frais && time.Since(garde.quand) < journalVie {
		return garde.lignes, nil
	}
	// max(id) seul agrégat min/max : SQLite prend alors ts, ip, event et detail sur cette même ligne, la dernière.
	l, err := c.rows(`SELECT genre,qui,acteur,count(*) AS n,max(id) AS id,ts,ip,event,detail FROM (
SELECT id,ts,ip,event,detail,actor AS acteur,
 CASE event WHEN 'connexion.refusee' THEN 'connexion' WHEN 'connexion.administrateur_complet' THEN 'complet' WHEN 'acces.debloque' THEN 'deblocage' WHEN 'journal.repere_different' THEN 'journal' WHEN 'enregistrement.dossier_refuse' THEN 'dossier' WHEN 'cible.echange_affaibli' THEN 'echange' WHEN 'coffre.echec' THEN 'coffre' ELSE 'refus' END AS genre,
 CASE WHEN event='connexion.refusee' AND actor='inconnu' THEN 'nom inconnu, adresse '||ip WHEN event='cible.echange_affaibli' THEN substr(detail,1,instr(detail,' : ')-1) ELSE actor END AS qui
FROM `+auditAlertes+` WHERE `+evAlertes+` AND ts>=?)
GROUP BY genre,qui HAVING genre<>'connexion' OR n>=? ORDER BY id DESC LIMIT ?`, time.Now().AddDate(0, 0, -jours).Unix(), echecsRepetes, alertesMax)
	if err != nil {
		return nil, err
	}
	out := []alerte{}
	for _, r := range l {
		n, id := r["n"].(int64), r["id"].(int64)
		a := alerte{Cle: fmt.Sprintf("%v:%v", r["genre"], r["qui"]), Fait: fmt.Sprint(id), Qui: r["qui"].(string), Evenement: r["event"].(string), Quand: r["ts"].(int64), Etat: "warn"}
		fois := ""
		if n > 1 {
			fois = fmt.Sprintf(" · %d fois, la dernière", n)
		}
		a.Detail = fmt.Sprintf("%s%s : %v", a.Qui, fois, r["detail"])
		cherche := r["acteur"].(string)
		switch r["genre"] {
		case "connexion":
			a.Titre, a.Etat = "Échecs de connexion répétés", "bad"
			if cherche == "inconnu" {
				cherche = r["ip"].(string)
			}
		case "complet":
			a.Titre, a.Detail = "Connexion d'un administrateur complet", fmt.Sprintf("%s%s depuis %v", a.Qui, fois, r["ip"])
		case "deblocage":
			a.Titre = "Déblocage exceptionnel"
		case "journal":
			a.Titre, a.Etat = "Journal d'audit différent de son repère", "bad"
		case "dossier":
			a.Titre, a.Etat = "Dossier des enregistrements refusé", "bad"
		case "coffre":
			a.Titre, a.Etat = "Lecture dans TeamPass en échec", "bad"
		case "echange":
			a.Titre, a.Detail, cherche = "Échange de clés affaibli", r["detail"].(string), "cible.echange_affaibli"
		default:
			a.Titre = "Accès refusé"
		}
		a.Lien = "/audit?" + url.Values{"q": {cherche}, "before": {fmt.Sprint(id + 1)}}.Encode()
		out = append(out, a)
	}
	p.mu.Lock()
	if p.vusJ == nil {
		p.vusJ = map[int]alertesJournal{}
	}
	p.vusJ[jours] = alertesJournal{time.Now(), out}
	p.mu.Unlock()
	return out, nil
}

// alertesEtat rend les alertes tirées de la page Santé, à qui peut la lire. Le constat du serveur nomme des
// services : il reste réservé à l'administrateur complet, comme sur cette page.
func (c *req) alertesEtat(m mesure) ([]alerte, error) {
	p, maintenant := c.p, time.Now().Unix()
	var l []alerte
	ajouter := func(cle, fait, titre, detail, etat string, quand int64) {
		l = append(l, alerte{Cle: cle, Fait: fait, Titre: titre, Detail: detail, Etat: etat, Quand: quand, Lien: "/supervision"})
	}
	if !m.Quand.IsZero() {
		q := m.Quand.Unix()
		if !m.Passerelle {
			ajouter("passerelle", "injoignable", "Passerelle injoignable", "Aucune session ne peut s'ouvrir tant qu'elle ne répond pas.", "bad", q)
		}
		if !m.Base {
			ajouter("base", "defaut", "Base de données en défaut", "Elle n'accepte pas d'écriture.", "bad", q)
		}
		if s := m.Stock; s != nil {
			if e := s.Etat(); e != "ok" {
				ajouter("disque", fmt.Sprintf("%s/%d", e, s.Utilise()/5), "Espace disque des enregistrements", fmt.Sprintf("%d %% utilisé, reste %s", s.Utilise(), humanBytes(s.Libres)), e, s.Quand.Unix())
			}
			if s.Manquants > 0 {
				var n []string
				for _, id := range s.Sessions {
					n = append(n, fmt.Sprintf("n° %d", id))
				}
				detail := fmt.Sprintf("%s du dossier. Sessions : %s", accord(int64(s.Manquants), "fichier attendu absent", "fichiers attendus absents"), strings.Join(n, ", "))
				if s.Manquants > len(s.Sessions) {
					detail += "…"
				}
				ajouter("manquants", fmt.Sprintf("%d/%v", s.Manquants, s.Sessions), "Enregistrements manquants", detail, "bad", s.Quand.Unix())
			}
		}
	}
	if pt := p.pointCertificat(); pt.Etat == "warn" || pt.Etat == "bad" {
		ajouter("cert:bastion", fmt.Sprint(p.CertExpiry().Unix()), "Certificat TLS du bastion", pt.Texte+", "+pt.Note, pt.Etat, maintenant)
	}
	certs, err := c.certsProches()
	if err != nil {
		return nil, err
	}
	for _, r := range certs {
		exp, etat, quoi := time.Unix(r["expire"].(int64), 0), "warn", "expire le "
		if time.Now().After(exp) {
			etat, quoi = "bad", "expiré depuis le "
		}
		ajouter(fmt.Sprintf("cert:%v:%v", r["id"], r["fingerprint"]), fmt.Sprint(exp.Unix()), "Certificat d'un équipement", fmt.Sprintf("%v, %s%s", r["machine"], quoi, exp.Format("02/01/2006")), etat, maintenant)
	}
	if v := p.verifsServeur(); v != nil {
		for _, x := range v.Points {
			if x.Nom != "Services" && x.Nom != "Heure du serveur" || x.Etat == "ok" || x.Etat == "info" {
				continue
			}
			etat, detail := "warn", "À surveiller."
			if x.Etat == "defaut" {
				etat, detail = "bad", "À corriger sur le serveur."
			}
			if c.perms[access.Full] > 0 {
				detail = x.Constat
			}
			// Le fait part dans la page : une empreinte courte dit qu'un autre constat est arrivé, sans le révéler.
			ajouter("serveur:"+x.Nom, fmt.Sprintf("%.4x", sha256.Sum256([]byte(x.Etat+x.Constat))), x.Nom, detail, etat, v.Calcule)
		}
	}
	return l, nil
}

// alertes réunit ce que cette personne a le droit de voir, les alertes non vues d'abord.
func (c *req) alertes(jours int, frais bool, m mesure) ([]alerte, error) {
	if c.perms["audit"] < access.View {
		return nil, nil
	}
	j, err := c.alertesJournal(jours, frais)
	if err != nil {
		return nil, err
	}
	l := append([]alerte{}, j...) // une copie : la liste gardée sert à d'autres personnes
	if c.lisSante() {
		e, err := c.alertesEtat(m)
		if err != nil {
			return nil, err
		}
		l = append(l, e...)
	}
	if ch := c.p.state(); !ch.At.IsZero() && !ch.OK {
		l = append(l, alerte{Cle: "chaine", Titre: "Journal modifié", Etat: "bad", Lien: "/audit", Quand: ch.At.Unix(), Verrou: true,
			Detail: fmt.Sprintf("La chaîne est rompue à la ligne %s : une ligne a été modifiée ou retirée. Ne rien effacer, prévenir le responsable.", milliers(ch.Lines))})
	}
	vues, err := c.rows(`SELECT cle,fait,par,le FROM alertes_vues`)
	if err != nil {
		return nil, err
	}
	parCle := map[string]row{}
	for _, v := range vues {
		parCle[v["cle"].(string)] = v
	}
	for i := range l {
		a := &l[i]
		v, ok := parCle[a.Cle]
		if !ok || a.Verrou || v["fait"] != a.Fait {
			continue
		}
		le := v["le"].(int64)
		if a.Evenement == "" && time.Since(time.Unix(le, 0)) > vueEtatVie {
			continue
		}
		a.Vue, a.VuPar, a.VuLe = true, v["par"].(string), le
	}
	sort.SliceStable(l, func(i, j int) bool {
		a, b := l[i], l[j]
		switch {
		case a.Vue != b.Vue:
			return !a.Vue
		case a.Verrou != b.Verrou:
			return a.Verrou
		case a.Etat != b.Etat:
			return a.Etat == "bad"
		}
		return a.Quand > b.Quand
	})
	return l, nil
}

func nonVues(l []alerte) (n int) {
	for _, a := range l {
		if !a.Vue {
			n++
		}
	}
	return
}

// cloche est le compteur du haut de page et du menu.
type cloche struct {
	N     int
	Connu bool // faux : le calcul a échoué, le compte n'est pas affiché
}

// cloche compte les alertes non vues des dernières vingt-quatre heures. Elle est sur toutes les pages : elle
// n'interroge jamais la passerelle et se contente de la dernière mesure, si elle est récente.
func (c *req) cloche() *cloche {
	if c.perms["audit"] < access.View {
		return nil
	}
	m := c.p.derniereMesure()
	if time.Since(m.Quand) > mesureCloche {
		m = mesure{}
	}
	l, err := c.alertes(1, false, m)
	if err != nil {
		slog.Error("compte des alertes", "err", err)
		return &cloche{}
	}
	return &cloche{nonVues(l), true}
}

// periodeAlertes lit la période demandée : un jour, ou sept.
func periodeAlertes(r *http.Request) int {
	if r.URL.Query().Get("j") == "7" {
		return 7
	}
	return 1
}

func (p *Portal) alertesPage(c *req) error {
	jours := periodeAlertes(c.r)
	m := mesure{}
	if c.lisSante() {
		m = c.mesurer()
	}
	l, err := c.alertes(jours, true, m)
	if err != nil {
		return err
	}
	depuis := time.Now().AddDate(0, 0, -jours).Unix()
	bloques, err := c.one(`SELECT count(*) AS n FROM throttle WHERE until>unixepoch()`)
	if err != nil {
		return err
	}
	// Refus, échecs, droits et commandes de la console du serveur : la suite brute, telle qu'au journal.
	derniers, err := c.rows(`SELECT id,ts,actor,ip,event,detail FROM audit WHERE ts>=? AND (`+evAlertes+` OR event IN('session.echec','session.ssh.echec')
 OR event LIKE 'autorisation.%' OR event LIKE 'role%' OR event LIKE 'console.%') ORDER BY id DESC LIMIT 20`, depuis)
	if err != nil {
		return err
	}
	return c.render("alertes", "alertes", "Centre d'alertes", "Calculées depuis le journal et les contrôles du bastion, "+moment(time.Now())+".",
		map[string]any{"Alertes": l, "N": nonVues(l), "J": jours, "Bloques": bloques["n"], "Derniers": derniers, "Chain": p.state(),
			"Voir": c.perms["sessions"] >= access.Edit, "Sante": c.lisSante()})
}

// alerteVue marque une alerte comme vue. Elle n'efface rien : le journal et l'alerte restent. La clé reçue
// n'est qu'une désignation, cherchée parmi les alertes que cette personne voit réellement.
func (p *Portal) alerteVue(c *req) error {
	if c.perms["sessions"] < access.Edit {
		return errForbidden
	}
	m := mesure{}
	if c.lisSante() {
		m = c.mesurer()
	}
	l, err := c.alertes(7, true, m) // la plus longue période : elle contient aussi les alertes du jour
	if err != nil {
		return err
	}
	for _, a := range l {
		if a.Cle != c.f("cle") {
			continue
		}
		if a.Verrou {
			return bad("Un journal modifié reste signalé tant que sa chaîne est rompue.")
		}
		if a.Fait != c.f("fait") {
			return bad("Un fait nouveau est arrivé entre-temps. Relisez l'alerte avant de la marquer vue.")
		}
		detail := a.Titre + ", " + a.Detail
		if strings.HasPrefix(a.Cle, "serveur:") {
			detail = a.Titre // son constat est réservé à l'administrateur complet, le journal ne l'est pas
		}
		if err := c.change("alerte.vue", detail, func(tx *sql.Tx) error {
			n := time.Now()
			if _, err := tx.ExecContext(c.ctx(), `DELETE FROM alertes_vues WHERE le<?`, n.AddDate(0, 0, -30).Unix()); err != nil {
				return err
			}
			_, err := tx.ExecContext(c.ctx(), `INSERT OR REPLACE INTO alertes_vues(cle,fait,par,le) VALUES(?,?,?,?)`, a.Cle, a.Fait, c.s.Name, n.Unix())
			return err
		}); err != nil {
			return err
		}
		return c.done("Alerte marquée comme vue. Un fait nouveau la fera reparaître.", (&url.URL{Path: "/alertes", RawQuery: c.r.URL.RawQuery}).String())
	}
	return bad("Cette alerte n'existe pas, ou n'a plus cours.")
}
