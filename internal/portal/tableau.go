package portal

// Tableau de bord : cartes, activité récente, état résumé et statistiques. La page et son actualisation
// périodique partent des mêmes valeurs, calculées bloc par bloc selon les droits de la personne.

import (
	"context"
	"database/sql"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/vigilium-project/vigilium/internal/access"
)

// ligne est une ligne d'un tableau actualisé : textes, classes et liens, par nom de case. Le même gabarit
// l'affiche au chargement et sert de modèle au script (tableau.js).
type ligne struct {
	T map[string]string `json:"t"`
	C map[string]string `json:"c"`
	H map[string]string `json:"h"`
}

// vue est ce que le tableau de bord actualise. Un bloc sans le droit de le lire n'y figure pas du tout.
type vue struct {
	V      map[string]string  `json:"v"` // textes
	C      map[string]string  `json:"c"` // classes : ok, warn, bad ou rien
	Listes map[string][]ligne `json:"listes"`
}

// protoSQL rend le protocole d'une session ; vide = inconnu (session d'une version ancienne).
const protoSQL = `CASE WHEN web=1 THEN 'web' ELSE protocole END`

var protocoles = []struct{ Cle, Nom string }{{"ssh", "SSH"}, {"vnc", "VNC"}, {"web", "Web"}, {"", "Non connu"}}

func nomProtocole(cle string) string {
	for _, x := range protocoles {
		if x.Cle == cle {
			return x.Nom
		}
	}
	return "Non connu"
}

var (
	joursSemaine = []string{"Dimanche", "Lundi", "Mardi", "Mercredi", "Jeudi", "Vendredi", "Samedi"}
	mois         = []string{"janvier", "février", "mars", "avril", "mai", "juin", "juillet", "août", "septembre", "octobre", "novembre", "décembre"}
)

func dateLongue(t time.Time) string {
	return fmt.Sprintf("%s %d %s", joursSemaine[t.Weekday()], t.Day(), mois[t.Month()-1])
}

func minuit(t time.Time) time.Time {
	return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, t.Location())
}

// duree écrit une durée en secondes : « 45 s », « 12 min », « 1 h 05 ».
func duree(s int64) string {
	switch {
	case s < 60:
		return fmt.Sprintf("%d s", max(s, 0))
	case s < 3600:
		return fmt.Sprintf("%d min", s/60)
	}
	return fmt.Sprintf("%d h %02d", s/3600, s%3600/60)
}

func (p *Portal) dashboard(c *req) error {
	now := time.Now()
	m := c.mesurer()
	v, page, err := c.vueTableau(m, now)
	if err != nil {
		return err
	}
	q := c.r.URL.Query()
	jours := 7
	if j := q.Get("j"); j == "1" || j == "30" {
		jours, _ = strconv.Atoi(j)
	}
	g, err := statistiques(c.ctx(), p.db, jours, now)
	if err != nil {
		return err
	}
	for i, x := range []struct {
		n   int
		nom string
	}{{1, "24 h"}, {7, "7 j"}, {30, "30 j"}} {
		g.Periodes[i] = lien{x.nom, versAvec("/dashboard", q, "j", fmt.Sprint(x.n)) + "#graphes", x.n == jours}
	}
	d := map[string]any{"Vue": v, "Activite": page, "Points": c.points(m), "G": g, "Heure": heure(now), "Jour": dateLongue(now), "Chain": p.state(),
		"Groupes": []row{}, "Premiere": int64(0), "Empreinte": "", "Stock": m.Stock}
	if c.perms["targets"] >= access.View {
		if d["Groupes"], err = c.rows(`SELECT g.name AS name,count(x.machine_id) AS n FROM mgroups g LEFT JOIN mgroup_members x ON x.group_id=g.id GROUP BY g.id ORDER BY n DESC,g.name LIMIT 5`); err != nil {
			return err
		}
	}
	if err := c.bornesJournal(d); err != nil {
		return err
	}
	return c.render("dashboard", "dashboard", "Tableau de bord", "", d)
}

// tableauEtat rend les valeurs à jour. Voir sansProlonger : cette lecture ne prolonge pas la session.
func (p *Portal) tableauEtat(c *req) error {
	v, _, err := c.vueTableau(c.mesurer(), time.Now())
	if err != nil {
		return err
	}
	reply(c.w, http.StatusOK, v)
	return nil
}

// vueTableau calcule les blocs actualisés. L'appelant a déjà exigé le droit « sessions ».
func (c *req) vueTableau(m mesure, now time.Time) (*vue, *pagination, error) {
	v := &vue{V: map[string]string{"heure": heure(now)}, C: map[string]string{}, Listes: map[string][]ligne{}}

	ouvertes, err := c.rows(`SELECT ` + protoSQL + ` AS p,count(*) AS n FROM vnc_sessions WHERE ended IS NULL GROUP BY 1`)
	if err != nil {
		return nil, nil, err
	}
	total, par := int64(0), []string{}
	for _, x := range protocoles {
		for _, r := range ouvertes {
			if r["p"] == x.Cle {
				total += r["n"].(int64)
				par = append(par, fmt.Sprintf("%d %s", r["n"], x.Nom))
			}
		}
	}
	v.V["s.n"], v.V["s.proto"] = fmt.Sprint(total), strings.Join(par, " · ")
	if total == 0 {
		v.V["s.proto"] = "aucune session ouverte"
	}
	n, pic, quand, err := journee(c.ctx(), c.p.db, now)
	if err != nil {
		return nil, nil, err
	}
	v.V["s.jour"] = fmt.Sprintf("%d aujourd'hui", n)
	if pic > 0 {
		v.V["s.jour"] += fmt.Sprintf(" · pic %d à %s", pic, heure(quand))
	}

	if c.perms["targets"] >= access.View {
		r, err := c.one(`SELECT (SELECT count(*) FROM machines) AS n,(SELECT count(*) FROM mgroups) AS g`)
		if err != nil {
			return nil, nil, err
		}
		v.V["e.n"], v.V["e.groupes"] = fmt.Sprint(r["n"]), accord(r["g"], "groupe", "groupes")
	}
	if c.perms["users"] >= access.View {
		r, err := c.one(`SELECT count(*) AS n FROM users WHERE disabled=0`)
		if err != nil {
			return nil, nil, err
		}
		v.V["e.users"] = accord(r["n"], "utilisateur actif", "utilisateurs actifs")
	}

	if c.perms["audit"] >= access.View {
		l, err := c.alertes(1, true, m)
		if err != nil {
			return nil, nil, err
		}
		b, err := c.one(`SELECT count(*) AS n FROM throttle WHERE until>unixepoch()`)
		if err != nil {
			return nil, nil, err
		}
		nb := nonVues(l)
		v.V["a.n"], v.V["a.pied"] = fmt.Sprint(nb), "sur 24 h · "+accord(b["n"], "blocage", "blocages")+" en cours"
		v.V["a.texte"], v.C["a.texte"] = "rien à signaler", "ok"
		if nb > 0 {
			v.V["a.texte"], v.C["a.texte"] = l[0].Titre, l[0].Etat
			if l[0].Qui != "" {
				v.V["a.texte"] += " (" + l[0].Qui + ")"
			}
		} else if len(l) > 0 {
			v.V["a.texte"] = "toutes vues"
		}
		v.Listes["alertes"] = []ligne{}
		for _, a := range l[:min(len(l), 4)] {
			x := ligne{map[string]string{"titre": a.Titre, "detail": a.Detail, "quand": quandCourt(a.Quand, now), "evenement": a.Evenement, "vue": ""},
				map[string]string{"bord": a.Etat}, map[string]string{}}
			if a.Vue {
				x.T["vue"], x.C["bord"] = "vue par "+a.VuPar, ""
			}
			v.Listes["alertes"] = append(v.Listes["alertes"], x)
		}
	}

	points := c.points(m)
	for _, x := range points {
		v.V["h."+x.Cle], v.C["h."+x.Cle], v.V["h."+x.Cle+".n"] = x.Texte, x.Etat, x.Note
	}
	v.V["h.bilan"] = bilan(points)

	page, err := c.activite(v, now)
	return v, page, err
}

// quandCourt : l'heure pour aujourd'hui, le jour et l'heure sinon.
func quandCourt(ts int64, now time.Time) string {
	t := time.Unix(ts, 0)
	if !t.Before(minuit(now)) {
		return heure(t)
	}
	return t.Format("02/01 15:04")
}

// journee compte les sessions ouvertes depuis minuit (heure du serveur) et trouve le plus grand nombre de
// sessions simultanées de la journée, avec l'heure où il a été atteint pour la première fois. Une session
// commencée la veille et encore ouverte après minuit compte dans ce pic, pas dans les ouvertures du jour.
func journee(ctx context.Context, d *sql.DB, now time.Time) (ouvertures, pic int, quand time.Time, err error) {
	debut := minuit(now).Unix()
	// Une session dure 10 h au plus (grants.max_min) : la veille suffit pour les sessions déjà terminées.
	l, err := rows(ctx, d, `SELECT started,coalesce(ended,0) AS ended FROM vnc_sessions WHERE ended IS NULL AND started<=?1
UNION ALL SELECT started,ended FROM vnc_sessions WHERE started>=?2-86400 AND started<=?1 AND ended IS NOT NULL AND ended>?2`, now.Unix(), debut)
	if err != nil {
		return
	}
	// +1 à l'ouverture, -1 à la fin ; à la même seconde, une fin libère la place avant l'ouverture suivante.
	pas := map[int64][2]int{}
	for _, r := range l {
		a, b := r["started"].(int64), r["ended"].(int64)
		if a >= debut {
			ouvertures++
		}
		x := pas[max(a, debut)]
		x[1]++
		pas[max(a, debut)] = x
		if b > 0 {
			x := pas[b]
			x[0]++
			pas[b] = x
		}
	}
	instants := make([]int64, 0, len(pas))
	for t := range pas {
		instants = append(instants, t)
	}
	slices.Sort(instants)
	n := 0
	for _, t := range instants {
		n -= pas[t][0]
		n += pas[t][1]
		if n > pic {
			pic, quand = n, time.Unix(t, 0)
		}
	}
	return
}

// ---- Activité récente

// evActivite : les refus d'ouverture et les déblocages, parmi evAlertes.
const evActivite = evAlertes + ` AND event IN('acces.debloque','acces.refuse','session.refusee','session.ssh.refusee','session.web.refusee')`

const texteMax = 64 // caractères utiles d'un champ de filtre ou de recherche

func borne(s string) string {
	s = strings.TrimSpace(s)
	if r := []rune(s); len(r) > texteMax {
		s = string(r[:texteMax])
	}
	return s
}

type lien struct {
	Nom, URL string
	Actif    bool
}

// pagination décrit une page d'une liste filtrée par le serveur.
type pagination struct {
	De, A, Total, Page, Pages, Par int
	Prec, Suiv                     string
	Liens                          []lien // URL vide = points de suspension
	Filtres                        []lien
	F, E, Q                        string
}

// versAvec rend l'adresse avec les mêmes paramètres, sauf ceux donnés (nom, valeur ; vide = retiré).
func versAvec(chemin string, q url.Values, kv ...string) string {
	n := url.Values{}
	for k, v := range q {
		if len(v) > 0 && v[0] != "" {
			n.Set(k, v[0])
		}
	}
	for i := 0; i+1 < len(kv); i += 2 {
		if kv[i+1] == "" {
			n.Del(kv[i])
		} else {
			n.Set(kv[i], kv[i+1])
		}
	}
	if len(n) == 0 {
		return chemin
	}
	return chemin + "?" + n.Encode()
}

// paginer borne la page demandée à celles qui existent et prépare les liens.
func paginer(chemin string, q url.Values, total, par int) *pagination {
	pg := &pagination{Total: total, Par: par, Pages: max(1, (total+par-1)/par)}
	pg.Page, _ = strconv.Atoi(q.Get("page"))
	pg.Page = min(max(pg.Page, 1), pg.Pages)
	pg.A = min(pg.Page*par, total)
	pg.De = min((pg.Page-1)*par+1, total)
	adresse := func(n int) string { return versAvec(chemin, q, "page", fmt.Sprint(n)) }
	if pg.Page > 1 {
		pg.Prec = adresse(pg.Page - 1)
	}
	if pg.Page < pg.Pages {
		pg.Suiv = adresse(pg.Page + 1)
	}
	dernier := 0
	for n := 1; n <= pg.Pages; n++ {
		if n != 1 && n != pg.Pages && (n < pg.Page-1 || n > pg.Page+1) {
			if n < pg.Page {
				n = pg.Page - 2
			} else {
				n = pg.Pages - 1
			}
			continue
		}
		if n > dernier+1 {
			pg.Liens = append(pg.Liens, lien{Nom: "…"})
		}
		pg.Liens = append(pg.Liens, lien{fmt.Sprint(n), adresse(n), n == pg.Page})
		dernier = n
	}
	return pg
}

func (p *pagination) saut() int { return (p.Page - 1) * p.Par }

// filtreSessions rend la condition SQL d'un protocole et d'un texte sur vnc_sessions. instr plutôt que
// LIKE : aucun caractère n'y est spécial.
func filtreSessions(proto, texte string) (string, []any) {
	cond, args := "1", []any{}
	if proto != "" {
		cond, args = protoSQL+`=?`, append(args, strings.Replace(proto, "inconnu", "", 1))
	}
	if texte != "" {
		cond += ` AND instr(lower(user_name||' '||machine_name||' '||account_name||' '||reason||' n° '||id),lower(?))>0`
		args = append(args, texte)
	}
	return cond, args
}

// activite mêle les sessions et, avec le droit de lire le journal, les refus et les déblocages. Leurs
// numéros viennent de deux suites différentes : l'heure les classe, le numéro départage.
func (c *req) activite(v *vue, now time.Time) (*pagination, error) {
	q := c.r.URL.Query()
	f, texte, journal := q.Get("f"), borne(q.Get("q")), c.perms["audit"] >= access.View
	filtres := []struct{ cle, nom string }{{"", "Tout"}, {"ssh", "SSH"}, {"vnc", "VNC"}, {"web", "Web"}, {"refus", "Refus"}}
	if !journal {
		filtres = filtres[:4]
	}
	connu := false
	for _, x := range filtres {
		connu = connu || x.cle == f
	}
	if !connu {
		f = ""
	}
	par := 10
	if n := q.Get("par"); n == "5" || n == "25" {
		par, _ = strconv.Atoi(n)
	}

	var sources []string
	var args []any
	total := int64(0)
	ajouter := func(liste, table, cond string, a []any) error {
		r, err := c.one(`SELECT count(*) AS n FROM `+table+` WHERE `+cond, a...)
		if err != nil {
			return err
		}
		total += r["n"].(int64)
		sources, args = append(sources, liste+` FROM `+table+` WHERE `+cond), append(args, a...)
		return nil
	}
	if f != "refus" {
		cond, a := filtreSessions(f, texte)
		if err := ajouter(`SELECT started AS ts,id,0 AS j`, "vnc_sessions", cond, a); err != nil {
			return nil, err
		}
	}
	if journal && (f == "" || f == "refus") {
		cond, a := evActivite, []any{}
		if texte != "" {
			cond, a = cond+` AND instr(lower(actor||' '||detail),lower(?))>0`, append(a, texte)
		}
		if err := ajouter(`SELECT ts,id,1 AS j`, auditAlertes, cond, a); err != nil {
			return nil, err
		}
	}
	pg := paginer("/dashboard", q, int(total), par)
	pg.F, pg.Q = f, texte
	for _, x := range filtres {
		pg.Filtres = append(pg.Filtres, lien{x.nom, versAvec("/dashboard", q, "f", x.cle, "page", ""), x.cle == f})
	}
	l, err := c.rows(`SELECT l.ts AS ts,l.id AS id,l.j AS j,coalesce(s.user_name,a.actor) AS qui,coalesce(s.machine_name,'') AS machine,s.ended AS ended,
 CASE WHEN s.web=1 THEN 'web' ELSE coalesce(s.protocole,'') END AS proto,coalesce(a.event,'') AS event,coalesce(a.detail,'') AS detail
FROM (SELECT ts,id,j FROM (`+strings.Join(sources, ` UNION ALL `)+`) ORDER BY ts DESC,j,id DESC LIMIT ? OFFSET ?) l
LEFT JOIN vnc_sessions s ON l.j=0 AND s.id=l.id LEFT JOIN audit a ON l.j=1 AND a.id=l.id ORDER BY l.ts DESC,l.j,l.id DESC`, append(args, par, pg.saut())...)
	if err != nil {
		return nil, err
	}
	lignes := []ligne{}
	for _, r := range l {
		x := ligne{map[string]string{"heure": quandCourt(r["ts"].(int64), now), "qui": r["qui"].(string)}, map[string]string{}, map[string]string{}}
		if r["j"] == int64(0) {
			c.ligneSession(x, r, now)
		} else if err := c.ligneRefus(x, r); err != nil {
			return nil, err
		}
		lignes = append(lignes, x)
	}
	v.Listes["activite"] = lignes
	v.V["l.compte"] = fmt.Sprintf("%s à %s sur %s", milliers(int64(pg.De)), milliers(int64(pg.A)), milliers(total))
	if total == 0 {
		v.V["l.compte"] = "0 ligne"
	}
	return pg, nil
}

func (c *req) ligneSession(x ligne, r row, now time.Time) {
	id, proto := r["id"].(int64), r["proto"].(string)
	x.T["num"], x.T["quoi"] = fmt.Sprintf("n° %d", id), r["machine"].(string)
	x.T["proto"], x.C["proto"] = nomProtocole(proto), "p-"+proto
	x.H["detail"] = fmt.Sprintf("/sessions/%d", id)
	if fin, ok := r["ended"].(int64); ok {
		x.T["statut"] = "Terminée · " + duree(fin-r["ts"].(int64))
		return
	}
	x.T["statut"], x.C["statut"] = "En cours · "+duree(now.Unix()-r["ts"].(int64)), "ok"
	if c.perms["sessions"] >= access.Edit {
		x.H["couper"] = fmt.Sprintf("/sessions/%d/couper", id)
	}
}

// ligneRefus lit une ligne du journal : « équipement : cause », ou « autorisation vers équipement, durée,
// motif : … » pour un déblocage. Ce qui ne se lit pas ainsi est montré tel quel, sans rien deviner.
func (c *req) ligneRefus(x ligne, r row) error {
	ev, detail := r["event"].(string), r["detail"].(string)
	x.T["num"], x.T["statut"], x.C["statut"], x.T["note"] = "-", "Refusée", "bad", detail
	proto := map[string]string{"session.refusee": "vnc", "session.ssh.refusee": "ssh", "session.web.refusee": "web"}[ev]
	switch ev {
	case "acces.debloque":
		x.T["statut"], x.C["statut"] = "Déblocage exceptionnel", "warn"
		if i := strings.Index(detail, ", motif : "); i > 0 {
			avant := detail[:i]
			if j, k := strings.LastIndex(avant, " vers "), strings.LastIndex(avant, ", "); j > 0 && k > j {
				x.T["quoi"], x.T["note"] = avant[j+len(" vers "):k], avant[k+2:]+", "+detail[i+2:]
			}
		}
	case "acces.refuse": // la cause, choisie par la passerelle, ne contient jamais « : »
		if i := strings.LastIndex(detail, " : "); i > 0 {
			x.T["quoi"], x.T["note"] = detail[:i], detail[i+3:]
		}
	default:
		if a, b, ok := strings.Cut(detail, " : "); ok {
			x.T["quoi"], x.T["note"] = a, b
		}
	}
	if proto == "" && x.T["quoi"] != "" {
		l, err := c.rows(`SELECT kind FROM machines WHERE name=?`, x.T["quoi"])
		if err != nil {
			return err
		}
		if len(l) > 0 {
			proto = l[0]["kind"].(string)
		}
	}
	x.T["proto"], x.C["proto"] = nomProtocole(proto), "p-"+proto
	x.H["detail"] = "/audit?" + url.Values{"before": {fmt.Sprint(r["id"].(int64) + 1)}}.Encode()
	return nil
}

// ---- Statistiques

type barre struct {
	Nom, Titre    string // « Lun », « Lundi 28/12 »
	N             int
	Par           [4]int // dans l'ordre de protocoles
	Hauteur, Haut int    // sur 100
	Courant       bool
	Repere        bool // son nom s'affiche même quand les barres sont serrées
}

type part struct {
	Nom, Classe  string
	N, Pct       int
	Trait, Debut string // sur 100, voir pathLength
}

type graphe struct {
	Barres   []barre
	Parts    []part
	Total    int
	Jours    int
	Periodes [3]lien
	Titre    string
}

// statistiques compte les sessions au moment de leur ouverture, à l'heure du serveur : une session à cheval
// sur minuit compte une seule fois, le jour où elle a commencé. Un jour : par heure ; sinon, par jour.
func statistiques(ctx context.Context, d *sql.DB, jours int, now time.Time) (*graphe, error) {
	g := &graphe{Jours: jours, Titre: "Sessions par jour"}
	var bornes []time.Time
	if jours == 1 {
		g.Titre = "Sessions par heure"
		h := time.Date(now.Year(), now.Month(), now.Day(), now.Hour(), 0, 0, 0, now.Location())
		for i := 23; i >= 0; i-- {
			t := h.Add(-time.Duration(i) * time.Hour)
			bornes = append(bornes, t)
			g.Barres = append(g.Barres, barre{Nom: t.Format("15 h"), Titre: t.Format("02/01, 15 h"), Repere: i%6 == 5})
		}
	} else {
		for i := jours - 1; i >= 0; i-- {
			t := minuit(now).AddDate(0, 0, -i)
			bornes = append(bornes, t)
			nom := joursSemaine[t.Weekday()]
			b := barre{Nom: string([]rune(nom)[:3]), Titre: nom + t.Format(" 02/01"), Repere: true}
			if jours > 7 {
				b.Nom, b.Repere = t.Format("02/01"), i%5 == 0
			}
			g.Barres = append(g.Barres, b)
		}
	}
	g.Barres[len(g.Barres)-1].Courant = true
	l, err := d.QueryContext(ctx, `SELECT started,`+protoSQL+` FROM vnc_sessions WHERE started>=? AND started<=?`, bornes[0].Unix(), now.Unix())
	if err != nil {
		return nil, err
	}
	defer l.Close()
	var par [4]int
	for l.Next() {
		var ts int64
		var proto string
		if err := l.Scan(&ts, &proto); err != nil {
			return nil, err
		}
		i := sort.Search(len(bornes), func(i int) bool { return bornes[i].Unix() > ts }) - 1
		for k, x := range protocoles {
			if x.Cle == proto {
				g.Barres[i].N++
				g.Barres[i].Par[k]++
				par[k]++
				g.Total++
			}
		}
	}
	if err := l.Err(); err != nil {
		return nil, err
	}
	plus := 1
	for _, b := range g.Barres {
		plus = max(plus, b.N)
	}
	for i := range g.Barres {
		b := &g.Barres[i]
		if b.N > 0 {
			b.Hauteur = max(2, b.N*100/plus)
		}
		b.Haut = 100 - b.Hauteur
	}
	debut := 0.0
	for k, x := range protocoles {
		if x.Cle == "" && par[k] == 0 { // rien d'inconnu : ne pas en parler
			continue
		}
		t := part{Nom: x.Nom, Classe: "q-" + x.Cle, N: par[k]}
		if par[k] > 0 {
			largeur := float64(par[k]) * 100 / float64(g.Total)
			t.Pct = int(math.Round(largeur))
			t.Trait, t.Debut = fmt.Sprintf("%.2f", largeur), fmt.Sprintf("%.2f", -debut)
			debut += largeur
		}
		g.Parts = append(g.Parts, t)
	}
	return g, nil
}
