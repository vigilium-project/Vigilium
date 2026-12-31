package portal

import (
	"bufio"
	"context"
	"crypto/sha256"
	"database/sql"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	pageJournal  = 100
	texteJournal = 100 // le texte cherché finit dans la ligne d'export du journal, coupée à 500 caractères
	exportDelai  = 5 * time.Minute
)

// plafondExport borne un export, donc la durée de la lecture tenue ouverte sur la base.
var plafondExport = 50_000

// exportEnCours n'admet qu'un export à la fois : chacun tient une lecture ouverte pendant tout l'envoi.
var exportEnCours sync.Mutex

// Classement des événements, écrit une seule fois : les filtres et les étiquettes disent la même chose. Ce
// qui n'est ni connexion ni session tombe dans l'administration, pour qu'un événement nouveau se voie.
const (
	estConnexion  = `(event GLOB 'connexion.*' OR event GLOB 'motdepasse.*' OR event GLOB 'totp.*' OR event GLOB 'cle.*')`
	estSession    = `(event GLOB 'session.*' OR event GLOB 'ssh.*' OR event GLOB 'acces.*' OR event GLOB 'enregistrement.*')`
	estRefus      = `(event GLOB '*refuse*' OR event GLOB '*echec*')`
	estSurveiller = `(event IN ('connexion.administrateur_complet','acces.debloque','session.web.plafond','ssh.cle_non_validee','enregistrement.espace_faible','enregistrement.espace_insuffisant','certificat.expire','certificat.expiration_proche'))`
	colonnes      = `id,ts,actor,ip,event,detail,prev,hash,CASE WHEN ` + estConnexion + ` THEN 'Connexion' WHEN ` + estSession + ` THEN 'Session' ELSE 'Administration' END AS famille,
 substr(hash,1,4)||'…'||substr(hash,-4) AS court,` + estRefus + ` AS refus,` + estSurveiller + ` AS surveiller`
)

type choixJournal struct {
	cle, nom, sql string
	duree         time.Duration
}

var familles = []choixJournal{
	{cle: "connexions", nom: "Connexions", sql: estConnexion},
	{cle: "sessions", nom: "Sessions", sql: estSession},
	{cle: "administration", nom: "Administration", sql: `(NOT ` + estConnexion + ` AND NOT ` + estSession + `)`},
	{cle: "alertes", nom: "Refus et alertes", sql: `(` + estRefus + ` OR ` + estSurveiller + `)`},
}

var periodes = []choixJournal{
	{cle: "24h", nom: "24 heures", duree: 24 * time.Hour},
	{cle: "7j", nom: "7 jours", duree: 7 * 24 * time.Hour},
	{cle: "30j", nom: "30 jours", duree: 30 * 24 * time.Hour},
}

// filtreJournal est le filtre de la page et de l'export : le même code les lit et les traduit en SQL.
type filtreJournal struct {
	Q                string
	famille, periode choixJournal
	depuis           int64
}

// lireFiltre ne garde que les valeurs connues ; le reste est ignoré.
func lireFiltre(lire func(string) string) filtreJournal {
	f := filtreJournal{Q: strings.ToValidUTF8(strings.TrimSpace(lire("q")), "")}
	if r := []rune(f.Q); len(r) > texteJournal {
		f.Q = string(r[:texteJournal])
	}
	for _, x := range familles {
		if x.cle == lire("famille") {
			f.famille = x
		}
	}
	for _, x := range periodes {
		if x.cle == lire("periode") {
			f.periode, f.depuis = x, time.Now().Add(-x.duree).Unix()
		}
	}
	return f
}

// Champs rend le filtre tel qu'il s'écrit dans une adresse ou un formulaire.
func (f filtreJournal) Champs() url.Values {
	v := url.Values{}
	for k, x := range map[string]string{"q": f.Q, "famille": f.famille.cle, "periode": f.periode.cle} {
		if x != "" {
			v.Set(k, x)
		}
	}
	return v
}

func (f filtreJournal) String() string {
	var l []string
	if f.famille.nom != "" {
		l = append(l, f.famille.nom)
	}
	if f.periode.nom != "" {
		l = append(l, f.periode.nom)
	}
	if f.Q != "" {
		l = append(l, fmt.Sprintf("texte %q", f.Q))
	}
	if l == nil {
		return "aucun"
	}
	return strings.Join(l, ", ")
}

// sql rend la condition et ses valeurs, pour les lignes de numéro inférieur à avant. Tout ce qui vient de la
// personne passe en paramètre.
func (f filtreJournal) sql(avant int64) (string, []any) {
	w, a := `id<?`, []any{avant}
	if f.depuis > 0 {
		// Le premier numéro de la période, lu dans l'index des dates, évite de remonter tout le journal quand
		// peu de lignes conviennent (min(id), sans le +, le remonterait depuis la première ligne). +ts : les
		// lignes se lisent par numéro, dans l'ordre, sans tri.
		w, a = w+` AND id>=(SELECT min(+id) FROM audit WHERE ts>=?) AND +ts>=?`, append(a, f.depuis, f.depuis)
	}
	if f.famille.sql != "" {
		w += ` AND ` + f.famille.sql
	}
	if f.Q != "" {
		w, a = w+` AND instr(lower(actor||' '||ip||' '||event||' '||detail),lower(?))>0`, append(a, f.Q)
	}
	return w, a
}

// milliers écrit un nombre comme à l'écran : 50 000.
func milliers(n int) string {
	if n < 1000 {
		return fmt.Sprint(n)
	}
	return fmt.Sprintf("%d\u00a0%03d", n/1000, n%1000)
}

func adresseJournal(v url.Values) string { return strings.TrimSuffix("/audit?"+v.Encode(), "?") }

// puces rend les choix d'un filtre. Un lien garde les autres filtres et repart des lignes les plus récentes.
func (f filtreJournal) puces(cle, tout string, l []choixJournal) (p []puce) {
	for _, x := range append([]choixJournal{{nom: tout}}, l...) {
		v := f.Champs()
		choisi := v.Get(cle) == x.cle
		if v.Del(cle); x.cle != "" {
			v.Set(cle, x.cle)
		}
		p = append(p, puce{x.nom, adresseJournal(v), choisi})
	}
	return p
}

func (p *Portal) auditPage(c *req) error {
	q := c.r.URL.Query()
	f := lireFiltre(q.Get)
	page := f.Champs() // la page affichée, position comprise : ouvrir puis fermer un détail y ramène
	before, _ := strconv.ParseInt(q.Get("before"), 10, 64)
	if before > 0 {
		page.Set("before", fmt.Sprint(before))
	} else {
		before = 1 << 62
	}
	w, a := f.sql(before)
	l, err := c.rows(`SELECT `+colonnes+` FROM audit WHERE `+w+` ORDER BY id DESC LIMIT ?`, append(a, pageJournal+1)...)
	if err != nil {
		return err
	}
	suite := ""
	if len(l) > pageJournal {
		l = l[:pageJournal]
		v := f.Champs()
		v.Set("before", fmt.Sprint(l[pageJournal-1]["id"]))
		suite = adresseJournal(v)
	}
	// Le compte s'arrête au plafond de l'export : au-delà, le nombre exact n'apprend rien et coûterait.
	w, a = f.sql(1 << 62)
	n, err := c.one(`SELECT count(*) AS n FROM (SELECT 1 FROM audit WHERE `+w+` LIMIT ?)`, append(a, plafondExport+1)...)
	if err != nil {
		return err
	}
	ouverte, _ := strconv.ParseInt(q.Get("ligne"), 10, 64)
	detail, err := c.rows(`SELECT `+colonnes+` FROM audit WHERE id=?`, ouverte)
	if err != nil {
		return err
	}
	fermer := adresseJournal(page)
	for _, r := range append(l[:len(l):len(l)], detail...) {
		id := r["id"].(int64)
		page.Set("ligne", fmt.Sprint(id))
		r["lien"], r["ouverte"] = adresseJournal(page)+fmt.Sprintf("#l%d", id), id == ouverte
		page.Set("ligne", fmt.Sprint(id-1))
		r["avant"] = adresseJournal(page) + fmt.Sprintf("#l%d", id-1)
		r["auteur"] = adresseJournal(url.Values{"q": {r["actor"].(string)}})
		r["utc"] = time.Unix(r["ts"].(int64), 0).UTC().Format("02/01/2006 15:04:05")
		r["heure"] = time.Unix(r["ts"].(int64), 0).Format("02/01/2006 15:04:05")
	}
	return c.render("audit", "audit", "Journal d'audit", "Chaque ligne est liée à la précédente : une modification se voit.", map[string]any{
		"Rows": l, "Detail": detail, "Fermer": fermer, "Q": f.Q, "Champs": f.Champs(), "Next": suite, "Chain": p.state(),
		"N": n["n"], "Plafond": milliers(plafondExport), "Trop": n["n"].(int64) > int64(plafondExport), "Max": texteJournal,
		"Familles": f.puces("famille", "Tous les événements", familles), "Periodes": f.puces("periode", "Depuis le début", periodes)})
}

// auditExport envoie le journal filtré en CSV. Le fichier est lu deux fois dans la même lecture de la base,
// donc à l'identique : une première fois pour son empreinte, inscrite au journal, puis pour l'envoi. Sans
// cette ligne au journal, rien ne part.
func (p *Portal) auditExport(c *req) error {
	f := lireFiltre(c.f)
	if !exportEnCours.TryLock() {
		c.say("Un export du journal est déjà en cours. Réessayez dans un instant.", true)
		http.Redirect(c.w, c.r, adresseJournal(f.Champs()), http.StatusSeeOther)
		return nil
	}
	defer exportEnCours.Unlock()
	// Les délais du serveur, trop courts pour un gros fichier, sont relevés ; un client lent est coupé à la fin.
	fin := time.Now().Add(exportDelai)
	rc := http.NewResponseController(c.w)
	_, _ = rc.SetReadDeadline(fin), rc.SetWriteDeadline(fin)
	ctx, stop := context.WithDeadline(c.ctx(), fin)
	defer stop()
	// ReadOnly : une lecture simple, qui laisse les autres écrire (et la ligne d'export s'inscrire).
	tx, err := p.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	h, taille := sha256.New(), compteur(0)
	n, plein, err := f.csv(ctx, tx, io.MultiWriter(h, &taille))
	if err != nil {
		return err
	}
	nom, limite := "journal-"+time.Now().Format("20060102-150405"), ""
	if plein {
		nom += fmt.Sprintf("-limite-aux-%d-plus-recentes", plafondExport)
		limite = " (plafond atteint, les plus récentes)"
	}
	if err := c.audit("journal.exporte", fmt.Sprintf("%d lignes%s, SHA-256 %x, filtre : %s", n, limite, h.Sum(nil), f)); err != nil {
		return err
	}
	e := c.w.Header()
	e.Set("Content-Type", "text/csv; charset=utf-8")
	e.Set("Content-Disposition", `attachment; filename="`+nom+`.csv"`)
	e.Set("Content-Length", fmt.Sprint(int64(taille)))
	if _, _, err := f.csv(ctx, tx, c.w); err != nil {
		// Le début du fichier est parti : couper la connexion fait échouer le téléchargement, au lieu de
		// laisser un fichier incomplet passer pour entier.
		slog.Warn("export du journal interrompu", "err", err)
		panic(http.ErrAbortHandler)
	}
	return nil
}

type compteur int64

func (c *compteur) Write(b []byte) (int, error) { *c += compteur(len(b)); return len(b), nil }

// csv écrit les lignes du filtre, les plus récentes d'abord, et dit si le plafond en a laissé de côté.
// Point-virgule et marque UTF-8 : c'est ce que les tableurs en français ouvrent sans réglage.
func (f filtreJournal) csv(ctx context.Context, tx *sql.Tx, w io.Writer) (n int, plein bool, err error) {
	b := bufio.NewWriterSize(w, 64<<10)
	b.WriteString("\ufeffid;date_utc;heure_locale;auteur;ip;evenement;detail;empreinte_precedente;empreinte\r\n")
	cond, a := f.sql(1 << 62)
	rs, err := tx.QueryContext(ctx, `SELECT id,ts,actor,ip,event,detail,prev,hash FROM audit WHERE `+cond+` ORDER BY id DESC LIMIT ?`, append(a, plafondExport+1)...)
	if err != nil {
		return 0, false, err
	}
	defer rs.Close()
	for rs.Next() {
		if n == plafondExport {
			plein = true
			break
		}
		var id, ts int64
		var t [6]string
		if err := rs.Scan(&id, &ts, &t[0], &t[1], &t[2], &t[3], &t[4], &t[5]); err != nil {
			return n, false, err
		}
		d := time.Unix(ts, 0)
		fmt.Fprintf(b, `"%d";"%s";"%s"`, id, d.UTC().Format(time.RFC3339), d.Format("2006-01-02T15:04:05-07:00"))
		for _, x := range t {
			b.WriteString(";" + celluleCSV(x))
		}
		b.WriteString("\r\n")
		n++
	}
	if err := rs.Err(); err != nil {
		return n, plein, err
	}
	return n, plein, b.Flush() // rend aussi la première erreur d'écriture
}

// celluleCSV écrit un texte du journal, toujours entre guillemets. Un tableur exécuterait un texte qui
// commence comme une formule, et un identifiant de connexion refusé est choisi par n'importe qui : une
// apostrophe le neutralise. Un texte qui commence par une apostrophe en reçoit une aussi : retirer la
// première apostrophe d'une cellule rend donc toujours le texte exact.
func celluleCSV(s string) string {
	if t := strings.TrimLeft(s, " \u00a0"); t != "" && strings.ContainsRune("=+-@\t\r\n'＝＋－＠", []rune(t)[0]) {
		s = "'" + s
	}
	return `"` + strings.ReplaceAll(s, `"`, `""`) + `"`
}
