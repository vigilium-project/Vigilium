package portal

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/csv"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/vigilium-project/vigilium/internal/audit"
	"github.com/vigilium-project/vigilium/internal/auth"
)

const hostile = "=cmd|'/c calc'!A1;\"x\"\r\n+suite <script>x</script>"

// journal prépare un lecteur du journal et quelques lignes, écrites par le chemin habituel.
func journal(t *testing.T) (*site, string) {
	t.Helper()
	s := setup(t)
	tok := s.user(1, 4, auth.StageFull) // Auditeur : audit en lecture
	for _, l := range [][3]string{{"alice", "connexion.ouverte", ""}, {hostile, "connexion.refusee", "@identifiant inconnu"}, {"bob", "session.ouverte", "n° 1, poste"},
		{"bob", "session.ssh.echec", "- injoignable"}, {"chef", "autorisation.creee", "'apostrophe"}, {"chef", "connexion.administrateur_complet", hostile}} {
		if err := audit.Log(context.Background(), s.d, l[0], "192.0.2.1", l[1], l[2]); err != nil {
			t.Fatal(err)
		}
	}
	return s, tok
}

// export demande un fichier et rend ses lignes, sans l'en-tête.
func (s *site) export(tok, form string) (lignes [][]string, corps []byte, nom string) {
	s.t.Helper()
	w := s.do(tok, "POST", "/audit/export", form)
	if w.Code != 200 {
		s.t.Fatalf("export %q : %d %s", form, w.Code, w.Body)
	}
	for k, v := range map[string]string{"Content-Type": "text/csv; charset=utf-8", "X-Content-Type-Options": "nosniff", "Cache-Control": "no-store", "Content-Length": fmt.Sprint(w.Body.Len())} {
		if g := w.Header().Get(k); g != v {
			s.t.Errorf("%s : %q, attendu %q", k, g, v)
		}
	}
	nom = w.Header().Get("Content-Disposition")
	if !strings.HasPrefix(nom, `attachment; filename="journal-`) {
		s.t.Errorf("Content-Disposition : %q", nom)
	}
	corps = bytes.Clone(w.Body.Bytes())
	r := csv.NewReader(bytes.NewReader(bytes.TrimPrefix(corps, []byte("\ufeff"))))
	r.Comma = ';'
	l, err := r.ReadAll()
	if err != nil || len(l) == 0 || len(l[0]) != 9 {
		s.t.Fatalf("CSV illisible : %v %q", err, corps)
	}
	return l[1:], corps, nom
}

func (s *site) dernier() (actor, event, detail string) {
	s.t.Helper()
	if err := s.d.QueryRow(`SELECT actor,event,detail FROM audit ORDER BY id DESC LIMIT 1`).Scan(&actor, &event, &detail); err != nil {
		s.t.Fatal(err)
	}
	return
}

func TestExportJournal(t *testing.T) {
	s, tok := journal(t)
	l, corps, _ := s.export(tok, "")
	if len(l) != 6 {
		t.Fatalf("%d lignes, 6 attendues", len(l))
	}
	// L'empreinte inscrite est celle du fichier reçu, et l'export lui-même n'y figure pas.
	if a, e, d := s.dernier(); a != "u1" || e != "journal.exporte" || !strings.Contains(d, fmt.Sprintf("%x", sha256.Sum256(corps))) || !strings.HasPrefix(d, "6 lignes, ") || !strings.HasSuffix(d, "filtre : aucun") {
		t.Errorf("ligne au journal : %q %q %q", a, e, d)
	}
	if n, err := audit.Verify(context.Background(), s.d); err != nil || n != 7 {
		t.Errorf("chaîne après export : %d %v", n, err)
	}
	// Chaque texte est neutralisé, et retirer l'apostrophe ajoutée rend le texte exact.
	for _, r := range l {
		var attendu [6]string
		if err := s.d.QueryRow(`SELECT actor,ip,event,detail,prev,hash FROM audit WHERE id=?`, r[0]).Scan(&attendu[0], &attendu[1], &attendu[2], &attendu[3], &attendu[4], &attendu[5]); err != nil {
			t.Fatal(err)
		}
		for i, v := range attendu {
			// Un lecteur CSV rend un retour chariot suivi d'un saut de ligne comme un simple saut de ligne.
			g, v := r[i+3], strings.ReplaceAll(v, "\r\n", "\n")
			if strings.TrimPrefix(g, "'") != v {
				t.Errorf("ligne %s, colonne %d : %q pour %q", r[0], i, g, v)
			}
			if g != "" && strings.ContainsAny(g[:1], "=+-@\t\r") {
				t.Errorf("formule non neutralisée : %q", g)
			}
		}
		if d, err := time.Parse(time.RFC3339, r[1]); err != nil || !strings.HasSuffix(r[1], "Z") {
			t.Errorf("date UTC : %q %v", r[1], err)
		} else if loc, err := time.Parse(time.RFC3339, r[2]); err != nil || !loc.Equal(d) {
			t.Errorf("heure locale : %q pour %q", r[2], r[1])
		}
	}
	if !bytes.Contains(corps, []byte("\r\n+suite <script>")) {
		t.Error("le retour à la ligne d'origine doit rester dans le fichier")
	}
}

func TestCelluleCSV(t *testing.T) {
	for s, attendu := range map[string]string{"": `""`, "a;b": `"a;b"`, `a"b`: `"a""b"`, "=1": `"'=1"`, "+1": `"'+1"`, "-1": `"'-1"`, "@a": `"'@a"`,
		"\t=1": "\"'\t=1\"", "\r=1": "\"'\r=1\"", "  =1": `"'  =1"`, "'a": `"''a"`, "n° 1": `"n° 1"`, "＝1": `"'＝1"`} {
		if g := celluleCSV(s); g != attendu {
			t.Errorf("%q : %s, attendu %s", s, g, attendu)
		}
	}
}

// L'export suit le droit de la page, et rien ne part si le journal ne peut pas s'écrire.
func TestExportJournalDroits(t *testing.T) {
	s, tok := journal(t)
	sans := s.user(2, 5, auth.StageFull) // Utilisateur : aucun droit sur le journal
	if w := s.do(sans, "POST", "/audit/export", ""); w.Code != 403 {
		t.Errorf("sans droit : %d", w.Code)
	}
	if w := s.do(tok, "GET", "/audit/export", ""); w.Code != 405 && w.Code != 404 {
		t.Errorf("par GET : %d", w.Code)
	}
	exportEnCours.Lock()
	if w := s.do(tok, "POST", "/audit/export", "famille=sessions"); w.Code != 303 || w.Header().Get("Location") != "/audit?famille=sessions" || !strings.Contains(s.flash(tok), "déjà en cours") {
		t.Errorf("deux exports à la fois : %d %q", w.Code, w.Header().Get("Location"))
	}
	exportEnCours.Unlock()
	if _, e, _ := s.dernier(); e == "journal.exporte" {
		t.Error("un export refusé ne doit pas être inscrit comme fait")
	}
	s.exec(`CREATE TRIGGER panne BEFORE INSERT ON audit BEGIN SELECT RAISE(ABORT,'panne'); END`)
	if w := s.do(tok, "POST", "/audit/export", ""); w.Code != 500 || strings.Contains(w.Body.String(), "alice") {
		t.Errorf("journal en panne : %d %s", w.Code, w.Body)
	}
	s.exec(`DROP TRIGGER panne`)
	s.export(tok, "") // le verrou a été rendu
}

func TestExportJournalPlafond(t *testing.T) {
	defer func(n int) { plafondExport = n }(plafondExport)
	s, tok := journal(t)
	plafondExport = 6
	if l, _, nom := s.export(tok, ""); len(l) != 6 || strings.Contains(nom, "limite") {
		t.Errorf("plafond juste atteint : %d lignes, %s", len(l), nom)
	}
	plafondExport = 2
	if b := s.do(tok, "GET", "/audit", "").Body.String(); !strings.Contains(b, "Plus de 2 événements") || !strings.Contains(b, "arrêtera aux 2 lignes") {
		t.Error("la page doit annoncer que l'export sera limité")
	}
	l, _, nom := s.export(tok, "")
	if len(l) != 2 || l[0][0] != "7" || !strings.Contains(nom, "limite-aux-2-plus-recentes") {
		t.Errorf("plafond dépassé : %v %s", l, nom)
	}
	if _, _, d := s.dernier(); !strings.HasPrefix(d, "2 lignes (plafond atteint") {
		t.Errorf("plafond absent du journal : %q", d)
	}
}

// Page et export appliquent les mêmes filtres ; une valeur inconnue est ignorée.
func TestFiltresJournal(t *testing.T) {
	s, tok := journal(t)
	vieux := time.Now().Add(-10 * 24 * time.Hour).Unix()
	s.exec(`INSERT INTO audit VALUES(7,?,'vieux','','session.fermee','','','')`, vieux) // date passée, numéro récent
	for q, attendu := range map[string]string{
		"":                                  "7 6 5 4 3 2 1",
		"famille=connexions":                "6 2 1",
		"famille=sessions":                  "7 4 3",
		"famille=administration":            "5",
		"famille=alertes":                   "6 4 2",
		"famille=inconnue&periode=":         "7 6 5 4 3 2 1",
		"periode=24h":                       "6 5 4 3 2 1",
		"periode=7j":                        "6 5 4 3 2 1",
		"periode=30j":                       "7 6 5 4 3 2 1",
		"periode=99j":                       "7 6 5 4 3 2 1",
		"q=BOB":                             "4 3",
		"q=bob&famille=alertes&periode=24h": "4",
		"q=%25":                             "",
	} {
		w := s.do(tok, "GET", "/audit?"+q, "")
		var page []string
		for _, x := range strings.Split(w.Body.String(), `<tr id="l`)[1:] {
			page = append(page, x[:strings.Index(x, `"`)])
		}
		if g := strings.Join(page, " "); w.Code != 200 || g != attendu {
			t.Errorf("page %q : %d, lignes %q, attendu %q", q, w.Code, g, attendu)
		}
		r := lireFiltre(func(k string) string { v, _ := url.ParseQuery(q); return v.Get(k) })
		cond, a := r.sql(1 << 62)
		l, err := rows(context.Background(), s.d, `SELECT id FROM audit WHERE `+cond+` ORDER BY id DESC`, a...)
		var ids []string
		for _, x := range l {
			ids = append(ids, fmt.Sprint(x["id"]))
		}
		if g := strings.Join(ids, " "); err != nil || g != attendu {
			t.Errorf("export %q : %q %v", q, g, err)
		}
	}
	if f := lireFiltre(func(string) string { return strings.Repeat("é", 5000) }); len([]rune(f.Q)) != texteJournal {
		t.Error("le texte cherché doit être borné")
	}
	// L'export d'un filtre : le fichier et la ligne du journal disent le même.
	if l, _, _ := s.export(tok, "q=bob&famille=alertes"); len(l) != 1 || l[0][5] != "session.ssh.echec" {
		t.Errorf("export filtré : %v", l)
	}
	if _, _, d := s.dernier(); !strings.HasSuffix(d, `filtre : Refus et alertes, texte "bob"`) {
		t.Errorf("filtre au journal : %q", d)
	}
}

func TestPageJournal(t *testing.T) {
	s, tok := journal(t)
	for i := range pageJournal {
		audit.Log(context.Background(), s.d, "bob", "192.0.2.1", "session.chat", fmt.Sprint(i))
	}
	b := s.do(tok, "GET", "/audit?q=bob", "").Body.String()
	if !strings.Contains(b, "102 événements") || !strings.Contains(b, `href="/audit?before=7&amp;q=bob"`) {
		t.Error("compte ou lien vers les lignes plus anciennes absent")
	}
	if b = s.do(tok, "GET", "/audit?before=7&q=bob", "").Body.String(); strings.Count(b, `<tr id="l`) != 2 || strings.Contains(b, "Lignes plus anciennes") {
		t.Error("dernière page attendue")
	}
	// Détail : empreintes complètes, texte hostile échappé, position gardée.
	var prev, hash string
	s.d.QueryRow(`SELECT prev,hash FROM audit WHERE id=6`).Scan(&prev, &hash)
	b = s.do(tok, "GET", "/audit?before=9&ligne=6", "").Body.String()
	for _, x := range []string{prev, hash, `id="ligne"`, `href="/audit?before=9#l6"`, "&lt;script&gt;x", "Chaîne en cours de contrôle"} {
		if !strings.Contains(b, x) {
			t.Errorf("absent du détail : %s", x)
		}
	}
	if strings.Contains(b, "<script>x") {
		t.Error("texte non échappé")
	}
	for _, q := range []string{"ligne=999", "ligne=x", "before=-4", "before=x"} {
		if w := s.do(tok, "GET", "/audit?"+q, ""); w.Code != 200 || strings.Contains(w.Body.String(), `id="ligne"`) {
			t.Errorf("%s : %d", q, w.Code)
		}
	}
	// La lecture passe par le numéro, et la période par l'index des dates.
	cond, a := lireFiltre(url.Values{"periode": {"7j"}}.Get).sql(1 << 62)
	plan, err := rows(context.Background(), s.d, `EXPLAIN QUERY PLAN SELECT * FROM audit WHERE `+cond+` ORDER BY id DESC LIMIT 100`, a...)
	if g := fmt.Sprint(plan); err != nil || !strings.Contains(g, "INTEGER PRIMARY KEY (rowid>? AND rowid<?)") || !strings.Contains(g, "COVERING INDEX audit_ts") || strings.Contains(g, "TEMP B-TREE") {
		t.Errorf("plan : %s %v", g, err)
	}
}
