package portal

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vigilium-project/vigilium/internal/audit"
	"github.com/vigilium-project/vigilium/internal/auth"
)

// stockageRendu remplace la passerelle par h et rend le nombre d'appels reçus.
func (s *site) stockageRendu(h http.HandlerFunc) *atomic.Int32 {
	n := new(atomic.Int32)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { n.Add(1); h(w, r) }))
	s.t.Cleanup(srv.Close)
	s.p.gw = &http.Client{Transport: versServeur(srv.Listener.Addr().String())}
	return n
}

type versServeur string

func (v versServeur) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.URL.Host = string(v)
	return http.DefaultTransport.RoundTrip(r)
}

// role crée un rôle avec les droits donnés et un compte qui le porte.
func (s *site) compte(id int64, droits map[string]int) string {
	s.t.Helper()
	s.exec(`INSERT INTO roles(id,name) VALUES(?,'r'||?)`, 100+id, id)
	for k, n := range droits {
		s.exec(`INSERT INTO role_perms(role_id,perm,level) VALUES(?,?,?)`, 100+id, k, n)
	}
	return s.user(id, 100+id, auth.StageFull)
}

func (s *site) sessionVNC(id int64, qui, quoi, proto string, debut time.Time, fin any) {
	s.t.Helper()
	if t, ok := fin.(time.Time); ok {
		fin = t.Unix()
	}
	web := 0
	if proto == "web" {
		web = 1
	}
	s.exec(`INSERT INTO vnc_sessions(id,user_name,machine_name,account_name,grant_name,ip,features,reason,started,ended,web,protocole) VALUES(?,?,?,'svc','g','192.0.2.9',1,'',?,?,?,?)`, id, qui, quoi, debut.Unix(), fin, web, proto)
}

func (s *site) noter(qui, ev, detail string) {
	s.t.Helper()
	if err := audit.Log(context.Background(), s.d, qui, "192.0.2.7", ev, detail); err != nil {
		s.t.Fatal(err)
	}
}

func (s *site) lireVue(tok, requete string) vue {
	s.t.Helper()
	w := s.do(tok, "GET", "/tableau/etat"+requete, "")
	var v vue
	if err := json.Unmarshal(w.Body.Bytes(), &v); w.Code != 200 || err != nil {
		s.t.Fatalf("/tableau/etat%s : %d %v %s", requete, w.Code, err, w.Body)
	}
	return v
}

// L'actualisation automatique ne prolonge jamais la session : sinon un onglet oublié resterait connecté.
func TestActualisationNeProlongePas(t *testing.T) {
	s := setup(t)
	tok := s.user(1, 6, auth.StageFull)
	h := auth.Hash(tok)
	vu := func() (n int64) {
		if err := s.d.QueryRow(`SELECT last_seen FROM web_sessions WHERE hash=?`, h).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return
	}
	ancien := time.Now().Unix() - 300
	s.exec(`UPDATE web_sessions SET last_seen=? WHERE hash=?`, ancien, h)
	for range 3 {
		s.lireVue(tok, "")
	}
	if n := vu(); n != ancien {
		t.Fatalf("last_seen a bougé de %d s", n-ancien)
	}
	// La même session, elle, est bien prolongée par une page : le contrôle ci-dessus prouve quelque chose.
	s.do(tok, "GET", "/dashboard", "")
	if vu() == ancien {
		t.Fatal("la page aurait dû prolonger la session")
	}
	s.exec(`UPDATE web_sessions SET last_seen=? WHERE hash=?`, time.Now().Unix()-11*60, h)
	if w := s.do(tok, "GET", "/tableau/etat", ""); w.Code != 401 || strings.Contains(w.Body.String(), `"v"`) {
		t.Errorf("session expirée : %d %s, 401 attendu", w.Code, w.Body)
	}
	s.exec(`UPDATE web_sessions SET last_seen=unixepoch() WHERE hash=?`, h)
	s.exec(`UPDATE users SET disabled=1 WHERE id=1`)
	if w := s.do(tok, "GET", "/tableau/etat", ""); w.Code != 401 {
		t.Errorf("compte désactivé : %d, 401 attendu", w.Code)
	}
}

// Chaque bloc du tableau n'est envoyé qu'avec son propre droit, dans la page comme à l'actualisation.
func TestTableauDroits(t *testing.T) {
	s := setup(t)
	s.exec(`INSERT INTO machines(id,name,host,port,auth,allow_weak) VALUES(1,'poste-secret','192.0.2.5',5900,'vnc',0)`)
	s.exec(`INSERT INTO mgroups(id,name) VALUES(1,'groupe-secret')`)
	s.sessionVNC(1, "camille", "srv-1", "ssh", time.Now(), nil)
	s.noter("mallory", "acces.refuse", "srv-refus : hors plage horaire")
	cles := map[string]string{"targets": "e.n", "users": "e.users", "audit": "a.n"}
	droits := []map[string]int{{"sessions": 1}, {"sessions": 1, "targets": 1}, {"sessions": 1, "users": 1}, {"sessions": 1, "audit": 1}, {"sessions": 2}}
	for i, d := range droits {
		tok := s.compte(int64(i+1), d)
		v, page := s.lireVue(tok, "?f=refus"), s.do(tok, "GET", "/dashboard?f=refus", "").Body.String()
		for perm, cle := range cles {
			if _, la := v.V[cle]; la != (d[perm] > 0) {
				t.Errorf("%v : %s envoyé = %v", d, cle, la)
			}
			if la := strings.Contains(page, `data-v="`+cle+`"`); la != (d[perm] > 0) {
				t.Errorf("%v : %s dans la page = %v", d, cle, la)
			}
		}
		brut, _ := json.Marshal(v)
		if la := strings.Contains(string(brut)+page, "srv-refus"); la != (d["audit"] > 0) {
			t.Errorf("%v : refus du journal montré = %v", d, la)
		}
		if _, la := v.Listes["alertes"]; la != (d["audit"] > 0) {
			t.Errorf("%v : alertes envoyées = %v", d, la)
		}
		if la := strings.Contains(page, "groupe-secret"); la != (d["targets"] > 0) {
			t.Errorf("%v : groupes d'équipements = %v", d, la)
		}
		if la := strings.Contains(page, "Dernière empreinte"); la != (d["audit"] > 0) {
			t.Errorf("%v : empreinte du journal = %v", d, la)
		}
		if la := strings.Contains(string(brut)+s.do(tok, "GET", "/dashboard", "").Body.String(), `/sessions/1/couper`); la != (d["sessions"] == 2) {
			t.Errorf("%v : coupure proposée = %v", d, la)
		}
		if strings.Contains(page, "Nouvelle autorisation") {
			t.Errorf("%v : « Nouvelle autorisation » demande le droit de modifier les autorisations", d)
		}
	}
	if w := s.do(s.compte(20, map[string]int{"audit": 1}), "GET", "/tableau/etat", ""); w.Code != 403 {
		t.Errorf("sans le droit « sessions » : %d", w.Code)
	}
}

// Filtres, pagination aux bornes et ordre de l'activité récente.
func TestActivite(t *testing.T) {
	s := setup(t)
	tok := s.user(1, 6, auth.StageFull)
	t0 := time.Now().Add(-3 * time.Hour)
	protos := []string{"ssh", "vnc", "web", ""}
	for i := range 23 {
		d := t0.Add(time.Duration(i) * time.Minute)
		s.sessionVNC(int64(i+1), "u100%_", fmt.Sprintf("srv-%d", i%4), protos[i%4], d, d.Add(time.Minute))
	}
	s.exec(`INSERT INTO machines(id,name,host,port,auth,allow_weak,kind) VALUES(1,'srv : bizarre','192.0.2.5',22,'none',0,'ssh')`)
	s.noter("bob", "acces.refuse", "srv : bizarre : hors plage horaire")
	s.noter("bob", "acces.debloque", "Astreinte vers la nuit vers srv : bizarre, 15 min, motif : panne, urgente")
	s.noter("bob", "session.ssh.refusee", "srv-9 : hors plage horaire")
	s.noter("bob", "connexion.refusee", "code TOTP refusé") // pas une ouverture : reste aux alertes

	v := s.lireVue(tok, "")
	l := v.Listes["activite"]
	if len(l) != 10 || v.V["l.compte"] != "1 à 10 sur 26" {
		t.Fatalf("première page : %d lignes, %q", len(l), v.V["l.compte"])
	}
	if l[1].T["quoi"] != "srv : bizarre" || l[1].T["statut"] != "Déblocage exceptionnel" || l[1].T["proto"] != "SSH" || l[1].T["note"] != "15 min, motif : panne, urgente" {
		t.Errorf("déblocage mal lu : %+v", l[1])
	}
	if l[2].T["quoi"] != "srv : bizarre" || l[2].T["note"] != "hors plage horaire" || l[2].C["statut"] != "bad" {
		t.Errorf("refus mal lu : %+v", l[2])
	}
	if l[3].T["num"] != "n° 23" || l[3].H["detail"] != "/sessions/23" || l[3].T["statut"] != "Terminée · 1 min" {
		t.Errorf("session : %+v", l[3])
	}
	if l[3].T["proto"] != "Web" || l[4].T["proto"] != "VNC" || l[6].T["proto"] != "Non connu" {
		t.Errorf("protocoles : %q %q %q", l[3].T["proto"], l[4].T["proto"], l[6].T["proto"])
	}
	for requete, attendu := range map[string]string{
		"?f=ssh": "1 à 6 sur 6", "?f=vnc": "1 à 6 sur 6", "?f=web": "1 à 6 sur 6", "?f=refus": "1 à 3 sur 3", "?f=inconnue": "1 à 10 sur 26",
		"?page=2": "11 à 20 sur 26", "?page=3": "21 à 26 sur 26", "?page=99": "21 à 26 sur 26", "?page=-5": "1 à 10 sur 26", "?page=x": "1 à 10 sur 26",
		"?par=5&page=6": "26 à 26 sur 26", "?par=25": "1 à 25 sur 26", "?par=100000": "1 à 10 sur 26",
		"?q=srv-1": "1 à 6 sur 6", "?q=SRV-1": "1 à 6 sur 6", "?q=0%25_": "1 à 10 sur 23", "?q=%25%25": "0 ligne", "?q=rien": "0 ligne", "?q='": "0 ligne",
		"?q=n%C2%B0+17": "1 à 1 sur 1", "?f=refus&q=urgente": "1 à 1 sur 1",
	} {
		if v := s.lireVue(tok, requete); v.V["l.compte"] != attendu {
			t.Errorf("%s : %q, attendu %q", requete, v.V["l.compte"], attendu)
		}
	}
	// Chaque ligne sort une fois et une seule, d'une page à l'autre.
	vues := map[string]int{}
	for i := 1; i <= 6; i++ {
		for _, x := range s.lireVue(tok, fmt.Sprintf("?par=5&page=%d", i)).Listes["activite"] {
			vues[x.T["num"]+x.H["detail"]]++
		}
	}
	if len(vues) != 26 {
		t.Errorf("%d lignes distinctes sur l'ensemble des pages, attendu 26", len(vues))
	}
	// Les liens gardent les filtres, et un changement de filtre revient à la première page.
	page := s.do(tok, "GET", "/dashboard?f=ssh&par=5&page=2&j=30", "").Body.String()
	for _, x := range []string{`href="/dashboard?f=ssh&amp;j=30&amp;page=1&amp;par=5"`, `href="/dashboard?f=vnc&amp;j=30&amp;par=5"`, `aria-current="page"`} {
		if !strings.Contains(page, x) {
			t.Errorf("absent : %s", x)
		}
	}
}

func TestPaginer(t *testing.T) {
	for _, c := range []struct {
		total, page int
		voulu       string
	}{{0, 1, "[1]"}, {10, 1, "[1]"}, {11, 2, "1 [2]"}, {100, 5, "1 … 4 [5] 6 … 10"}, {100, 1, "[1] 2 … 10"}, {100, 10, "1 … 9 [10]"}, {40, 2, "1 [2] 3 4"}, {1e6, 5e4, "1 … 49999 [50000] 50001 … 100000"}} {
		var l []string
		for _, x := range paginer("/x", url.Values{"page": {fmt.Sprint(c.page)}}, c.total, 10).Liens {
			if x.Actif {
				x.Nom = "[" + x.Nom + "]"
			}
			l = append(l, x.Nom)
		}
		if g := strings.Join(l, " "); g != c.voulu {
			t.Errorf("%d lignes, page %d : %q, attendu %q", c.total, c.page, g, c.voulu)
		}
	}
}

// Les statistiques, comparées à un jeu connu, à l'heure de Paris : sessions à cheval sur minuit, changement
// d'heure, sessions simultanées.
func TestStatistiques(t *testing.T) {
	s := setup(t)
	paris, err := time.LoadLocation("Europe/Paris")
	if err != nil {
		t.Skip("fuseaux horaires absents de ce système")
	}
	// Dimanche 25 octobre 2026 : on passe à l'heure d'hiver, la journée dure 25 heures.
	now := time.Date(2026, 10, 27, 15, 30, 0, 0, paris)
	a := func(j, h, m int) time.Time { return time.Date(2026, 10, j, h, m, 0, 0, paris) }
	for i, x := range []struct {
		debut time.Time
		fin   any
		proto string
	}{
		{a(27, 0, 0), a(27, 0, 30), "ssh"},                      // à minuit pile : aujourd'hui
		{a(26, 23, 59), a(27, 0, 20), "vnc"},                    // à cheval : hier, mais présente cette nuit
		{a(26, 8, 0), a(27, 0, 0), "vnc"},                       // finie à minuit pile : absente du pic du jour
		{a(27, 10, 0), a(27, 11, 0), "web"},                     // trois à la fois à 10 h 15
		{a(27, 10, 5), a(27, 10, 45), "ssh"},                    //
		{a(27, 10, 15), nil, "ssh"},                             //
		{a(27, 11, 0), a(27, 11, 5), ""},                        // commence quand la première finit : pas une quatrième
		{a(25, 0, 30), a(25, 1, 0), "ssh"},                      // dimanche, avant le changement d'heure
		{a(25, 23, 30), a(25, 23, 40), "ssh"},                   // dimanche, après
		{a(21, 0, 0), a(21, 0, 1), "vnc"},                       // premier instant des sept jours
		{a(20, 23, 59), a(21, 0, 1), "vnc"},                     // juste avant : hors des sept jours
		{now.Add(time.Hour), nil, "vnc"},                        // horloge avancée puis corrigée : pas encore
		{now.AddDate(0, 0, -40), now.AddDate(0, 0, -40), "vnc"}, // trop ancienne
	} {
		s.sessionVNC(int64(i+1), "u", "m", x.proto, x.debut, x.fin)
	}
	ctx := context.Background()
	n, pic, quand, err := journee(ctx, s.d, now)
	if err != nil || n != 5 || pic != 3 || !quand.Equal(a(27, 10, 15)) {
		t.Errorf("journée : %d ouvertures, pic %d à %s (%v), attendu 5, 3 à 10:15", n, pic, quand.In(paris), err)
	}
	comptes := func(jours int) (l []int, g *graphe) {
		g, err := statistiques(ctx, s.d, jours, now)
		if err != nil {
			t.Fatal(err)
		}
		for _, b := range g.Barres {
			l = append(l, b.N)
		}
		return l, g
	}
	l, g := comptes(7)
	if fmt.Sprint(l) != "[1 0 0 0 2 2 5]" || g.Total != 10 || g.Barres[4].Titre != "Dimanche 25/10" || g.Barres[6].Nom != "Mar" || !g.Barres[6].Courant {
		t.Errorf("sept jours : %v, total %d, %+v", l, g.Total, g.Barres[4])
	}
	parts := map[string]int{}
	pct := 0
	for _, p := range g.Parts {
		parts[p.Nom] = p.N
		pct += p.Pct
	}
	if fmt.Sprint(parts) != "map[Non connu:1 SSH:5 VNC:3 Web:1]" || pct != 100 {
		t.Errorf("répartition : %v, %d %%", parts, pct)
	}
	l, g = comptes(1)
	if len(l) != 24 || g.Total != 6 || g.Barres[23].Nom != "15 h" || l[23-15] != 1 || l[23-5] != 3 || l[23-4] != 1 || l[23-16] != 1 {
		t.Errorf("vingt-quatre heures : %v, total %d", l, g.Total)
	}
	l, g = comptes(30)
	if len(l) != 30 || g.Total != 11 || l[29] != 5 || l[22] != 1 {
		t.Errorf("trente jours : %v, total %d", l, g.Total)
	}
	// Une base vide ne divise pas par zéro.
	s.exec(`DELETE FROM vnc_sessions`)
	if l, g = comptes(7); g.Total != 0 || fmt.Sprint(l) != "[0 0 0 0 0 0 0]" {
		t.Errorf("sans session : %v", l)
	}
}

// Alertes : seuil des échecs, marque « Vu », retour à un fait nouveau, clé inventée refusée.
func TestAlertesVues(t *testing.T) {
	s := setup(t)
	chef := s.compte(1, map[string]int{"audit": 1, "sessions": 2})
	lecteur := s.compte(2, map[string]int{"audit": 1, "sessions": 1})
	sans := s.compte(3, map[string]int{"sessions": 2})
	s.noter("bob", "connexion.refusee", "code TOTP refusé")
	s.noter("bob", "connexion.refusee", "code TOTP refusé")
	page := func(tok string) string { return s.do(tok, "GET", "/alertes", "").Body.String() }
	if b := page(chef); strings.Contains(b, "Échecs de connexion répétés") {
		t.Error("deux échecs ne font pas une alerte")
	}
	s.noter("bob", "connexion.refusee", "code TOTP refusé")
	s.noter("eve", "acces.refuse", "srv-1 : accès non autorisé")
	b := page(chef)
	for _, x := range []string{"Échecs de connexion répétés", "bob · 3 fois", "Accès refusé", "srv-1 : accès non autorisé", "Passerelle injoignable"} {
		if !strings.Contains(b, x) {
			t.Errorf("alerte absente : %s", x)
		}
	}
	if w := s.do(sans, "GET", "/alertes", ""); w.Code != 403 {
		t.Errorf("alertes sans le droit de lire le journal : %d", w.Code)
	}
	if b := page(lecteur); strings.Contains(b, `name="fait"`) {
		t.Error("« Vu » proposé sans le droit de l'utiliser")
	}
	fait := func(cle string) string {
		m := regexp.MustCompile(`name="cle" value="` + regexp.QuoteMeta(cle) + `"><input type="hidden" name="fait" value="([^"]+)"`).FindStringSubmatch(page(chef))
		if m == nil {
			return ""
		}
		return m[1]
	}
	vu := func(tok, cle, f string) int {
		return s.do(tok, "POST", "/alertes", url.Values{"cle": {cle}, "fait": {f}}.Encode()).Code
	}
	n := func() (n int) {
		s.d.QueryRow(`SELECT count(*) FROM alertes_vues`).Scan(&n)
		return
	}
	f := fait("connexion:bob")
	if f == "" {
		t.Fatal("bouton « Vu » absent")
	}
	if vu(lecteur, "connexion:bob", f) != 403 || vu(sans, "connexion:bob", f) != 403 || n() != 0 {
		t.Error("« Vu » accepté sans les deux droits")
	}
	for _, cle := range []string{"connexion:personne", "", "chaine", "x' OR 1=1 --"} {
		vu(chef, cle, f)
		if m := s.flash(chef); n() != 0 || !strings.Contains(m, "n'existe pas") {
			t.Errorf("clé %q : %q", cle, m)
		}
	}
	if vu(chef, "connexion:bob", "1"); n() != 0 || !strings.Contains(s.flash(chef), "fait nouveau") {
		t.Error("un fait périmé ne doit pas marquer l'alerte")
	}
	avant := s.nombre(`SELECT count(*) FROM audit`)
	if vu(chef, "connexion:bob", f) != 303 || n() != 1 {
		t.Fatalf("« Vu » refusé : %q", s.flash(chef))
	}
	if s.nombre(`SELECT count(*) FROM audit`) != avant+1 || s.nombre(`SELECT count(*) FROM audit WHERE event='alerte.vue' AND actor='u1' AND detail LIKE 'Échecs de connexion répétés, bob%'`) != 1 {
		t.Error("« Vu » doit laisser une seule trace au journal, et n'en effacer aucune")
	}
	if b := page(lecteur); !strings.Contains(b, "vue par u1") || !strings.Contains(b, "bob · 3 fois") {
		t.Error("l'alerte vue doit rester affichée, avec qui l'a vue")
	}
	if fait("connexion:bob") != "" {
		t.Error("alerte encore à voir")
	}
	s.noter("bob", "connexion.refusee", "code TOTP refusé")
	if fait("connexion:bob") == "" || !strings.Contains(page(chef), "bob · 4 fois") {
		t.Error("un fait nouveau doit faire reparaître l'alerte")
	}
	// Un état mesuré n'est vu que pour un jour.
	if vu(chef, "passerelle", fait("passerelle")); fait("passerelle") != "" {
		t.Error("alerte d'état encore à voir")
	}
	s.exec(`UPDATE alertes_vues SET le=le-90000 WHERE cle='passerelle'`)
	if fait("passerelle") == "" {
		t.Error("un état qui dure doit être rappelé le lendemain")
	}
	// Un fait de plus d'un jour ne se voit que sur sept jours.
	s.exec(`INSERT INTO audit VALUES((SELECT max(id)+1 FROM audit),?,'zoe','','acces.refuse','srv-2 : hors plage horaire','','')`, time.Now().Add(-30*time.Hour).Unix())
	if strings.Contains(page(chef), "zoe") || !strings.Contains(s.do(chef, "GET", "/alertes?j=7", "").Body.String(), "zoe") {
		t.Error("période des alertes")
	}
}

// Une chaîne rompue ne peut pas être masquée ; les alertes d'état demandent le droit de lire Santé, et le
// constat du serveur l'administrateur complet.
func TestAlertesDroits(t *testing.T) {
	s := setup(t)
	full := s.user(1, 6, auth.StageFull)
	suivi := s.compte(2, map[string]int{"audit": 1, "sessions": 2})
	journal := s.compte(3, map[string]int{"audit": 1})
	s.p.CertExpiry = func() time.Time { return time.Now().Add(10*24*time.Hour + time.Hour) }
	s.exec(`INSERT INTO machines(id,name,host,port,auth,allow_weak) VALUES(5,'bmc5','192.0.2.5',443,'none',0)`)
	s.exec(`INSERT INTO machine_certs(machine_id,fingerprint,pinned_at,cert_expires) VALUES(5,'ab',0,?)`, time.Now().Add(-time.Hour).Unix())
	b, _ := json.Marshal(verifsServeur{Calcule: time.Now().Unix(), Points: []verif{{"defaut", "Services", "arrêtés : exemple.service", "x"}, {"defaut", "Secrets du serveur", "/etc/exemple lisible", "x"}}})
	s.p.Verifs = filepath.Join(t.TempDir(), "v.json")
	if err := os.WriteFile(s.p.Verifs, b, 0o600); err != nil {
		t.Fatal(err)
	}
	s.stockageRendu(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, `{"octets":1000,"nombre":4,"manquants":2,"sessions_manquantes":[7,8],"releve":%d,"libres":%d,"total":%d,"jours":90,"tailles":{}}`, time.Now().Unix(), uint64(4)<<30, uint64(100)<<30)
	})
	s.p.chain = chainState{OK: false, Lines: 12, At: time.Now()}
	etats := []string{"Certificat TLS du bastion", "Expire dans 10 j", "bmc5, expiré", "96 % utilisé", "2 fichier(s) attendu(s)", "n° 7, n° 8"}
	for _, c := range []struct {
		tok         string
		sante, tout bool
	}{{full, true, true}, {suivi, true, false}, {journal, false, false}} {
		p := s.do(c.tok, "GET", "/alertes", "").Body.String()
		for _, x := range etats {
			if strings.Contains(p, x) != c.sante {
				t.Errorf("%q montré = %v", x, !c.sante)
			}
		}
		if strings.Contains(p, "exemple.service") != c.tout || strings.Contains(p, "/etc/exemple") {
			t.Errorf("constat du serveur montré = %v", !c.tout)
		}
		if !strings.Contains(p, "rompue à la ligne 12") || strings.Contains(p, `value="chaine"`) {
			t.Error("la rupture doit être signalée, sans bouton « Vu »")
		}
		// La cloche suit la même règle, sur n'importe quelle page.
		cloche := regexp.MustCompile(`data-v="a.n">(\d+)<`).FindStringSubmatch(s.do(c.tok, "GET", "/password", "").Body.String() + s.do(c.tok, "GET", "/audit", "").Body.String())
		if voulu := map[bool]string{true: "6", false: "1"}[c.sante]; cloche == nil || cloche[1] != voulu {
			t.Errorf("cloche : %v, attendu %s", cloche, voulu)
		}
	}
	s.do(suivi, "POST", "/alertes", "cle=chaine&fait=")
	if m := s.flash(suivi); !strings.Contains(m, "reste signalé") || s.nombre(`SELECT count(*) FROM alertes_vues`) != 0 {
		t.Errorf("rupture masquée : %q", m)
	}
	// Marquer l'alerte d'un service ne recopie pas son constat au journal, que d'autres lisent.
	m := regexp.MustCompile(`name="cle" value="serveur:Services"><input type="hidden" name="fait" value="([^"]+)"`).FindStringSubmatch(s.do(full, "GET", "/alertes", "").Body.String())
	if m == nil {
		t.Fatal("alerte des services absente")
	}
	s.do(full, "POST", "/alertes", url.Values{"cle": {"serveur:Services"}, "fait": {m[1]}}.Encode())
	if s.nombre(`SELECT count(*) FROM audit WHERE event='alerte.vue'`) != 1 || s.nombre(`SELECT count(*) FROM audit WHERE detail LIKE '%exemple.service%'`) != 0 {
		t.Error("trace de « Vu » pour un service")
	}
}

// Une passerelle muette ne retarde pas la page de plus de deux secondes, son échec est dit, et la mesure
// n'est pas refaite pour chaque page ni pour chaque personne.
func TestMesurePasserelle(t *testing.T) {
	s := setup(t)
	a, b := s.user(1, 6, auth.StageFull), s.user(2, 6, auth.StageFull)
	attendre := make(chan struct{})
	n := s.stockageRendu(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-attendre:
		case <-r.Context().Done():
		}
	})
	debut := time.Now()
	p := s.do(a, "GET", "/dashboard", "").Body.String()
	if d := time.Since(debut); d > 4*time.Second || d < time.Second {
		t.Errorf("tableau rendu en %s, deux secondes d'attente au plus", d)
	}
	if !strings.Contains(p, "Injoignable") || !strings.Contains(p, "Indisponible") {
		t.Error("la panne doit être affichée")
	}
	debut = time.Now()
	s.do(b, "GET", "/alertes", "")
	s.do(b, "GET", "/users", "")
	if d := time.Since(debut); d > time.Second || n.Load() != 1 {
		t.Errorf("%d appel(s) à la passerelle, %s : la panne connue ne doit pas être réattendue", n.Load(), d)
	}
	close(attendre)
	n = s.stockageRendu(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, `{"octets":1,"nombre":1,"manquants":0,"sessions_manquantes":[],"releve":%d,"libres":50,"total":100,"jours":0,"tailles":{}}`, time.Now().Unix())
	})
	s.p.mesure = mesure{}
	for range 3 {
		s.lireVue(a, "")
		s.do(b, "GET", "/supervision", "")
		s.do(b, "GET", "/users", "")
	}
	if n.Load() != 1 {
		t.Errorf("%d appels à la passerelle en trente secondes, un seul attendu", n.Load())
	}
	if v := s.lireVue(a, ""); v.V["h.stockage"] != "50 % utilisé" || v.C["h.passerelle"] != "ok" {
		t.Errorf("mesure : %v", v.V)
	}
}

// Fiche d'une session : droits, chronologie limitée à son numéro et à ses dates, détail réservé au journal.
func TestFicheSession(t *testing.T) {
	s := setup(t)
	suivi, relit := s.compte(1, map[string]int{"sessions": 1}), s.compte(2, map[string]int{"recordings": 1})
	tous, rien := s.compte(3, map[string]int{"sessions": 2, "audit": 1, "recordings": 2}), s.compte(4, map[string]int{"connect": 2, "audit": 1})
	now := time.Now()
	s.sessionVNC(12, "camille", "srv-1", "ssh", now.Add(-10*time.Minute), now)
	s.exec(`UPDATE vnc_sessions SET recording='ssh-12.rec' WHERE id=12`)
	s.sessionVNC(120, "zoe", "srv-9", "vnc", now, nil)
	ligne := func(ts time.Time, ev, detail string) {
		s.exec(`INSERT INTO audit VALUES((SELECT coalesce(max(id),0)+1 FROM audit),?,'camille','',?,?,'','')`, ts.Unix(), ev, detail)
	}
	ligne(now.Add(-10*time.Minute), "session.ssh.ouverte", "n° 12, srv-1, compte svc, motif : panne")
	ligne(now.Add(-9*time.Minute), "session.fichier", "n° 12, srv-1 : envoi de « secret.txt »")
	ligne(now.Add(-8*time.Minute), "session.coupee", "n° 12")
	ligne(now, "session.ssh.fermee", "n° 12, srv-1 : coupée")
	ligne(now, "session.ouverte", "n° 120, autre-session")
	ligne(now, "session.refusee", "n° 12, equipement-au-nom-trompeur : refus")
	ligne(now, "connexion.ouverte", "n° 12, connexion-sans-lien")
	ligne(now.Add(-48*time.Hour), "session.fichier", "n° 12, hors-dates")

	b := s.do(tous, "GET", "/sessions/12", "").Body.String()
	for _, x := range []string{"Session SSH ouverte", "compte svc, motif : panne", "secret.txt", "Coupure demandée", "par camille", "Session fermée", `href="/replay?id=12"`, "Geler", "taille indisponible"} {
		if !strings.Contains(b, x) {
			t.Errorf("fiche : %q attendu", x)
		}
	}
	for _, x := range []string{"autre-session", "nom-trompeur", "sans-lien", "hors-dates", "/sessions/12/couper"} {
		if strings.Contains(b, x) {
			t.Errorf("fiche : %q ne doit pas y figurer", x)
		}
	}
	if b := s.do(suivi, "GET", "/sessions/12", "").Body.String(); strings.Contains(b, "Session SSH ouverte") || strings.Contains(b, "/replay") || strings.Contains(b, "Geler") || !strings.Contains(b, "demande le droit") {
		t.Error("fiche sans le journal ni les enregistrements : trop bavarde")
	}
	if b := s.do(relit, "GET", "/sessions/12", "").Body.String(); !strings.Contains(b, "Session SSH ouverte") || strings.Contains(b, "secret.txt") || !strings.Contains(b, `href="/replay?id=12"`) {
		t.Error("le détail d'une ligne du journal demande le droit de le lire")
	}
	if w := s.do(rien, "GET", "/sessions/12", ""); w.Code != 403 {
		t.Errorf("fiche sans droit : %d", w.Code)
	}
	if w := s.do(tous, "GET", "/sessions/999", ""); w.Code != 400 {
		t.Errorf("session inconnue : %d", w.Code)
	}
	// Taille rendue par la passerelle, ou fichier manquant.
	reponse := `{"tailles":{"12":2048}}`
	s.stockageRendu(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, reponse) })
	if b := s.do(tous, "GET", "/sessions/12", "").Body.String(); !strings.Contains(b, "2,0 Ko") {
		t.Error("taille de l'enregistrement absente")
	}
	reponse = `{"tailles":{}}`
	if b := s.do(tous, "GET", "/sessions/12", "").Body.String(); !strings.Contains(b, "fichier absent du dossier") {
		t.Error("enregistrement manquant non signalé")
	}

	// Confirmation : la page ne coupe rien, et demande le même droit que la coupure.
	if w := s.do(tous, "GET", "/sessions/120/couper", ""); w.Code != 200 || !strings.Contains(w.Body.String(), "srv-9") || !strings.Contains(w.Body.String(), `<input type="hidden" name="id" value="120">`) {
		t.Errorf("confirmation : %d", w.Code)
	}
	if s.nombre(`SELECT kill FROM vnc_sessions WHERE id=120`) != 0 {
		t.Error("la page de confirmation a coupé la session")
	}
	if w := s.do(suivi, "GET", "/sessions/120/couper", ""); w.Code != 403 {
		t.Errorf("confirmation sans le droit de couper : %d", w.Code)
	}
	if b := s.do(tous, "GET", "/sessions/12/couper", "").Body.String(); strings.Contains(b, `action="/sessions"`) || !strings.Contains(b, "déjà terminée") {
		t.Error("une session terminée ne se coupe pas")
	}
}

// La chronologie ne lit que les dates de la session, et les refus passent par l'index partiel.
func TestPlansDeRequete(t *testing.T) {
	s := setup(t)
	plan := func(q string, args ...any) string {
		l, err := rows(context.Background(), s.d, `EXPLAIN QUERY PLAN `+q, args...)
		if err != nil {
			t.Fatal(err)
		}
		var b strings.Builder
		for _, r := range l {
			fmt.Fprintln(&b, r["detail"])
		}
		return b.String()
	}
	if p := plan(chronologieSQL, "n° 1", 1, 2, "[]", 10); !strings.Contains(p, "audit USING INDEX audit_ts (ts>? AND ts<?)") {
		t.Errorf("chronologie : %s", p)
	}
	if p := plan(`SELECT ts,id FROM ` + auditAlertes + ` WHERE ` + evActivite + ` ORDER BY ts DESC,id DESC LIMIT 10`); !strings.Contains(p, "audit_alertes") {
		t.Errorf("refus : %s", p)
	}
	if p := plan(`SELECT count(*) FROM vnc_sessions WHERE ended IS NULL`); !strings.Contains(p, "vnc_sessions_ouvertes") {
		t.Errorf("sessions ouvertes : %s", p)
	}
}

func TestListeSessions(t *testing.T) {
	s := setup(t)
	tok := s.user(1, 6, auth.StageFull)
	t0 := time.Now().Add(-5 * time.Hour)
	for i := range 120 {
		var fin any = t0.Add(time.Hour)
		if i == 0 {
			fin = nil // la plus ancienne est encore ouverte
		}
		s.sessionVNC(int64(i+1), "camille", fmt.Sprintf("srv-%d", i%3), []string{"ssh", "vnc", ""}[i%3], t0.Add(time.Duration(i)*time.Second), fin)
	}
	page := func(q string) string { return s.do(tok, "GET", "/sessions"+q, "").Body.String() }
	b := page("")
	if i, j := strings.Index(b, `href="/sessions/1"`), strings.Index(b, `href="/sessions/120"`); i < 0 || j < i {
		t.Error("une session en cours doit venir en tête, si ancienne soit-elle")
	}
	for q, voulu := range map[string]string{"": "1 à 50 sur 120", "?page=3": "101 à 120 sur 120", "?page=9": "101 à 120 sur 120", "?f=ssh": "1 à 40 sur 40", "?f=inconnu": "1 à 40 sur 40", "?f=web": "Aucune session.",
		"?e=encours": "1 à 1 sur 1", "?e=terminees": "1 à 50 sur 119", "?f=vnc&e=encours": "Aucune session.", "?q=srv-2": "1 à 40 sur 40", "?q=srv_2": "Aucune session.", "?f=%3Cb%3E&e=x": "1 à 50 sur 120"} {
		if b := page(q); !strings.Contains(b, voulu) || strings.Contains(b, "<b>\"") {
			t.Errorf("%q : %s attendu", q, voulu)
		}
	}
}

// Recherche globale : une catégorie sans son droit n'est ni montrée ni interrogée.
func TestRecherche(t *testing.T) {
	s := setup(t)
	for i := range 7 {
		s.exec(`INSERT INTO machines(id,name,host,port,auth,allow_weak) VALUES(?,?,'192.0.2.1',22,'none',0)`, i+1, fmt.Sprintf("srv_commun-%d", i))
	}
	s.exec(`INSERT INTO users(id,name,display,pw_hash,created) VALUES(90,'srv_commun','Compte Commun','x',0)`)
	s.sessionVNC(42, "zoe", "srv_commun-3", "ssh", time.Now(), nil)
	comptes := map[string]string{"targets": s.compte(1, map[string]int{"targets": 1}), "users": s.compte(2, map[string]int{"users": 1}),
		"sessions": s.compte(3, map[string]int{"sessions": 1}), "recordings": s.compte(4, map[string]int{"recordings": 1})}
	for droit, tok := range comptes {
		b := s.do(tok, "GET", "/recherche?q=SRV_commun", "").Body.String()
		for d, x := range map[string]string{"targets": `href="/targets/`, "users": `href="/users/90"`, "sessions": `href="/sessions/42"`} {
			if strings.Contains(b, x) != (d == droit || d == "sessions" && droit == "recordings") {
				t.Errorf("droit %s : %s", droit, x)
			}
		}
		if !strings.Contains(b, `class="cherche"`) {
			t.Errorf("droit %s : barre de recherche absente", droit)
		}
	}
	if n := strings.Count(s.do(comptes["targets"], "GET", "/recherche?q=srv_commun", "").Body.String(), `href="/targets/`); n != 5 {
		t.Errorf("%d équipements, cinq au plus", n)
	}
	for _, q := range []string{"%25%25", "__", "srv%25commun", strings.Repeat("a", 5000), "%27%27", "%3Cscript%3Ealert"} {
		w := s.do(comptes["targets"], "GET", "/recherche?q="+q, "")
		if b := w.Body.String(); w.Code != 200 || strings.Contains(b, `href="/targets/`) || strings.Contains(b, "<script>alert") || len(b) > 20000 {
			t.Errorf("%.20s : %d", q, w.Code)
		}
	}
	for _, q := range []string{"", "a", "+a+"} {
		if b := s.do(comptes["sessions"], "GET", "/recherche?q="+q, "").Body.String(); !strings.Contains(b, "au moins deux caractères") {
			t.Errorf("%q : recherche lancée", q)
		}
	}
	if b := s.do(comptes["sessions"], "GET", "/recherche?q=42", "").Body.String(); !strings.Contains(b, `href="/sessions/42"`) {
		t.Error("recherche par numéro de session")
	}
	sans := s.compte(9, map[string]int{"connect": 2})
	if w := s.do(sans, "GET", "/recherche?q=srv", ""); w.Code != 403 {
		t.Errorf("recherche sans aucun droit : %d", w.Code)
	}
	if b := s.do(sans, "GET", "/access", "").Body.String(); strings.Contains(b, `class="haut"`) {
		t.Error("barre du haut montrée à qui n'a ni recherche ni alertes")
	}
}

// « Vérifier maintenant » : même contrôle que le périodique, une fois par minute, sans rien écrire.
func TestVerifierJournal(t *testing.T) {
	s := setup(t)
	tok, sans := s.compte(1, map[string]int{"audit": 1}), s.compte(2, map[string]int{"sessions": 2})
	for i := range 5 {
		s.noter("u", "essai", fmt.Sprint(i))
	}
	verifier := func(tok, retour string) (int, string, string) {
		w := s.do(tok, "POST", "/audit/verifier", "retour="+url.QueryEscape(retour))
		return w.Code, w.Header().Get("Location"), s.flash(tok)
	}
	if code, _, _ := verifier(sans, "/dashboard"); code != 403 {
		t.Errorf("sans le droit de lire le journal : %d", code)
	}
	if w := s.do(tok, "GET", "/audit/verifier", ""); w.Code == 200 {
		t.Error("un contrôle ne se lance pas par un lien")
	}
	if code, ou, m := verifier(tok, "/alertes"); code != 303 || ou != "/alertes" || !strings.Contains(m, "Chaîne intacte : 5 lignes") {
		t.Errorf("premier contrôle : %d %s %q", code, ou, m)
	}
	if s.p.state().Lines != 5 || !s.p.state().OK || s.nombre(`SELECT count(*) FROM audit`) != 5 {
		t.Error("le résultat doit être gardé, et le journal rester tel quel")
	}
	if _, ou, m := verifier(tok, "https://exemple.test/"); ou != "/supervision" || !strings.Contains(m, "par minute") {
		t.Errorf("second contrôle : %s %q", ou, m)
	}
	s.p.verifLe = time.Time{}
	s.p.verifMu.Lock() // le contrôle périodique est en train de lire
	if _, _, m := verifier(tok, ""); !strings.Contains(m, "déjà en cours") {
		t.Errorf("contrôles simultanés : %q", m)
	}
	s.p.verifMu.Unlock()
	s.exec(`DROP TRIGGER audit_no_update`)
	s.exec(`UPDATE audit SET detail='autre' WHERE id=3`)
	if _, _, m := verifier(tok, ""); !strings.Contains(m, "rompue à la ligne 3") {
		t.Errorf("chaîne rompue : %q", m)
	}
	if b := s.do(tok, "GET", "/alertes", "").Body.String(); !strings.Contains(b, "Journal modifié") {
		t.Error("la rupture doit devenir une alerte")
	}
	// Un contrôle interrompu ne dit rien : le résultat précédent reste.
	ctx, fin := context.WithCancel(context.Background())
	fin()
	if err := s.p.controlerChaine(ctx); err == nil || s.p.state().Lines != 3 {
		t.Error("un contrôle interrompu a remplacé le résultat")
	}
}

// Un nom d'équipement hostile reste du texte partout, dessins compris, et aucune page n'a de style ou de
// script en ligne : la CSP stricte les bloquerait.
func TestSupervisionEchappee(t *testing.T) {
	s := setup(t)
	tok := s.user(1, 6, auth.StageFull)
	const hostile = `"><svg onload=alert(1)><style>x</style>{{.}}</title><script>alert(2)</script>`
	s.exec(`INSERT INTO machines(id,name,host,port,auth,allow_weak) VALUES(1,?,'192.0.2.5',22,'none',0)`, hostile)
	s.exec(`INSERT INTO machine_certs(machine_id,fingerprint,pinned_at,cert_expires) VALUES(1,?,0,1)`, hostile)
	s.exec(`INSERT INTO mgroups(id,name) VALUES(1,?)`, hostile)
	s.sessionVNC(1, hostile, hostile, "ssh", time.Now(), nil)
	s.noter(hostile, "acces.refuse", hostile+" : hors plage horaire")
	s.noter(hostile, "acces.debloque", "g vers "+hostile+", 15 min, motif : "+hostile)
	s.noter(hostile, "session.ssh.ouverte", "n° 1, "+hostile)
	enLigne := regexp.MustCompile(`(?i)<style|\sstyle=|\son[a-z]+\s*=|<script(?: src="/static/[a-z]+\.js" defer)?>alert|javascript:`)
	for _, u := range []string{"/dashboard", "/dashboard?j=1", "/dashboard?j=30&q=" + url.QueryEscape(hostile), "/alertes", "/alertes?j=7", "/sessions", "/sessions?q=" + url.QueryEscape(hostile), "/sessions/1", "/sessions/1/couper", "/supervision", "/recherche?q=svg", "/recherche?q=" + url.QueryEscape(hostile)} {
		w := s.do(tok, "GET", u, "")
		if w.Code != 200 {
			t.Errorf("%s : %d", u, w.Code)
			continue
		}
		// Un texte échappé peut contenir « onload= » : seules les vraies balises comptent.
		for _, balise := range regexp.MustCompile(`<[^>]*>`).FindAll(w.Body.Bytes(), -1) {
			sansValeurs := regexp.MustCompile(`"[^"]*"`).ReplaceAll(balise, []byte(`""`))
			if enLigne.Match(sansValeurs) || bytes.HasPrefix(balise, []byte("<style")) {
				t.Errorf("%s : %s", u, balise)
			}
		}
		if strings.Contains(w.Body.String(), "<svg onload") || strings.Contains(w.Body.String(), "<script>alert") {
			t.Errorf("%s : texte non échappé", u)
		}
	}
	if w := s.do(tok, "GET", "/tableau/etat", ""); strings.Contains(w.Body.String(), "<svg") || w.Header().Get("Content-Type") != "application/json" {
		t.Error("le JSON ne doit pas contenir de balise en clair")
	}
}
