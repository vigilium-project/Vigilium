package portal

import (
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/vigilium-project/vigilium/internal/auth"
)

// siteAcces : u1 a quatre accès (postes a et b en VNC, serveur en SSH, switch en web), u2 un seul, dans
// un groupe que u1 n'a pas.
func siteAcces(t *testing.T) (s *site, u1, u2 string) {
	s = setup(t)
	u1, u2 = s.user(1, 5, auth.StageFull), s.user(2, 5, auth.StageFull)
	s.exec(`INSERT INTO ugroups VALUES(1,'g1'),(2,'g2')`)
	s.exec(`INSERT INTO ugroup_members(user_id,group_id) VALUES(1,1),(2,2)`)
	s.exec(`INSERT INTO mgroups(id,name) VALUES(1,'Postes'),(2,'Serveurs'),(3,'Réseau'),(4,'Coffre secret')`)
	s.exec(`INSERT INTO machines(id,name,host,port,auth,allow_weak,kind) VALUES(1,'poste-a','192.0.2.1',5900,'vnc',0,'vnc'),(2,'poste-b','192.0.2.2',5900,'vnc',0,'vnc'),
 (3,'srv-c','192.0.2.3',22,'none',0,'ssh'),(4,'switch-d','192.0.2.4',443,'none',0,'web'),(5,'secret-e','192.0.2.5',22,'none',0,'ssh')`)
	s.exec(`INSERT INTO mgroup_members(machine_id,group_id) VALUES(1,1),(2,1),(3,2),(4,3),(5,4)`)
	s.exec(`INSERT INTO grants(id,name,ugroup_id,mgroup_id,timeframe_id,need_reason,record) VALUES(1,'postes',1,1,1,0,1),(2,'serveurs',1,2,1,1,1),(3,'reseau',1,3,1,0,1),(4,'secrets',2,4,1,0,1)`)
	s.exec(`INSERT INTO favorites(user_id,grant_id,machine_id) VALUES(1,1,2),(1,2,3),(1,4,5)`)
	return
}

var nomAcces = regexp.MustCompile(`<h2>([^<]+)</h2><p class="note">`)

// acces rend les équipements affichés, dans l'ordre alphabétique, et la page.
func (s *site) acces(tok, filtre string) ([]string, string) {
	s.t.Helper()
	w := s.do(tok, "GET", "/access"+filtre, "")
	if w.Code != 200 {
		s.t.Fatalf("%s : %d", filtre, w.Code)
	}
	l := []string{}
	for _, m := range nomAcces.FindAllStringSubmatch(w.Body.String(), -1) {
		l = append(l, m[1])
	}
	slices.Sort(l)
	return l, w.Body.String()
}

func TestFiltresAcces(t *testing.T) {
	s, u, _ := siteAcces(t)
	const tous = "poste-a poste-b srv-c switch-d"
	for filtre, attendu := range map[string]string{
		"":                               tous,
		"?groupe=1":                      "poste-a poste-b",
		"?favoris=1":                     "poste-b srv-c",
		"?proto=ssh":                     "srv-c",
		"?q=POSTE":                       "poste-a poste-b",
		"?q=192.0.2.4":                   "switch-d",
		"?q=serveurs":                    "srv-c",
		"?groupe=1&favoris=1":            "poste-b",
		"?groupe=1&proto=vnc&q=poste-a":  "poste-a",
		"?groupe=1&proto=ssh":            "",
		"?favoris=1&proto=ssh&q=srv":     "srv-c",
		"?groupe=999":                    tous,
		"?groupe=x&proto=telnet":         tous,
		"?groupe=&proto=&favoris=oui&q=": tous,
		"?inconnu=1&groupe=2":            "srv-c",
		"?q=%20%20":                      tous,
		"?q=%27%20OR%201=1--":            "",
	} {
		if l, _ := s.acces(u, filtre); strings.Join(l, " ") != attendu {
			t.Errorf("%q : %q, attendu %q", filtre, strings.Join(l, " "), attendu)
		}
	}
}

// Un filtre trie la liste autorisée, il ne l'élargit jamais : ni l'accès d'un autre, ni le nom de son
// groupe, ni la preuve que ce groupe existe.
func TestFiltresSansFuite(t *testing.T) {
	s, u, autre := siteAcces(t)
	_, inconnu := s.acces(u, "?groupe=999")
	for _, filtre := range []string{"", "?groupe=4", "?favoris=1", "?proto=ssh", "?q=secret-e", "?q=192.0.2.5", "?q=Coffre", "?groupe=4&favoris=1&proto=ssh"} {
		l, b := s.acces(u, filtre)
		if slices.Contains(l, "secret-e") || strings.Contains(b, "Coffre secret") || strings.Contains(b, "grant=4") {
			t.Errorf("%q montre l'accès d'une autre personne", filtre)
		}
		if filtre == "?groupe=4" && b != inconnu {
			t.Error("un groupe non autorisé doit se comporter comme un groupe inconnu")
		}
	}
	if l, _ := s.acces(autre, "?groupe=4&proto=ssh"); !slices.Equal(l, []string{"secret-e"}) {
		t.Errorf("l'autre personne garde son accès : %v", l)
	}
	if l, _ := s.acces(autre, "?favoris=1"); len(l) != 0 {
		t.Errorf("les favoris de l'un ne sont pas ceux de l'autre : %v", l)
	}
}

// Les liens gardent les autres filtres, le choix en cours se retire, le total reste celui des accès.
func TestPucesAcces(t *testing.T) {
	s, u, _ := siteAcces(t)
	_, b := s.acces(u, `?groupe=1&q=%22%3E%3Cb%3Ex`)
	for _, x := range []string{`aria-current="true" title="Retirer ce filtre">Postes</a>`, `href="/access?q=%22%3E%3Cb%3Ex"`,
		`href="/access?groupe=1&amp;proto=vnc&amp;q=%22%3E%3Cb%3Ex"`, `>Tous (4)</a>`, `name="groupe" value="1"`, "Aucun de vos accès ne correspond"} {
		if !strings.Contains(b, x) {
			t.Errorf("absent : %s", x)
		}
	}
	if strings.Contains(b, "<b>x") {
		t.Error("recherche recopiée sans échappement")
	}
	if _, b := s.acces(u, ""); !strings.Contains(b, `<a href="/access" aria-current="true">Tous (4)</a>`) {
		t.Error("sans filtre, « Tous » est le choix en cours")
	}
	if p := puceAcces(url.Values{"proto": {"ssh"}}, "proto", "ssh", "SSH"); p.URL != "/access" || !p.Choisi {
		t.Errorf("retrait du dernier filtre : %+v", p)
	}
}

func TestConditionsAffichees(t *testing.T) {
	s, u, _ := siteAcces(t)
	verifier := func(filtre string, presents, absents []string) {
		t.Helper()
		_, b := s.acces(u, filtre)
		for _, x := range presents {
			if !strings.Contains(b, "<span>"+x+"</span></li>") {
				t.Errorf("%q : absent : %s", filtre, x)
			}
		}
		for _, x := range absents {
			if strings.Contains(b, x) {
				t.Errorf("%q : en trop : %s", filtre, x)
			}
		}
	}
	verifier("", []string{"Motif obligatoire (1 accès sur 4)", "Sessions SSH et VNC enregistrées", "Consoles web journalisées (sans vidéo)"}, []string{"Code redemandé"})
	verifier("?proto=ssh", []string{"Motif obligatoire", "Sessions SSH enregistrées"}, []string{"VNC enregistrées", "Consoles web"})
	// Rien n'est promis pour une autorisation sans enregistrement, ni pour une console web.
	s.exec(`UPDATE grants SET record=0 WHERE id=1`)
	verifier("", []string{"Sessions SSH enregistrées"}, []string{"VNC enregistrées"})
	verifier("?proto=web", []string{"Consoles web journalisées (sans vidéo)"}, []string{"Web enregistrées", "Motif obligatoire"})
	// Une exigence posée sur le groupe d'équipements compte comme celle de l'autorisation.
	s.exec(`UPDATE mgroups SET need_mfa=1 WHERE id=1`)
	verifier("?groupe=1", []string{"Code redemandé à la connexion"}, []string{"enregistrées"})
	// Hors plage puis débloqué : la passerelle force l'enregistrement.
	s.exec(`INSERT INTO timeframes(id,name,hours) VALUES(9,'fermee','0,0,0,0,0,0,0')`)
	s.exec(`UPDATE grants SET timeframe_id=9,features=1024 WHERE id=1`)
	s.exec(`INSERT INTO breakglass(user_id,grant_id,machine_id,reason,created,expires) VALUES(1,1,1,'x',0,unixepoch()+600)`)
	verifier("?groupe=1", []string{"Sessions VNC enregistrées (1 accès sur 2)"}, nil)
}
