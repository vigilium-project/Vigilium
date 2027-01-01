package portal

import (
	"strconv"
	"strings"
	"testing"

	"github.com/vigilium-project/vigilium/internal/auth"
)

// groupesSite : un groupe de chaque sorte, avec un membre dedans et un autre dehors.
func groupesSite(t *testing.T) *site {
	t.Helper()
	s := setup(t)
	s.exec(`INSERT INTO ugroups VALUES(1,'Techniciens'),(2,'Autres')`)
	s.exec(`INSERT INTO mgroups(id,name) VALUES(1,'Postes'),(2,'Serveurs')`)
	for id, nom := range map[int]string{11: "alice", 12: "bob"} {
		s.exec(`INSERT INTO users(id,name,display,pw_hash,totp_ok,must_change,created) VALUES(?,?,?,'x',1,0,0)`, id, nom, "<script>x "+nom)
	}
	s.exec(`INSERT INTO machines(id,name,host,port,auth,kind) VALUES(21,'pc-1','10.20.0.11',5900,'vnc','vnc'),(22,'srv-1','10.20.0.21',22,'none','ssh')`)
	s.exec(`INSERT INTO ugroup_members VALUES(1,11),(2,12)`)
	s.exec(`INSERT INTO mgroup_members VALUES(1,21),(2,22)`)
	return s
}

const (
	urlGU = "/groupes/utilisateurs/1"
	urlGE = "/groupes/equipements/1"
)

func TestGroupeVoirAjouterRetirer(t *testing.T) {
	s := groupesSite(t)
	adm := s.user(1, 1, auth.StageFull)
	for _, x := range []struct {
		liste, url, dedans, dehors string
		id, idDehors               int
		table, colonne, evenement  string
		groupe                     string
	}{
		{"/users", urlGU, "alice", "bob", 11, 12, "ugroup_members", "user_id", "groupe", "Techniciens"},
		{"/targets", urlGE, "pc-1", "srv-1", 21, 22, "mgroup_members", "machine_id", "groupe_cibles", "Postes"},
	} {
		if b := s.do(adm, "GET", x.liste, "").Body.String(); !strings.Contains(b, `<a href="`+x.url+`">`+x.groupe+`</a>`) {
			t.Errorf("%s : le nom du groupe doit mener à sa fiche", x.liste)
		}
		w := s.do(adm, "GET", x.url, "")
		b := w.Body.String()
		membres, ajout, ok := strings.Cut(b, `value="ajouter"`)
		if w.Code != 200 || !ok || strings.Contains(b, "<script>x") {
			t.Fatalf("%s : %d\n%s", x.url, w.Code, b)
		}
		if !strings.Contains(membres, x.dedans) || strings.Contains(membres, x.dehors) || !strings.Contains(ajout, x.dehors) || strings.Contains(ajout, x.dedans) {
			t.Errorf("%s : membres et éléments à ajouter mal répartis", x.url)
		}
		compte := func(id int) int {
			return s.nombre(`SELECT count(*) FROM ` + x.table + ` WHERE group_id=1 AND ` + x.colonne + `=` + strconv.Itoa(id))
		}

		// Ajout : deux fois le même et un membre déjà présent ne gênent pas, et le journal ne cite que l'ajout réel.
		form := strings.NewReplacer("DEHORS", strconv.Itoa(x.idDehors), "DEDANS", strconv.Itoa(x.id)).Replace("do=ajouter&membre=DEHORS&membre=DEHORS&membre=DEDANS")
		if w := s.do(adm, "POST", x.url, form); w.Code != 303 || w.Header().Get("Location") != x.url {
			t.Errorf("ajout : %d %q", w.Code, w.Header().Get("Location"))
		}
		if a, e, d := s.dernier(); a != "u1" || e != x.evenement+".ajout" || d != x.groupe+" : "+x.dehors {
			t.Errorf("journal de l'ajout : %q %q %q", a, e, d)
		}
		if compte(x.id) != 1 || compte(x.idDehors) != 1 {
			t.Error("l'ajout doit garder les membres présents")
		}

		// Retrait d'un seul membre : les autres restent, et l'élément lui-même n'est pas supprimé.
		s.flash(adm)
		s.do(adm, "POST", x.url, "do=retirer&membre="+strconv.Itoa(x.id))
		if a, e, d := s.dernier(); a != "u1" || e != x.evenement+".retrait" || d != x.groupe+" : "+x.dedans {
			t.Errorf("journal du retrait : %q %q %q", a, e, d)
		}
		if compte(x.id) != 0 || compte(x.idDehors) != 1 {
			t.Error("le retrait ne doit toucher que l'élément choisi")
		}
		if b := s.do(adm, "GET", x.liste, "").Body.String(); !strings.Contains(b, x.dedans) {
			t.Error("retirer du groupe ne supprime pas l'élément")
		}

		// Rien à faire, élément ou action inconnus : refusé, sans rien changer.
		for _, f := range []string{"do=ajouter", "do=ajouter&membre=" + strconv.Itoa(x.idDehors), "do=ajouter&membre=999", "do=retirer&membre=" + strconv.Itoa(x.id), "do=retirer", "do=delete", ""} {
			s.flash(adm)
			s.do(adm, "POST", x.url, f)
			if !s.p.flash[auth.Hash(adm)].Bad {
				t.Errorf("%s %q accepté", x.url, f)
			}
		}
		if n := s.nombre(`SELECT count(*) FROM ` + x.table + ` WHERE group_id=1`); n != 1 {
			t.Errorf("%d membres après des demandes refusées", n)
		}
		if n := s.nombre(`SELECT count(*) FROM ` + x.table + ` WHERE group_id=2`); n != 1 {
			t.Error("l'autre groupe ne doit pas bouger")
		}
	}
}

// Un groupe ouvre des accès : personne ne s'y met ni ne s'en retire, même mêlé à d'autres personnes.
func TestGroupeJamaisSoiMeme(t *testing.T) {
	s := groupesSite(t)
	adm := s.user(1, 1, auth.StageFull)
	for _, f := range []string{"do=ajouter&membre=1", "do=ajouter&membre=12&membre=1"} {
		s.do(adm, "POST", urlGU, f)
		if msg := s.flash(adm); !strings.Contains(msg, "propres groupes") {
			t.Errorf("%q : %q", f, msg)
		}
	}
	if n := s.nombre(`SELECT count(*) FROM ugroup_members WHERE group_id=1`); n != 1 {
		t.Errorf("%d membres, 1 attendu", n)
	}
	if b := s.do(adm, "GET", urlGU, "").Body.String(); strings.Contains(b, `name="membre" value="1"`) {
		t.Error("son propre compte ne doit pas être proposé")
	}
	s.exec(`INSERT INTO ugroup_members VALUES(1,1)`)
	s.do(adm, "POST", urlGU, "do=retirer&membre=1")
	if msg := s.flash(adm); !strings.Contains(msg, "propres groupes") || s.nombre(`SELECT count(*) FROM ugroup_members WHERE user_id=1`) != 1 {
		t.Errorf("retrait de soi-même : %q", msg)
	}
	if b := s.do(adm, "GET", urlGU, "").Body.String(); strings.Contains(b, `name="membre" value="1"`) {
		t.Error("son propre retrait ne doit pas être proposé")
	}
}

// Chaque fiche demande le droit de sa page : le lire pour voir, le modifier pour agir.
func TestGroupeDroits(t *testing.T) {
	s := groupesSite(t)
	s.exec(`INSERT INTO roles VALUES(50,'lecteur'),(51,'personnes'),(52,'parc')`)
	s.exec(`INSERT INTO role_perms VALUES(50,'users',1),(50,'targets',1),(51,'users',2),(52,'targets',2)`)
	lecteur, personnes, parc := s.user(2, 50, auth.StageFull), s.user(3, 51, auth.StageFull), s.user(4, 52, auth.StageFull)
	for _, u := range []string{urlGU, urlGE} {
		if w := s.do(lecteur, "GET", u, ""); w.Code != 200 || strings.Contains(w.Body.String(), `name="do"`) {
			t.Errorf("%s en lecture : %d, ou un bouton de modification affiché", u, w.Code)
		}
		if w := s.do(lecteur, "POST", u, "do=retirer&membre=11"); w.Code != 403 {
			t.Errorf("%s : écriture par un lecteur, %d", u, w.Code)
		}
	}
	for _, x := range []struct{ tok, url string }{{personnes, urlGE}, {parc, urlGU}} {
		for _, m := range []string{"GET", "POST"} {
			if w := s.do(x.tok, m, x.url, "do=ajouter&membre=12"); w.Code != 403 {
				t.Errorf("%s %s avec le droit de l'autre page : %d", m, x.url, w.Code)
			}
		}
	}
}

// Sortir un équipement d'un groupe qui porte des conditions les lèverait : même règle que sur sa fiche.
func TestGroupeConditionsNonContournees(t *testing.T) {
	s := groupesSite(t)
	s.exec(`INSERT INTO roles VALUES(52,'parc')`)
	s.exec(`INSERT INTO role_perms VALUES(52,'targets',2)`)
	parc, adm := s.user(4, 52, auth.StageFull), s.user(1, 1, auth.StageFull)
	s.exec(`UPDATE mgroups SET need_mfa=1 WHERE id=1`)
	s.do(parc, "POST", urlGE, "do=retirer&membre=21")
	if msg := s.flash(parc); !strings.Contains(msg, "conditions d'accès") || s.nombre(`SELECT count(*) FROM mgroup_members WHERE machine_id=21`) != 1 {
		t.Errorf("condition levée par un détour : %q", msg)
	}
	s.do(adm, "POST", urlGE, "do=retirer&membre=21")
	if s.nombre(`SELECT count(*) FROM mgroup_members WHERE machine_id=21`) != 0 {
		t.Error("le droit de modifier les autorisations doit suffire")
	}
}
