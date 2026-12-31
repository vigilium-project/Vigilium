package portal

import (
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vigilium-project/vigilium/internal/access"
	"github.com/vigilium-project/vigilium/internal/auth"
)

// passerelle répond à la place de la vraie et rend le portail qui lui parle.
func (s *site) passerelle(f http.HandlerFunc) {
	s.t.Helper()
	sock := filepath.Join(s.t.TempDir(), "gw.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		s.t.Fatal(err)
	}
	gw := &http.Server{Handler: f}
	go gw.Serve(l)
	s.t.Cleanup(func() { gw.Close() })
	if s.p, err = New(s.d, "bastion.test", sock); err != nil {
		s.t.Fatal(err)
	}
	s.h = s.p.Handler()
}

// Les conditions d'un groupe de cibles se règlent avec le droit sur les autorisations, et personne ne les
// lève par un détour : sortir la cible du groupe, ou supprimer le groupe.
func TestConditionsDuGroupe(t *testing.T) {
	s := setup(t)
	s.exec(`INSERT INTO roles(id,name) VALUES(50,'Cibles')`)
	s.exec(`INSERT INTO role_perms(role_id,perm,level) VALUES(50,'targets',2)`)
	full, cibles := s.user(1, 6, auth.StageFull), s.user(2, 50, auth.StageFull)
	s.exec(`INSERT INTO mgroups(id,name) VALUES(1,'critiques'),(2,'autres')`)
	s.exec(`INSERT INTO machines(id,name,host,port,auth,allow_weak,kind) VALUES(1,'srv','192.0.2.1',22,'none',0,'ssh')`)
	s.exec(`INSERT INTO mgroup_members(machine_id,group_id) VALUES(1,1),(1,2)`)
	lire := func() (motif, code int) {
		s.d.QueryRow(`SELECT need_reason,need_mfa FROM mgroups WHERE id=1`).Scan(&motif, &code)
		return
	}
	membres := func() (n int) {
		s.d.QueryRow(`SELECT count(*) FROM mgroup_members WHERE machine_id=1`).Scan(&n)
		return
	}

	if w := s.do(cibles, "POST", "/targets", "do=conditions&id=1&reason=1&mfa=1"); w.Code != 403 {
		t.Errorf("conditions sans le droit sur les autorisations : %d, attendu 403", w.Code)
	}
	if w := s.do(full, "POST", "/targets", "do=conditions&id=1&reason=1&mfa=1"); w.Code != 303 {
		t.Fatalf("conditions : %d %s", w.Code, w.Body)
	}
	if m, c := lire(); m != 1 || c != 1 {
		t.Fatalf("conditions enregistrées : motif %d, code %d", m, c)
	}
	var detail string
	s.d.QueryRow(`SELECT detail FROM audit WHERE event='groupe_cibles.conditions'`).Scan(&detail)
	if detail != "critiques, motif exigé, code exigé" {
		t.Errorf("journal : %q", detail)
	}
	page := s.do(full, "GET", "/targets", "").Body.String()
	if strings.Count(page, `name="reason" value="1" checked`) != 1 {
		t.Error("la page n'affiche pas la condition enregistrée")
	}

	fiche := "name=srv&kind=ssh&host=192.0.2.1&port=22"
	s.do(cibles, "POST", "/targets/1", fiche+"&group=2")
	if membres() != 2 {
		t.Error("cible sortie d'un groupe à conditions sans le droit sur les autorisations")
	}
	s.do(cibles, "POST", "/targets", "do=delgroup&id=1")
	if membres() != 2 {
		t.Error("groupe à conditions supprimé sans le droit sur les autorisations")
	}
	// Un groupe sans condition reste libre, et le droit complet passe partout.
	s.do(cibles, "POST", "/targets/1", fiche+"&group=1")
	if membres() != 1 {
		t.Error("sortie d'un groupe sans condition refusée")
	}
	s.do(full, "POST", "/targets/1", fiche)
	if membres() != 0 {
		t.Error("sortie refusée malgré le droit sur les autorisations")
	}
}

// Une condition de groupe est exigée au moment du ticket, même si l'autorisation ne la demande pas.
func TestTicketConditionDuGroupe(t *testing.T) {
	s := setup(t)
	u := s.user(1, 6, auth.StageFull)
	s.exec(`INSERT INTO ugroups VALUES(1,'g')`)
	s.exec(`INSERT INTO ugroup_members VALUES(1,1)`)
	s.exec(`INSERT INTO mgroups(id,name,need_reason) VALUES(1,'tous',0),(2,'critiques',1)`)
	s.exec(`INSERT INTO machines(id,name,host,port,auth,allow_weak,kind) VALUES(1,'srv','192.0.2.1',22,'none',0,'ssh')`)
	s.exec(`INSERT INTO mgroup_members(machine_id,group_id) VALUES(1,1),(1,2)`)
	s.exec(`INSERT INTO grants(id,name,ugroup_id,mgroup_id,timeframe_id,features) VALUES(1,'g',1,1,1,1)`)
	s.vraiePasserelle()
	if w := s.do(u, "POST", "/ticket", "grant=1&machine=1"); w.Code != 403 || !strings.Contains(w.Body.String(), "motif") {
		t.Errorf("sans motif : %d %s", w.Code, w.Body)
	}
	if w := s.do(u, "POST", "/ticket", "grant=1&machine=1&reason=essai"); w.Code != 200 {
		t.Errorf("avec motif : %d %s", w.Code, w.Body)
	}
	if page := s.do(u, "GET", "/ssh?grant=1&machine=1", "").Body.String(); !strings.Contains(page, `name="reason"`) {
		t.Error("la page de connexion ne demande pas le motif exigé par le groupe")
	}
}

func TestDossierAutorise(t *testing.T) {
	s := setup(t)
	full := s.user(1, 6, auth.StageFull)
	s.exec(`INSERT INTO machines(id,name,host,port,auth,allow_weak,kind) VALUES(1,'srv','192.0.2.1',22,'none',0,'ssh')`)
	lire := func() (d string) { s.d.QueryRow(`SELECT dossier FROM machines WHERE id=1`).Scan(&d); return }
	fiche := "name=srv&kind=ssh&host=192.0.2.1&port=22&dossier="
	if s.do(full, "POST", "/targets/1", fiche+"/srv/depot"); lire() != "/srv/depot" {
		t.Fatalf("dossier enregistré : %q", lire())
	}
	if !strings.Contains(s.do(full, "GET", "/targets/1", "").Body.String(), `value="/srv/depot"`) {
		t.Error("la fiche n'affiche pas le dossier")
	}
	for _, mauvais := range []string{"relatif", "/srv/../etc", "C:%5CUsers"} {
		if s.do(full, "POST", "/targets/1", fiche+mauvais); lire() != "/srv/depot" {
			t.Errorf("dossier %q accepté : %q", mauvais, lire())
		}
	}
	if s.do(full, "POST", "/targets/1", fiche); lire() != "" {
		t.Error("retour au dossier par défaut refusé")
	}
}

// L'explorateur suit les droits aussi sur la page SSH.
func TestExplorateurSSH(t *testing.T) {
	s := setup(t)
	u := s.user(1, 6, auth.StageFull)
	s.exec(`INSERT INTO ugroups VALUES(1,'g')`)
	s.exec(`INSERT INTO ugroup_members VALUES(1,1)`)
	s.exec(`INSERT INTO mgroups(id,name) VALUES(1,'m')`)
	s.exec(`INSERT INTO machines(id,name,host,port,auth,allow_weak,kind) VALUES(1,'srv','192.0.2.1',22,'none',0,'ssh')`)
	s.exec(`INSERT INTO mgroup_members VALUES(1,1)`)
	for _, c := range []struct {
		droits            access.Features
		envoi, reception_ bool
	}{{access.Input, false, false}, {access.FileSend, true, false}, {access.FileRecv, false, true}, {access.FileSend | access.FileRecv, true, true}} {
		s.exec(`INSERT OR REPLACE INTO grants(id,name,ugroup_id,mgroup_id,timeframe_id,features) VALUES(1,'g',1,1,1,?)`, c.droits)
		page := s.do(u, "GET", "/ssh?grant=1&machine=1", "").Body.String()
		for id, att := range map[string]bool{"files": c.envoi || c.reception_, "filesbtn": c.envoi || c.reception_, "ftenvoyer": c.envoi, "ftnouveau": c.envoi, "ftrecevoir": c.reception_} {
			if strings.Contains(page, `id="`+id+`"`) != att {
				t.Errorf("droits %d : id=%q présent = %t, attendu %t", c.droits, id, !att, att)
			}
		}
	}
}

func TestEssaiSMTP(t *testing.T) {
	s := setup(t)
	full := s.user(1, 6, auth.StageFull)
	s.exec(`UPDATE smtp SET host='smtp.exemple.test',sender='bastion@exemple.test' WHERE id=1`)
	var chemin string
	code, corps := 200, `{"ok":true}`
	s.passerelle(func(w http.ResponseWriter, r *http.Request) {
		chemin = r.URL.Path
		w.WriteHeader(code)
		w.Write([]byte(corps))
	})
	if page := s.do(full, "GET", "/smtp", "").Body.String(); !strings.Contains(page, "n'a pas d'adresse e-mail") || !strings.Contains(page, `<button class="btn s" disabled>Tester`) {
		t.Error("compte sans adresse : l'essai devrait être coupé et expliqué")
	}
	s.do(full, "POST", "/smtp", "do=tester")
	if f := s.flash(full); chemin != "/smtp/tester" || !strings.Contains(f, "accepté par le serveur") {
		t.Errorf("essai réussi : %q, message %q", chemin, f)
	}
	code, corps = 422, `{"error":"connexion SMTP : refusée"}`
	s.do(full, "POST", "/smtp", "do=tester")
	if f := s.flash(full); !strings.Contains(f, "connexion SMTP : refusée") {
		t.Errorf("la cause de l'échec n'est pas affichée : %q", f)
	}
}

// La page d'état ne donne les constats du serveur (noms de services, source de temps) qu'à
// l'administrateur complet.
func TestEtatDesServices(t *testing.T) {
	s := setup(t)
	s.exec(`INSERT INTO roles(id,name) VALUES(50,'Suivi')`)
	s.exec(`INSERT INTO role_perms(role_id,perm,level) VALUES(50,'sessions',1)`)
	full, suivi := s.user(1, 6, auth.StageFull), s.user(2, 50, auth.StageFull)
	if page := s.do(full, "GET", "/supervision", "").Body.String(); !strings.Contains(page, "leur état est inconnu") || !strings.Contains(page, "lecture et écriture") {
		t.Error("sans contrôle du serveur, l'état doit être dit inconnu, et la base contrôlée")
	}
	b, err := json.Marshal(verifsServeur{Calcule: time.Now().Unix(), Points: []verif{
		{"ok", "Heure du serveur", "synchronisée, source temps.exemple.test", ""},
		{"defaut", "Services", "arrêtés : exemple.service", "x"},
		{"defaut", "Secrets du serveur", "/etc/exemple lisible", "x"}}})
	if err != nil {
		t.Fatal(err)
	}
	s.p.Verifs = filepath.Join(t.TempDir(), "etat.json")
	if err := os.WriteFile(s.p.Verifs, b, 0o600); err != nil {
		t.Fatal(err)
	}
	page := s.do(full, "GET", "/supervision", "").Body.String()
	for _, x := range []string{"Heure du serveur", "temps.exemple.test", "exemple.service", "à corriger"} {
		if !strings.Contains(page, x) {
			t.Errorf("administrateur : %q attendu", x)
		}
	}
	autre := s.do(suivi, "GET", "/supervision", "").Body.String()
	if !strings.Contains(autre, "Heure du serveur") || !strings.Contains(autre, "à corriger") {
		t.Error("l'état doit rester visible au suivi")
	}
	for _, x := range []string{"temps.exemple.test", "exemple.service", "Secrets du serveur", "/etc/exemple"} {
		if strings.Contains(autre, x) {
			t.Errorf("détail interne montré sans le droit complet : %q", x)
		}
	}
}
