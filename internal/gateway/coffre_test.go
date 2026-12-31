package gateway

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"

	"github.com/vigilium-project/vigilium/internal/access"
	"github.com/vigilium-project/vigilium/internal/confiance"
)

// fauxTeamPass répond comme l'API officielle, avec des fiches modifiables, et compte les connexions.
type fauxTeamPass struct {
	*httptest.Server
	mdp    atomic.Value // mot de passe de la fiche 12
	entree atomic.Int32
}

func teamPass(t *testing.T) *fauxTeamPass {
	f := &fauxTeamPass{}
	f.mdp.Store("motdepasse")
	f.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/index.php/authorize" {
			f.entree.Add(1)
			var in map[string]string
			json.NewDecoder(r.Body).Decode(&in)
			if in["login"] != "bastion" || in["password"] != "mdp-service" || in["apikey"] != "cle-service" {
				w.WriteHeader(401)
				return
			}
			io.WriteString(w, `{"token":"j","teampass_version":"3.2.5.3"}`)
			return
		}
		switch r.URL.Query().Get("id") {
		case "12":
			fmt.Fprintf(w, `[{"id":12,"label":"SRV","login":"svc","pwd":%q}]`, f.mdp.Load())
		case "13":
			io.WriteString(w, `[{"id":13,"label":"Domaine","login":"administrateur","pwd":"secret-du-domaine"}]`)
		default:
			io.WriteString(w, `[]`)
		}
	}))
	t.Cleanup(f.Close)
	return f
}

// coffreEssai prépare un administrateur complet, un faux TeamPass sous un nom DNS, et rend ses appels.
func (e *env) coffreEssai(f *fauxTeamPass) (envoyer func(chemin string, corps map[string]any) (int, map[string]any), reglages map[string]any) {
	e.t.Helper()
	e.g.resoudre = func(_ context.Context, _, nom string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}
	secret := e.enrolTOTP(1)
	e.exec(`INSERT INTO user_roles VALUES(1,6)`)
	envoyer = func(chemin string, corps map[string]any) (int, map[string]any) {
		e.t.Helper()
		e.g.oublierCodes(e.t)
		code, err := totp.GenerateCode(secret, time.Now())
		if err != nil {
			e.t.Fatal(err)
		}
		m := map[string]any{"Code": code, "Facteur": ""}
		if chemin == "/coffre" || chemin == "/coffre/inspecter" {
			m = map[string]any{}
		}
		for k, v := range corps {
			m[k] = v
		}
		b, _ := json.Marshal(m)
		return e.postJSON(chemin, string(b))
	}
	_, port, _ := strings.Cut(strings.TrimPrefix(f.URL, "https://"), ":")
	reglages = map[string]any{"Actif": true, "URL": "https://coffre.exemple:" + port, "Reseaux": "127.0.0.0/16", "Login": "bastion",
		"Empreinte": confiance.Calculer(f.Certificate()).String(), "MotDePasse": "mdp-service", "Cle": "cle-service"}
	return envoyer, reglages
}

func (e *env) lignesJournal(evenement string) (l []string) {
	e.t.Helper()
	r, err := e.d.Query(`SELECT detail FROM audit WHERE event=? ORDER BY id`, evenement)
	if err != nil {
		e.t.Fatal(err)
	}
	defer r.Close()
	for r.Next() {
		var s string
		r.Scan(&s)
		l = append(l, s)
	}
	return l
}

func avec(m map[string]any, k string, v any) map[string]any {
	n := map[string]any{}
	for a, b := range m {
		n[a] = b
	}
	n[k] = v
	return n
}

func TestCoffreReglages(t *testing.T) {
	e, f := setup(t), teamPass(t)
	if c, _ := e.postJSON("/coffre", `{}`); c != 403 {
		t.Fatalf("lecture sans administrateur complet : %d", c)
	}
	envoyer, ok := e.coffreEssai(f)

	// L'inspection rend l'empreinte sans s'identifier auprès de TeamPass.
	if c, out := envoyer("/coffre/inspecter", map[string]any{"URL": ok["URL"], "Reseaux": ok["Reseaux"]}); c != 200 || out["empreinte"] != ok["Empreinte"] || f.entree.Load() != 0 {
		t.Fatalf("inspection : %d %v", c, out)
	}
	for nom, m := range map[string]map[string]any{
		"http":           avec(ok, "URL", "http://coffre.exemple"),
		"boucle locale":  avec(ok, "URL", "https://127.0.0.1"),
		"sans réseau":    avec(ok, "Reseaux", ""),
		"réseau énorme":  avec(ok, "Reseaux", "0.0.0.0/0"),
		"sans empreinte": avec(ok, "Empreinte", ""),
		"sans clé":       avec(ok, "Cle", ""),
		"sans compte":    avec(ok, "Login", " "),
	} {
		if c, out := envoyer("/coffre/save", m); c != 400 {
			t.Errorf("%s : %d %v", nom, c, out)
		}
	}
	if c, _ := envoyer("/coffre/save", avec(ok, "Code", "000000")); c != 401 {
		t.Errorf("mauvais code : %d", c)
	}
	if c, _ := envoyer("/coffre/tester", nil); c != 400 {
		t.Errorf("essai sans réglage : %d", c)
	}
	if c, out := envoyer("/coffre/save", ok); c != 200 {
		t.Fatalf("enregistrement : %d %v", c, out)
	}
	c, out := envoyer("/coffre", nil)
	if b, _ := json.Marshal(out); c != 200 || out["regle"] != true || out["altere"] != false || strings.Contains(string(b), "service") {
		t.Errorf("lecture : %d %s", c, b)
	}
	if c, out := envoyer("/coffre/tester", nil); c != 200 || out["version"] != "3.2.5.3" || !strings.Contains(fmt.Sprint(out["echange"]), "TLS 1.3") {
		t.Errorf("essai : %d %v", c, out)
	}
	if c, _ := envoyer("/coffre/tester", map[string]any{"Fiche": 12, "Code": "000000"}); c != 401 {
		t.Errorf("fiche lue sans facteur frais : %d", c)
	}
	c, out = envoyer("/coffre/tester", map[string]any{"Fiche": 12})
	if b, _ := json.Marshal(out); c != 200 || out["login"] != "svc" || strings.Contains(string(b), "motdepasse") {
		t.Errorf("essai d'une fiche : %d %s", c, b)
	}

	// Sans ressaisie, les secrets ne suivent aucun changement de destination ; le reste les conserve.
	vides := avec(avec(ok, "MotDePasse", ""), "Cle", "")
	for k, v := range map[string]any{"URL": "https://autre.exemple", "Reseaux": "127.1.0.0/16", "Login": "autre", "Empreinte": strings.Repeat("ab", 32)} {
		if c, _ := envoyer("/coffre/save", avec(vides, k, v)); c != 400 {
			t.Errorf("%s changé sans ressaisie : %d", k, c)
		}
	}
	if c, out := envoyer("/coffre/save", vides); c != 200 {
		t.Errorf("secrets conservés : %d %v", c, out)
	}
	// Désactivé puis réactivé par une personne : les secrets restent. Réactivé dans la base : rien ne part.
	if c, out := envoyer("/coffre/save", avec(vides, "Actif", false)); c != 200 {
		t.Errorf("désactivation : %d %v", c, out)
	}
	e.exec(`UPDATE coffre SET actif=1 WHERE id=1`)
	if c, out := envoyer("/coffre/tester", nil); c != 422 || !strings.Contains(fmt.Sprint(out["error"]), "modifiés hors du bastion") {
		t.Errorf("réactivé dans la base : %d %v", c, out)
	}
	if c, out := envoyer("/coffre/save", vides); c != 400 || !strings.Contains(fmt.Sprint(out["error"]), "modifiés hors du bastion") {
		t.Errorf("réglages modifiés gardés : %d %v", c, out)
	}
	e.exec(`UPDATE coffre SET actif=0 WHERE id=1`)
	if c, out := envoyer("/coffre/save", vides); c != 200 {
		t.Errorf("réactivation : %d %v", c, out)
	}
	// Une adresse écrite dans la base hors du bastion : rien ne part.
	avant := f.entree.Load()
	e.exec(`UPDATE coffre SET url='https://pirate.exemple' WHERE id=1`)
	if c, out := envoyer("/coffre/tester", nil); c != 422 || !strings.Contains(fmt.Sprint(out["error"]), "modifiés hors du bastion") || f.entree.Load() != avant {
		t.Errorf("adresse modifiée : %d %v", c, out)
	}
	for _, l := range append(e.lignesJournal("coffre.modifie"), e.lignesJournal("coffre.essai")...) {
		if strings.Contains(l, "mdp-service") || strings.Contains(l, "cle-service") || strings.Contains(l, "motdepasse") {
			t.Errorf("secret au journal : %s", l)
		}
	}
}

func TestCoffreCompteRelie(t *testing.T) {
	e, f := setup(t), teamPass(t)
	port := sshEchoServeur(t, "svc", "motdepasse")
	e.cibleSSH(port, "svc", "ancien-mdp-local", "127.0.0.0/8", access.SSHShell|access.Input)
	e.exec(`UPDATE machines SET account_id=1 WHERE id=1`)
	if c, _ := e.postJSON("/coffre/lier", `{"Machine":1,"Fiche":12}`); c != 403 {
		t.Fatalf("lien sans administrateur complet : %d", c)
	}
	envoyer, ok := e.coffreEssai(f)
	if c, out := envoyer("/coffre/save", ok); c != 200 {
		t.Fatal(c, out)
	}
	for nom, k := range map[string]struct {
		corps map[string]any
		code  int
	}{
		"autre identifiant": {map[string]any{"Machine": 1, "Fiche": 13}, 409},
		"fiche absente":     {map[string]any{"Machine": 1, "Fiche": 99}, 422},
		"inconnu":           {map[string]any{"Machine": 9, "Fiche": 12}, 404},
		"mauvais code":      {map[string]any{"Machine": 1, "Fiche": 12, "Code": "000000"}, 401},
	} {
		if c, out := envoyer("/coffre/lier", k.corps); c != k.code {
			t.Errorf("%s : %d %v", nom, c, out)
		}
	}
	if c, out := envoyer("/coffre/lier", map[string]any{"Machine": 1, "Fiche": 12}); c != 200 {
		t.Fatal(c, out)
	}
	var reste int
	if e.d.QueryRow(`SELECT count(*) FROM accounts WHERE secret_enc IS NOT NULL`).Scan(&reste); reste != 0 {
		t.Error("le mot de passe local n'a pas été effacé")
	}
	ouvre := func() {
		t.Helper()
		ws, _, err := e.dialSSH(e.ticket(1, nil))
		if err != nil {
			t.Fatal(err)
		}
		defer ws.CloseNow()
		ctx, fin := context.WithTimeout(t.Context(), 5*time.Second)
		defer fin()
		if _, _, err := ws.Read(ctx); err != nil {
			t.Fatalf("session refusée : %v", err)
		}
	}
	ouvre()
	if _, err := ControlerCoffre(t.Context(), e.d, e.g.Vault); err != nil {
		t.Errorf("contrôle d'une sauvegarde : %v", err)
	}

	// Rotation et changement d'adresse refusés : le bastion n'écrit pas dans TeamPass.
	if c, out := envoyer("/target/rehome", map[string]any{"Machine": 1, "Host": "192.0.2.7", "Nets": "", "Motif": "m", "Secret": "x"}); c != 409 || !strings.Contains(fmt.Sprint(out["error"]), "TeamPass") {
		t.Errorf("changement d'adresse : %d %v", c, out)
	}

	e.g.Rotation = true
	if c, out := envoyer("/account/rotate", map[string]any{"Machine": 1, "Motif": "m"}); c != 409 || !strings.Contains(fmt.Sprint(out["error"]), "TeamPass") {
		t.Errorf("rotation : %d %v", c, out)
	}

	// Mot de passe changé dans TeamPass : suivi dès la connexion suivante, sans copie de l'ancien.
	f.mdp.Store("autre")
	ws, _, err := e.dialSSH(e.ticket(1, nil))
	if err != nil {
		t.Fatal(err)
	}
	ctx, fin := context.WithTimeout(t.Context(), 5*time.Second)
	defer fin()
	for err == nil {
		_, _, err = ws.Read(ctx)
	}
	if ctx.Err() != nil || len(e.lignesJournal("session.ssh.echec")) != 1 {
		t.Errorf("l'ancien mot de passe a encore ouvert l'équipement : %v", err)
	}
	f.mdp.Store("motdepasse")

	// Lien, réseaux ou identifiant changés dans la base : refus, avant toute demande à TeamPass.
	for _, q := range [][2]string{
		{`UPDATE accounts SET coffre_fiche=13 WHERE id=1`, `UPDATE accounts SET coffre_fiche=12 WHERE id=1`},
		{`UPDATE accounts SET networks='127.0.0.0/7' WHERE id=1`, `UPDATE accounts SET networks='127.0.0.0/8' WHERE id=1`},
		{`UPDATE accounts SET username='root' WHERE id=1`, `UPDATE accounts SET username='svc' WHERE id=1`},
	} {
		avant := f.entree.Load()
		e.exec(q[0])
		e.refusedSSH(e.ticket(1, nil), "lien avec la fiche TeamPass")
		if f.entree.Load() != avant {
			t.Errorf("TeamPass interrogé malgré : %s", q[0])
		}
		e.exec(q[1])
	}
	e.exec(`UPDATE coffre SET actif=0`)
	e.refusedSSH(e.ticket(1, nil), "désactivé")
	e.exec(`UPDATE coffre SET actif=1`)
	ouvre()

	// Compte partagé : l'autre équipement recevrait le mot de passe de cette fiche.
	e.exec(`INSERT INTO machines(id,name,host,port,auth,kind,account_id) VALUES(7,'srv-b','192.0.2.7',22,'none','ssh',1)`)
	if c, out := envoyer("/coffre/lier", map[string]any{"Machine": 7, "Fiche": 12}); c != 409 || !strings.Contains(fmt.Sprint(out["error"]), "partagé") {
		t.Errorf("compte partagé : %d %v", c, out)
	}
	e.exec(`DELETE FROM machines WHERE id=7`)

	// Autre TeamPass : le même numéro y désigne un autre mot de passe, le lien est à refaire.
	autre := teamPass(t)
	autre.mdp.Store("celui-d-un-autre")
	_, p2, _ := strings.Cut(strings.TrimPrefix(autre.URL, "https://"), ":")
	if c, out := envoyer("/coffre/save", avec(ok, "URL", "https://coffre.exemple:"+p2)); c != 200 || out["liens"] != 1.0 {
		t.Errorf("autre TeamPass : %d %v", c, out)
	}
	e.refusedSSH(e.ticket(1, nil), "à refaire")
	if autre.entree.Load() != 0 {
		t.Error("l'autre TeamPass a été interrogé")
	}
	if c, out := envoyer("/coffre/save", ok); c != 200 {
		t.Fatal(c, out)
	}
	ouvre()

	// TeamPass en panne : accès refusé, cause au journal.
	f.CloseClientConnections()
	f.Close()
	e.refusedSSH(e.ticket(1, nil), "TeamPass injoignable")
	if l := e.lignesJournal("coffre.echec"); len(l) == 0 || !strings.Contains(l[len(l)-1], "injoignable") {
		t.Errorf("journal : %v", l)
	}

	// Un mot de passe saisi reprend la main.
	if c, _ := envoyer("/account/secret", nil); c == 200 {
		t.Error("corps inattendu accepté")
	}
	if c, out := e.postJSON("/account/secret", `{"Account":1,"Secret":"motdepasse"}`); c != 200 {
		t.Fatal(c, out)
	}
	ouvre()
}

// Un refus d'identifiants suspend les essais : TeamPass verrouillerait le compte du bastion. Un autre
// certificat est refusé avant tout envoi.
func TestCoffreRefusEtCertificat(t *testing.T) {
	e, f := setup(t), teamPass(t)
	e.exec(`INSERT INTO accounts(id,name,username,networks) VALUES(1,'c','svc','127.0.0.0/8')`)
	e.exec(`UPDATE machines SET kind='ssh',auth='none',account_id=1 WHERE id=1`)
	envoyer, ok := e.coffreEssai(f)
	if c, out := envoyer("/coffre/save", avec(ok, "MotDePasse", "faux")); c != 200 {
		t.Fatal(c, out)
	}
	for range 3 {
		if c, out := envoyer("/coffre/lier", map[string]any{"Machine": 1, "Fiche": 12}); c != 422 || !strings.Contains(fmt.Sprint(out["error"]), "refuse le compte") {
			t.Fatalf("%d %v", c, out)
		}
	}
	if n := f.entree.Load(); n != 1 {
		t.Errorf("%d essais envoyés à TeamPass au lieu d'un", n)
	}
	// Des réglages corrigés remettent les essais en route tout de suite.
	if c, out := envoyer("/coffre/save", ok); c != 200 {
		t.Fatal(c, out)
	}
	if c, out := envoyer("/coffre/lier", map[string]any{"Machine": 1, "Fiche": 12}); c != 200 {
		t.Fatal(c, out)
	}
	avant := f.entree.Load()
	if c, _ := envoyer("/coffre/save", avec(ok, "Empreinte", strings.Repeat("ab", 32))); c != 200 {
		t.Fatal(c)
	}
	if c, out := envoyer("/coffre/tester", nil); c != 422 || !strings.Contains(fmt.Sprint(out["error"]), "certificat de TeamPass a changé") || f.entree.Load() != avant {
		t.Errorf("autre certificat : %d %v", c, out)
	}
	// Hors des réseaux réglés : jamais joint.
	if c, _ := envoyer("/coffre/save", avec(ok, "Reseaux", "192.0.2.0/24")); c != 200 {
		t.Fatal(c)
	}
	if c, out := envoyer("/coffre/tester", nil); c != 422 || !strings.Contains(fmt.Sprint(out["error"]), "hors des réseaux") || f.entree.Load() != avant {
		t.Errorf("hors réseau : %d %v", c, out)
	}
}

// Un équipement sans compte : un lien refusé ne laisse rien derrière lui, un lien accepté crée le compte.
func TestCoffreEquipementSansCompte(t *testing.T) {
	e, f := setup(t), teamPass(t)
	envoyer, ok := e.coffreEssai(f)
	if c, out := envoyer("/coffre/save", ok); c != 200 {
		t.Fatal(c, out)
	}
	e.exec(`INSERT INTO machines(id,name,host,port,auth,kind) VALUES(11,'c-poste','poste.exemple',5900,'vnc','vnc'),(12,'c-web','192.0.2.8',443,'none','web'),(13,'c-ouvert','192.0.2.9',5900,'none','vnc'),(14,'c-srv','192.0.2.10',22,'none','ssh')`)
	for nom, k := range map[string]struct {
		corps map[string]any
		code  int
	}{
		"mauvais code":      {map[string]any{"Machine": 11, "Fiche": 12, "Nets": "192.0.2.0/24", "Code": "000000"}, 401},
		"nom sans réseau":   {map[string]any{"Machine": 11, "Fiche": 12}, 400},
		"fiche absente":     {map[string]any{"Machine": 11, "Fiche": 99, "Nets": "192.0.2.0/24"}, 422},
		"rien à retirer":    {map[string]any{"Machine": 11, "Fiche": 0}, 400},
		"console web":       {map[string]any{"Machine": 12, "Fiche": 12}, 400},
		"VNC sans secret":   {map[string]any{"Machine": 13, "Fiche": 12}, 400},
		"SSH sans compte":   {map[string]any{"Machine": 14, "Fiche": 12}, 400},
		"numéro impossible": {map[string]any{"Machine": 11, "Fiche": -1}, 400},
	} {
		if c, out := envoyer("/coffre/lier", k.corps); c != k.code {
			t.Errorf("%s : %d %v", nom, c, out)
		}
	}
	compte := func(q string) (n int) {
		t.Helper()
		if err := e.d.QueryRow(q).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := compte(`SELECT (SELECT count(*) FROM accounts)+(SELECT count(*) FROM machines WHERE account_id IS NOT NULL)`); n != 0 {
		t.Fatal("un refus a laissé un compte")
	}
	if c, out := envoyer("/coffre/lier", map[string]any{"Machine": 11, "Fiche": 12, "Nets": "192.0.2.0/24"}); c != 200 {
		t.Fatal(c, out)
	}
	if n := compte(`SELECT count(*) FROM machines m JOIN accounts a ON a.id=m.account_id WHERE m.id=11 AND a.networks='192.0.2.0/24' AND a.coffre_fiche=12`); n != 1 {
		t.Error("compte non créé avec le lien")
	}
	if _, err := ControlerCoffre(t.Context(), e.d, e.g.Vault); err != nil {
		t.Errorf("lien illisible : %v", err)
	}
}

// Beaucoup de lectures en même temps avec un compte refusé : un seul échec chez TeamPass, et une personne ne
// remplit pas la file des autres.
func TestCoffreLecturesSimultanees(t *testing.T) {
	e, f := setup(t), teamPass(t)
	envoyer, ok := e.coffreEssai(f)
	if c, out := envoyer("/coffre/save", avec(ok, "MotDePasse", "faux")); c != 200 {
		t.Fatal(c, out)
	}
	c, err := e.g.lireCoffre(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := range 12 {
		wg.Go(func() {
			if _, err := e.g.lireFiche(t.Context(), c, 12, fmt.Sprint("personne", i%6)); err == nil {
				t.Error("lecture acceptée")
			}
		})
	}
	wg.Wait()
	if n := f.entree.Load(); n != 1 {
		t.Errorf("%d échecs envoyés à TeamPass au lieu d'un", n)
	}

	rendre, err := e.g.tourCoffre(t.Context(), "autre")
	if err != nil {
		t.Fatal(err)
	}
	ctx, fin := context.WithCancel(t.Context())
	for range lecturesParPersonne {
		wg.Go(func() { e.g.tourCoffre(ctx, "bob") })
	}
	for {
		e.g.coffreMu.Lock()
		n := e.g.coffreLectures["bob"]
		e.g.coffreMu.Unlock()
		if n == lecturesParPersonne {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if _, err := e.g.tourCoffre(t.Context(), "bob"); err == nil || !strings.Contains(err.Error(), "trop de lectures") {
		t.Errorf("file sans limite : %v", err)
	}
	fin()
	wg.Wait()
	rendre()
	if len(e.g.coffreLectures) != 0 || len(e.g.coffreTour) != 0 {
		t.Errorf("file non vidée : %v", e.g.coffreLectures)
	}
}
