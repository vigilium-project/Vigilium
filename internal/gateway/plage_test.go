package gateway

import (
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"

	"github.com/vigilium-project/vigilium/internal/vault"
)

// regler écrit une plage comme le fait la passerelle, sans repasser par le facteur.
func (g *Gateway) regler(t *testing.T, reseaux string) {
	t.Helper()
	if g.Vault == nil {
		g.Vault, _ = vault.FromKey(vault.NewKey())
	}
	sceau := g.Vault.Seal(vault.PlageContext(), []byte(reseaux))
	g.exec(t, `UPDATE plage_equipements SET reseaux=?,sceau=? WHERE id=1`, reseaux, sceau)
	g.repMu.Lock()
	defer g.repMu.Unlock()
	if err := g.noterPlage(sceau); err != nil {
		t.Fatal(err)
	}
}

func (e *env) plage() string {
	e.t.Helper()
	s, _, err := e.g.plageEquipements(e.t.Context())
	if err != nil {
		return "ERREUR"
	}
	return s
}

// L'enregistrement exige un administrateur complet et un facteur frais à chaque fois, scelle la valeur
// et inscrit l'ancienne et la nouvelle au journal.
func TestPlageEnregistrer(t *testing.T) {
	e := setup(t)
	e.g.ReseauxGlobal = "10.9.0.0/16"
	secret := e.enrolTOTP(1)
	quand := time.Now()
	code := func() string { // chaque code ne sert qu'une fois : le pas précédent est oublié
		e.g.oublierCodes(t)
		c, err := totp.GenerateCode(secret, quand)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	demande := func(reseaux, code string) (int, map[string]any) {
		return e.postJSON("/plage/save", fmt.Sprintf(`{"Reseaux":%q,"Code":%q,"Facteur":""}`, reseaux, code))
	}
	if c, _ := demande("192.168.1.0/24", code()); c != 403 {
		t.Fatalf("sans administrateur complet : %d", c)
	}
	if c, _ := e.postJSON("/plage", `{}`); c != 403 {
		t.Fatalf("lecture sans administrateur complet : %d", c)
	}
	e.exec(`INSERT INTO user_roles VALUES(1,6)`)
	if _, out := e.postJSON("/plage", `{}`); out["reseaux"] != "10.9.0.0/16" || out["interface"] != false {
		t.Fatalf("plage du serveur attendue : %v", out)
	}
	if c, _ := demande("192.168.1.0/24", "000000"); c != 401 {
		t.Fatalf("mauvais code : %d", c)
	}
	if c, _ := demande("192.168.1.0/24", ""); c != 401 {
		t.Fatalf("sans code : %d", c)
	}
	if e.plage() != "10.9.0.0/16" {
		t.Fatal("plage changée sans facteur frais")
	}
	c1 := code()
	if c, out := demande("192.168.1.7/24, 192.168.1.0/24 2001:db8::/32", c1); c != 200 || out["reseaux"] != "192.168.1.0/24, 2001:db8::/32" {
		t.Fatalf("enregistrement : %d %v", c, out)
	}
	if c, _ := demande("172.16.0.0/16", c1); c != 401 {
		t.Fatalf("code rejoué : %d", c)
	}
	if e.plage() != "192.168.1.0/24, 2001:db8::/32" {
		t.Fatalf("plage en vigueur : %q", e.plage())
	}
	// Vidée : la valeur du serveur ne revient pas.
	if c, _ := demande("", code()); c != 200 || e.plage() != "" {
		t.Fatalf("plage vidée : %d %q", c, e.plage())
	}
	for _, detail := range []string{"10.9.0.0/16 (BASTION_RESEAUX) -> 192.168.1.0/24, 2001:db8::/32", "192.168.1.0/24, 2001:db8::/32 -> aucune"} {
		if n := e.g.compte(t, `SELECT count(*) FROM audit WHERE event='plage.modifiee' AND detail=?`, detail); n != 1 {
			t.Errorf("journal : %d ligne(s) « %s »", n, detail)
		}
	}
}

func TestPlageValidation(t *testing.T) {
	g := &Gateway{}
	for saisie, attendu := range map[string]string{
		"":                                "",
		" 192.168.1.0/24 ":                "192.168.1.0/24",
		"10.0.0.0/8;192.168.1.9":          "10.0.0.0/8, 192.168.1.9/32",
		"fd00:1:2::/48":                   "fd00:1:2::/48",
		"0.0.0.0/0":                       "!trop large",
		"::/0":                            "!trop large",
		"10.0.0.0/7":                      "!trop large",
		"2001:d00::/24":                   "!trop large",
		"127.0.0.0/8":                     "!jamais joignable",
		"169.254.0.0/16":                  "!jamais joignable",
		"0.0.0.0/8":                       "!jamais joignable",
		"224.0.0.0/8":                     "!jamais joignable",
		"::1/128":                         "!jamais joignable",
		"fe80::/64":                       "!jamais joignable",
		"::ffff:10.0.0.0/104":             "!IPv4",
		"exemple.lan":                     "!plage valide",
		"192.168.1.0/33":                  "!plage valide",
		"fe80::1%eth0":                    "!plage valide",
		strings.Repeat("10.0.0.0/8 ", 33): "!trop de plages",
		strings.Repeat(" ", 2001):         "!trop longue",
	} {
		obtenu, err := g.lirePlage(saisie)
		if m, refus := strings.CutPrefix(attendu, "!"); refus {
			if err == nil || !strings.Contains(err.Error(), m) {
				t.Errorf("%.40q : %q %v, refus attendu (%s)", saisie, obtenu, err, m)
			}
		} else if err != nil || obtenu != attendu {
			t.Errorf("%.40q : %q %v, attendu %q", saisie, obtenu, err, attendu)
		}
	}
}

// Une valeur que la passerelle n'a pas scellée est refusée, sans repli sur la plage du serveur.
func TestPlageModifieeEnBase(t *testing.T) {
	g, jeton, _ := consoleEssai(t, page)
	g.exec(t, `UPDATE grants SET account_id=NULL WHERE id=1`)
	g.ReseauxGlobal = "127.0.0.1/32"
	if w := g.demande(jeton); w.Code != 200 {
		t.Fatalf("plage du serveur : %d %s", w.Code, w.Body)
	}
	autre, _ := vault.FromKey(vault.NewKey())
	g.regler(t, "127.0.0.1/32")
	if w := g.demande(jeton); w.Code != 200 {
		t.Fatalf("plage de l'interface : %d %s", w.Code, w.Body)
	}
	for nom, f := range map[string]func(){
		"valeur élargie":           func() { g.exec(t, `UPDATE plage_equipements SET reseaux='127.0.0.0/8'`) },
		"valeur vidée":             func() { g.exec(t, `UPDATE plage_equipements SET reseaux=''`) },
		"valeur écrite sans sceau": func() { g.exec(t, `UPDATE plage_equipements SET sceau=NULL`) },
		"sceau d'une autre clé": func() {
			g.exec(t, `UPDATE plage_equipements SET sceau=?`, autre.Seal(vault.PlageContext(), []byte("127.0.0.1/32")))
		},
		"sceau d'un autre secret": func() {
			g.exec(t, `UPDATE plage_equipements SET sceau=?`, g.Vault.Seal(vault.SMTPContextAncien(), []byte("127.0.0.1/32")))
		},
		"sceau vide": func() { g.exec(t, `UPDATE plage_equipements SET sceau=x''`) },
	} {
		g.regler(t, "127.0.0.1/32")
		f()
		if w := g.demande(jeton); w.Code != 403 || !strings.Contains(w.Body.String(), "modifiée hors du bastion") {
			t.Errorf("%s : %d %s", nom, w.Code, w.Body)
		}
	}
	// Réglée à vide : tout est refusé, même si BASTION_RESEAUX permettrait l'accès.
	g.regler(t, "")
	if w := g.demande(jeton); w.Code != 403 || !strings.Contains(w.Body.String(), "Paramètres") {
		t.Errorf("plage vide : %d %s", w.Code, w.Body)
	}
	// Un compte cible ne dispense pas de la plage : ses réseaux s'y ajoutent, sans la remplacer.
	g.exec(t, `UPDATE grants SET account_id=1 WHERE id=1`)
	if w := g.demande(jeton); w.Code != 403 {
		t.Errorf("console avec compte, plage vide : %d", w.Code)
	}
	g.regler(t, "10.0.0.0/8")
	if w := g.demande(jeton); w.Code == 200 || !strings.Contains(w.Body.String(), "hors de la plage") {
		t.Errorf("console avec compte, hors de la plage : %d %s", w.Code, w.Body)
	}
	g.regler(t, "127.0.0.1/32")
	if w := g.demande(jeton); w.Code != 200 {
		t.Errorf("console avec compte, dans la plage : %d %s", w.Code, w.Body)
	}
	// Une valeur plus ancienne, pourtant bien scellée, ne revient pas.
	var ancien []byte
	if err := g.DB.QueryRow(`SELECT sceau FROM plage_equipements`).Scan(&ancien); err != nil {
		t.Fatal(err)
	}
	g.regler(t, "10.0.0.0/8")
	g.exec(t, `UPDATE plage_equipements SET reseaux='127.0.0.1/32',sceau=?`, ancien)
	if w := g.demande(jeton); w.Code != 403 || !strings.Contains(w.Body.String(), "modifiée hors du bastion") {
		t.Errorf("ancienne plage remise en base : %d %s", w.Code, w.Body)
	}
}

// Boucle locale, lien local et adresses non routables restent refusés même si la plage les couvre.
func TestPlageJamaisJoignables(t *testing.T) {
	g := &Gateway{}
	p := &plan{networks: "0.0.0.0/0, ::/0, 127.0.0.0/8, 169.254.0.0/16, fe80::/10, ::1/128", sansCompte: true}
	for _, a := range []string{"127.0.0.1", "127.8.8.8", "::1", "169.254.169.254", "fe80::1", "0.0.0.0", "::", "224.0.0.1", "ff02::1", "255.255.255.255"} {
		if g.allowedEx(netip.MustParseAddr(a), p, true) {
			t.Errorf("%s permise", a)
		}
	}
	for _, h := range []string{"127.0.0.1", "::ffff:127.0.0.1", "localhost", "169.254.169.254"} {
		p.host = h
		if c, err := g.dialPort(t.Context(), p, 443, true); err == nil || raisonWeb(err) != RaisonInterdite {
			t.Errorf("%s : %v %v", h, c, err)
		}
	}
	if !g.allowedEx(netip.MustParseAddr("192.0.2.1"), p, true) {
		t.Error("adresse ordinaire refusée")
	}
}

// Réduire la plage agit aussitôt : la requête suivante est refusée, et un écran déjà ouvert est coupé.
func TestPlageReduiteConsoleOuverte(t *testing.T) {
	parti := make(chan struct{})
	coupee := make(chan struct{})
	g, jeton, _ := consoleEssai(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/ecran" {
			return
		}
		w.(http.Flusher).Flush()
		close(parti)
		<-r.Context().Done()
		close(coupee)
	})
	g.exec(t, `UPDATE grants SET account_id=NULL WHERE id=1`)
	g.regler(t, "127.0.0.1/32")
	go func() {
		defer func() { recover() }() // le relais abandonne par une panique quand la réponse est coupée
		g.envoieWeb(jeton, "GET", "/web/ecran")
	}()
	<-parti
	g.regler(t, "192.168.1.0/24")
	select {
	case <-coupee:
	case <-time.After(5 * time.Second):
		t.Fatal("écran toujours ouvert après réduction de la plage")
	}
	g.regler(t, "127.0.0.1/32")
	for range 100 {
		if g.compte(t, `SELECT count(*) FROM vnc_sessions WHERE ended IS NOT NULL`) == 1 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	g.finie(t, "adresse de l'équipement hors de la plage autorisée")
}

// Hors plage : message propre au web, qui dit où régler.
func TestPlageHorsPlage(t *testing.T) {
	g, jeton, _ := consoleEssai(t, page)
	g.exec(t, `UPDATE grants SET account_id=NULL WHERE id=1`)
	g.regler(t, "192.168.1.0/24")
	w := g.demande(jeton)
	b, _ := io.ReadAll(w.Body)
	if w.Code != 502 || !strings.Contains(string(b), "hors de la plage autorisée") || !strings.Contains(string(b), "Paramètres") {
		t.Fatalf("%d %s", w.Code, b)
	}
}
