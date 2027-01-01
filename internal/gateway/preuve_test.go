package gateway

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"

	"github.com/vigilium-project/vigilium/internal/auth"
	"github.com/vigilium-project/vigilium/internal/vault"
)

// resceller refait la preuve de chaque console et de chaque déblocage après qu'un essai a changé la base.
// Un essai de fraude écrit par g.DB, sans passer par là.
func (g *Gateway) resceller(t *testing.T, base interface {
	Exec(string, ...any) (sql.Result, error)
	Query(string, ...any) (*sql.Rows, error)
}) {
	t.Helper()
	if g.Vault == nil {
		return
	}
	if _, err := base.Exec(`UPDATE web_tokens SET hote='console.bastion.test' WHERE hote=''`); err != nil {
		t.Fatal(err)
	}
	type sceau struct {
		cle    any
		preuve []byte
	}
	var consoles, deblocages []sceau
	l, err := base.Query(`SELECT hash,web_hash,machine_id,grant_id,reason,mfa,started,expires,hote,coalesce((SELECT user_id FROM web_sessions WHERE hash=web_hash),0) FROM web_tokens`)
	if err != nil {
		t.Fatal(err)
	}
	for l.Next() {
		var a acces
		if err := l.Scan(&a.hash, &a.session, &a.machine, &a.grant, &a.motif, &a.facteur, &a.debut, &a.expire, &a.hote, &a.personne); err != nil {
			t.Fatal(err)
		}
		consoles = append(consoles, sceau{a.hash, g.sceller(contexteConsole(a))})
	}
	l.Close()
	if l, err = base.Query(`SELECT id,user_id,grant_id,machine_id,reason,created,expires FROM breakglass`); err != nil {
		t.Fatal(err)
	}
	for l.Next() {
		var id, user, grant, machine, cree, expire int64
		var motif string
		if err := l.Scan(&id, &user, &grant, &machine, &motif, &cree, &expire); err != nil {
			t.Fatal(err)
		}
		deblocages = append(deblocages, sceau{id, g.sceller(contexteDeblocage(user, grant, machine, motif, cree, expire))})
	}
	l.Close()
	for _, s := range consoles {
		if _, err := base.Exec(`UPDATE web_tokens SET preuve=? WHERE hash=?`, s.preuve, s.cle); err != nil {
			t.Fatal(err)
		}
	}
	for _, s := range deblocages {
		if _, err := base.Exec(`UPDATE breakglass SET preuve=? WHERE id=?`, s.preuve, s.cle); err != nil {
			t.Fatal(err)
		}
	}
}

// demander envoie une demande du portail à la passerelle, avec la session de la personne.
func (g *Gateway) demander(t *testing.T, tok, chemin string, in any) (int, map[string]any) {
	t.Helper()
	b, _ := json.Marshal(in)
	r := httptest.NewRequest("POST", chemin, bytes.NewReader(b))
	r.Header.Set("X-Bastion-Client", "10.0.0.7")
	r.AddCookie(&http.Cookie{Name: Cookie, Value: tok})
	w := httptest.NewRecorder()
	g.Handler().ServeHTTP(w, r)
	var out map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("%s : %s", chemin, w.Body)
	}
	return w.Code, out
}

// oublierCodes laisse resservir un code : un essai n'attend pas trente secondes entre deux actions.
func (g *Gateway) oublierCodes(t *testing.T) {
	t.Helper()
	if _, err := g.DB.Exec(`UPDATE users SET totp_step=0`); err != nil {
		t.Fatal(err)
	}
	g.totpMu.Lock()
	g.totpVus = nil
	g.totpMu.Unlock()
}

// totpEssai donne un TOTP à la personne n° 1 et rend de quoi calculer ses codes.
func (g *Gateway) totpEssai(t *testing.T) func(decalage time.Duration) string {
	t.Helper()
	k, err := totp.Generate(totp.GenerateOpts{Issuer: "Bastion", AccountName: "u"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.DB.Exec(`UPDATE users SET totp_ok=1,totp_enc=? WHERE id=1`, g.Vault.Seal(vault.TOTPContext(1), []byte(k.Secret()))); err != nil {
		t.Fatal(err)
	}
	return func(d time.Duration) string {
		c, err := totp.GenerateCode(k.Secret(), time.Now().Add(d))
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
}

// Le ticket n'existe que si la passerelle a elle-même vérifié le code, et un code ne sert qu'une fois, même
// si la mémoire en base du dernier code est remise à zéro.
func TestAccesFacteurVerifieParLaPasserelle(t *testing.T) {
	e := setup(t)
	code := e.g.totpEssai(t)
	e.exec(`UPDATE grants SET need_mfa=1,need_reason=1`)
	in := map[string]any{"Machine": 1, "Grant": 1}
	essai := func(attendu int, motif, c string) string {
		t.Helper()
		in["Motif"], in["Code"] = motif, c
		n, out := e.g.demander(t, e.tok, "/acces/ouvrir", in)
		if n != attendu {
			t.Fatalf("réponse %d %v, attendu %d", n, out, attendu)
		}
		j, _ := out["jeton"].(string)
		return j
	}
	essai(409, " ", code(0)) // sans motif : le code n'est pas consommé
	essai(401, "panne", "000000")
	bon := code(0)
	jeton := essai(200, "panne", bon)
	c, ws := e.open(jeton)
	c.Close()
	ws.CloseNow()
	essai(401, "panne", bon)
	e.exec(`UPDATE users SET totp_step=0`)
	essai(401, "panne", bon)
	// Un web ne s'ouvre pas par ce chemin, et une autorisation d'un autre non plus.
	in["Console"] = true
	essai(409, "panne", "")
	in["Console"], in["Machine"] = false, 2
	essai(409, "panne", "")
}

// Une ligne écrite, recopiée, modifiée ou remise en base par le portail ne vaut rien.
func TestTicketFalsifie(t *testing.T) {
	e := setup(t)
	e.exec(`UPDATE grants SET need_mfa=1`)
	hash := auth.Hash("k")
	poser := func(preuve []byte, mfa bool, expire int64) {
		t.Helper()
		e.exec(`DELETE FROM tickets`)
		e.exec(`INSERT INTO tickets(hash,web_hash,machine_id,grant_id,reason,mfa,expires,preuve) VALUES(?,?,1,1,'',?,?,?)`, hash, auth.Hash(e.tok), mfa, expire, preuve)
	}
	expire := time.Now().Unix() + 15
	a := acces{hash: hash, session: auth.Hash(e.tok), personne: 1, machine: 1, grant: 1, expire: expire}
	sansFacteur := e.g.sceller(e.g.contexteBref("ticket", a))
	a.facteur = true
	valable := e.g.sceller(e.g.contexteBref("ticket", a))
	for nom, f := range map[string]func(){
		"sans preuve":              func() { poser(nil, true, expire) },
		"facteur ajouté":           func() { poser(sansFacteur, true, expire) },
		"échéance repoussée":       func() { poser(valable, true, expire+60) },
		"preuve d'un autre genre":  func() { poser(e.g.sceller(e.g.contexteBref("passage", a)), true, expire) },
		"preuve d'un autre coffre": func() { poser([]byte("x"), true, expire) },
	} {
		f()
		if _, err := e.g.prendre(t.Context(), "tickets", "ticket", "k"); err == nil {
			t.Errorf("%s : accepté", nom)
		}
	}
	poser(sansFacteur, false, expire)
	e.refused("k", "code TOTP requis")
	e.g.consommes = nil
	poser(valable, true, expire)
	c, ws := e.open("k")
	c.Close()
	ws.CloseNow()
	poser(valable, true, expire) // remis en base après usage
	e.refused("k", "refusé")
}

func TestDeblocageFalsifie(t *testing.T) {
	g, jeton, session := consoleEssai(t, page)
	g.exec(t, debloque)
	if w := g.demande(jeton); w.Code != 200 {
		t.Fatalf("déblocage de la passerelle refusé : %s", w.Body)
	}
	for _, q := range []string{
		`UPDATE breakglass SET preuve=NULL`,
		`UPDATE breakglass SET expires=expires+1`,
		`UPDATE web_tokens SET preuve=NULL`,
	} {
		g.exec(t, `UPDATE breakglass SET reason=reason`) // repart d'une base saine
		g.exec(t, `UPDATE web_tokens SET web_hash=?,session_id=0`, session)
		if _, err := g.DB.Exec(q); err != nil {
			t.Fatal(err)
		}
		if w := g.demande(jeton); w.Code != 403 {
			t.Errorf("%s : %d", q, w.Code)
		}
	}
}

// Le déblocage : motif et facteur toujours renouvelé, exigés ici, et rien n'est posé sans eux.
func TestDebloquer(t *testing.T) {
	e := setup(t)
	code := e.g.totpEssai(t)
	nombre := func() (n int) {
		e.d.QueryRow(`SELECT count(*) FROM breakglass`).Scan(&n)
		return
	}
	in := map[string]any{"Machine": 1, "Grant": 1, "Motif": "astreinte", "Code": "000000"}
	if n, _ := e.g.demander(t, e.tok, "/acces/debloquer", in); n != 409 {
		t.Fatalf("sans la fonction : %d", n)
	}
	e.exec(`UPDATE grants SET features=features|1024`)
	if _, out := e.g.demander(t, e.tok, "/acces/debloquer", in); out["inutile"] != true {
		t.Fatalf("dans la plage : %v", out)
	}
	e.exec(`UPDATE timeframes SET hours='0,0,0,0,0,0,0' WHERE id=1`)
	if n, _ := e.g.demander(t, e.tok, "/acces/debloquer", in); n != 401 || nombre() != 0 {
		t.Fatalf("mauvais code : %d, %d déblocage(s)", n, nombre())
	}
	in["Code"] = code(0)
	in["Motif"] = " "
	if n, _ := e.g.demander(t, e.tok, "/acces/debloquer", in); n != 409 || nombre() != 0 {
		t.Fatalf("sans motif : %d", n)
	}
	in["Motif"] = "astreinte"
	if n, out := e.g.demander(t, e.tok, "/acces/debloquer", in); n != 200 || nombre() != 1 {
		t.Fatalf("bon code : %d %v", n, out)
	}
	if d, err := e.g.droits(t.Context(), 1, 1, 1); err != nil || !d.Record {
		t.Fatalf("accès débloqué : %+v, %v", d, err)
	}
}

// Du passage à la console : une seule fois, sur la bonne adresse, et la console ne vaut que là.
func TestPassageConsole(t *testing.T) {
	g, _, _ := consoleEssai(t, page)
	var tok string
	tok, err := auth.NewSession(t.Context(), g.DB, 1, auth.StageFull, "10.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	passage := func() string {
		n, out := g.demander(t, tok, "/acces/ouvrir", map[string]any{"Console": true, "Machine": 1, "Grant": 1})
		if n != 200 {
			t.Fatalf("passage : %d %v", n, out)
		}
		return out["jeton"].(string)
	}
	const moi = "c1.console.bastion.test"
	if n, _ := g.demander(t, "", "/console/ouvrir", map[string]any{"Passage": passage(), "Hote": "c5.console.bastion.test"}); n != 409 {
		t.Fatalf("autre équipement : %d", n)
	}
	p := passage()
	n, out := g.demander(t, "", "/console/ouvrir", map[string]any{"Passage": p, "Hote": moi})
	if n != 200 {
		t.Fatalf("ouverture : %d %v", n, out)
	}
	if n, _ := g.demander(t, "", "/console/ouvrir", map[string]any{"Passage": p, "Hote": moi}); n != 409 {
		t.Fatalf("passage rejoué : %d", n)
	}
	jeton := out["jeton"].(string)
	if w := g.envoieWeb(jeton, "GET", "/web/", "Host", moi); w.Code != 200 {
		t.Fatalf("console : %d %s", w.Code, w.Body)
	}
	if w := g.envoieWeb(jeton, "GET", "/web/", "Host", "c1.console.autre.test"); w.Code != 403 {
		t.Fatalf("autre nom d'hôte : %d", w.Code)
	}
}
