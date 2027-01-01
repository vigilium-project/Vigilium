package gateway

import (
	"context"
	"crypto/tls"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/vigilium-project/vigilium/internal/audit"
	"github.com/vigilium-project/vigilium/internal/coffre"
	"github.com/vigilium-project/vigilium/internal/confiance"
	"github.com/vigilium-project/vigilium/internal/echange"
	"github.com/vigilium-project/vigilium/internal/rfb"
	"github.com/vigilium-project/vigilium/internal/vault"
	"github.com/vigilium-project/vigilium/internal/webproxy"
)

// Mots de passe tenus par un coffre TeamPass. Un compte cible relié à une fiche n'a plus de mot de passe dans
// la base : il est lu à chaque connexion, par la passerelle seule, et oublié aussitôt. Coffre injoignable,
// certificat différent, fiche absente ou lien modifié : l'accès est refusé, avec la cause. Jamais de copie de
// secours : un mot de passe retiré ou changé dans TeamPass l'est aussi pour le bastion.
//
// Ce que le portail pourrait écrire dans la base ne suffit à rien :
//   - le mot de passe et la clé d'API du bastion sont scellés avec l'adresse, le certificat, les réseaux et le
//     compte : ils ne partent que vers le TeamPass choisi par un administrateur complet ;
//   - le lien entre un compte et une fiche est scellé avec l'adresse de TeamPass, l'identifiant et les réseaux du
//     compte : une autre fiche, un autre équipement ou un autre TeamPass le rend nul.

const delaiCoffre = 10 * time.Second

// pauseCoffre : après un refus des identifiants, plus aucun essai pendant ce temps. TeamPass verrouille un
// compte qui échoue trop souvent, et chaque session en ferait un de plus.
const pauseCoffre = time.Minute

// lecturesParPersonne borne les lectures en cours ou en attente d'une même personne : elles passent une par une,
// et personne ne doit remplir la file des autres.
const lecturesParPersonne = 4

type reglagesCoffre struct {
	actif                          bool
	url, empreinte, reseaux, login string
	boite                          []byte
}

type secretsCoffre struct{ MotDePasse, Cle string }

func (c reglagesCoffre) contexte() string {
	return vault.CoffreContext(c.actif, c.url, c.empreinte, c.reseaux, c.login)
}

func (g *Gateway) lireCoffre(ctx context.Context) (c reglagesCoffre, err error) {
	err = g.DB.QueryRowContext(ctx, `SELECT actif,url,empreinte,reseaux,login,secret_enc FROM coffre WHERE id=1`).
		Scan(&c.actif, &c.url, &c.empreinte, &c.reseaux, &c.login, &c.boite)
	return c, err
}

// planCoffre rend de quoi joindre TeamPass par dialPort, donc avec tous les contrôles d'adresse d'une cible.
func planCoffre(c reglagesCoffre) (*plan, int, error) {
	u, err := coffre.Adresse(c.url)
	if err != nil {
		return nil, 0, rfb.Refused{Msg: err.Error()}
	}
	port := 443
	if s := u.Port(); s != "" {
		port, _ = strconv.Atoi(s)
	}
	return &plan{host: u.Hostname(), networks: c.reseaux, mName: "TeamPass"}, port, nil
}

// clientCoffre prépare une lecture. L'appelant appelle fermer.
func (g *Gateway) clientCoffre(c reglagesCoffre) (cl *coffre.Client, obtenu *string, fermer func(), err error) {
	p, port, err := planCoffre(c)
	if err != nil {
		return nil, nil, nil, err
	}
	emp, err := confiance.ParseEmpreinte(c.empreinte)
	if err != nil {
		return nil, nil, nil, rfb.Refused{Msg: "certificat de TeamPass jamais validé : page Paramètres"}
	}
	clair, err := g.Vault.Open(c.contexte(), c.boite)
	if err != nil {
		return nil, nil, nil, rfb.Refused{Msg: "réglages de TeamPass modifiés hors du bastion : à ressaisir dans les Paramètres"}
	}
	defer clear(clair)
	var s secretsCoffre
	if err := json.Unmarshal(clair, &s); err != nil {
		return nil, nil, nil, err
	}
	obtenu = new(string)
	t := &http.Transport{
		Proxy: nil, // jamais par un intermédiaire
		DialTLSContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			cfg, err := webproxy.ConfigTLS(p.host, confiance.New(emp), nil)
			if err != nil {
				return nil, err
			}
			brut, err := g.dialPort(ctx, p, port, true)
			if err != nil {
				return nil, err
			}
			tc := tls.Client(brut, cfg)
			if err := tc.HandshakeContext(ctx); err != nil {
				brut.Close()
				return nil, err
			}
			*obtenu = echange.TLS(tc.ConnectionState())
			return tc, nil
		},
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			return nil, errors.New("connexion en clair interdite")
		},
	}
	return &coffre.Client{URL: c.url, Login: c.login, MotDePasse: s.MotDePasse, Cle: s.Cle, Transport: t}, obtenu, t.CloseIdleConnections, nil
}

// causeCoffre rend une phrase courte, montrable, pour une erreur du coffre.
func causeCoffre(err error) string {
	var r rfb.Refused
	switch {
	case errors.As(err, &r):
		if strings.HasPrefix(r.Msg, "adresse interdite") {
			return "TeamPass est hors des réseaux réglés pour lui dans les Paramètres"
		}
		if r.Msg == "machine injoignable" || r.Msg == "nom de machine introuvable" {
			return "TeamPass injoignable (" + r.Msg + ")"
		}
		return r.Msg
	case errors.Is(err, confiance.ErrInconnu):
		return "le certificat de TeamPass a changé : à comparer puis valider dans les Paramètres"
	}
	for _, e := range []error{coffre.ErrIdentifiants, coffre.ErrDesactivee, coffre.ErrAbsente, coffre.ErrInterdite, coffre.ErrSansSecret, coffre.ErrReponse} {
		if errors.Is(err, e) {
			return e.Error()
		}
	}
	return "TeamPass ne répond pas"
}

// tourCoffre attend le tour de cette personne : TeamPass n'est interrogé qu'une fois à la fois, sinon plusieurs
// sessions ouvertes ensemble feraient autant d'échecs avant que la pause ne joue. L'appelant appelle rendre.
func (g *Gateway) tourCoffre(ctx context.Context, acteur string) (rendre func(), err error) {
	g.coffreMu.Lock()
	if g.coffreTour == nil {
		g.coffreTour, g.coffreLectures = make(chan struct{}, 1), map[string]int{}
	}
	if g.coffreLectures[acteur] >= lecturesParPersonne {
		g.coffreMu.Unlock()
		return nil, rfb.Refused{Msg: "trop de lectures de TeamPass en même temps : réessayez dans quelques secondes"}
	}
	g.coffreLectures[acteur]++
	g.coffreMu.Unlock()
	partir := func() {
		g.coffreMu.Lock()
		defer g.coffreMu.Unlock()
		if g.coffreLectures[acteur]--; g.coffreLectures[acteur] == 0 {
			delete(g.coffreLectures, acteur)
		}
	}
	attente := time.NewTimer(delaiCoffre)
	defer attente.Stop()
	select {
	case g.coffreTour <- struct{}{}:
		return func() { <-g.coffreTour; partir() }, nil
	case <-attente.C:
		err = rfb.Refused{Msg: "TeamPass met trop de temps à répondre : réessayez"}
	case <-ctx.Done():
		err = ctx.Err()
	}
	partir()
	return nil, err
}

// noterCoffre suspend les essais après un refus des identifiants, et les remet en route après un succès.
func (g *Gateway) noterCoffre(err error) {
	g.coffreMu.Lock()
	defer g.coffreMu.Unlock()
	switch {
	case errors.Is(err, coffre.ErrIdentifiants):
		g.coffrePause = time.Now().Add(pauseCoffre)
	case err == nil:
		g.coffrePause = time.Time{}
	}
}

// lireFiche lit une fiche avec ces réglages.
func (g *Gateway) lireFiche(ctx context.Context, c reglagesCoffre, fiche int64, acteur string) (coffre.Fiche, error) {
	if !c.actif {
		return coffre.Fiche{}, rfb.Refused{Msg: "le coffre TeamPass est désactivé dans les Paramètres"}
	}
	rendre, err := g.tourCoffre(ctx, acteur)
	if err != nil {
		return coffre.Fiche{}, err
	}
	defer rendre()
	g.coffreMu.Lock()
	pause := time.Now().Before(g.coffrePause)
	g.coffreMu.Unlock()
	if pause {
		return coffre.Fiche{}, coffre.ErrIdentifiants
	}
	cl, _, fermer, err := g.clientCoffre(c)
	if err != nil {
		return coffre.Fiche{}, err
	}
	defer fermer()
	ctx, fin := context.WithTimeout(ctx, delaiCoffre)
	defer fin()
	f, err := cl.Lire(ctx, fiche)
	g.noterCoffre(err)
	return f, err
}

// secretCompte rend le mot de passe d'un compte cible, du coffre du bastion ou de TeamPass. L'appelant l'efface.
func (g *Gateway) secretCompte(ctx context.Context, acc int64, user, reseaux string, boite []byte, acteur, ip string) ([]byte, error) {
	var fiche int64
	var sceau []byte
	if err := g.DB.QueryRowContext(ctx, `SELECT coffre_fiche,coffre_sceau FROM accounts WHERE id=?`, acc).Scan(&fiche, &sceau); err != nil {
		return nil, err
	}
	if fiche == 0 {
		return g.Vault.Open(vault.AccountContext(acc, user, reseaux), boite)
	}
	f, err := func() (coffre.Fiche, error) {
		c, err := g.lireCoffre(ctx)
		if err != nil {
			return coffre.Fiche{}, err
		}
		if v, err := g.Vault.Open(vault.LienCoffreContext(c.url, acc, user, reseaux, fiche), sceau); err != nil || string(v) != preuveValeur {
			return coffre.Fiche{}, rfb.Refused{Msg: "lien avec la fiche TeamPass à refaire sur la fiche de l'équipement : l'adresse de TeamPass a changé, ou le lien a été modifié hors du bastion"}
		}
		f, err := g.lireFiche(ctx, c, fiche, acteur)
		if err == nil && !coffre.MemeLogin(f.Login, user) {
			clear(f.MotDePasse)
			err = rfb.Refused{Msg: "l'identifiant de la fiche TeamPass n'est plus celui de cet équipement"}
		}
		return f, err
	}()
	if err != nil {
		cause := causeCoffre(err)
		slog.Warn("lecture dans TeamPass", "compte", acc, "fiche", fiche, "err", err)
		if e := audit.Log(context.WithoutCancel(ctx), g.DB, acteur, ip, "coffre.echec", fmt.Sprintf("compte n° %d, fiche %d : %s", acc, fiche, cause)); e != nil {
			slog.Error("journal", "err", e)
		}
		return nil, rfb.Refused{Msg: cause}
	}
	return f.MotDePasse, nil
}

// coffreLire dit à un administrateur complet quels réglages sont en place, sans aucun secret.
func (g *Gateway) coffreLire(w http.ResponseWriter, r *http.Request) {
	if g.administrateurComplet(w, r) == nil {
		return
	}
	var in struct{}
	if !body(w, r, &in) {
		return
	}
	c, err := g.lireCoffre(r.Context())
	if err != nil {
		g.fail(w, err)
		return
	}
	altere := false
	if len(c.boite) > 0 {
		clair, err := g.Vault.Open(c.contexte(), c.boite)
		clear(clair)
		altere = err != nil
	}
	reply(w, 200, map[string]any{"actif": c.actif, "url": c.url, "empreinte": c.empreinte, "reseaux": c.reseaux, "login": c.login,
		"regle": len(c.boite) > 0, "altere": altere})
}

// coffreInspecter lit le certificat présenté par TeamPass, sans rien lui envoyer, pour qu'une personne le
// compare avant de l'enregistrer.
func (g *Gateway) coffreInspecter(w http.ResponseWriter, r *http.Request) {
	if g.administrateurComplet(w, r) == nil {
		return
	}
	var in struct{ URL, Reseaux string }
	if !body(w, r, &in) {
		return
	}
	c, err := adresseCoffre(in.URL, in.Reseaux)
	if err != nil {
		reply(w, 400, map[string]string{"error": err.Error()})
		return
	}
	p, port, err := planCoffre(c)
	if err != nil {
		g.fail(w, err)
		return
	}
	emp, expire, err := g.webInspecter(r.Context(), p, port)
	if err != nil {
		slog.Warn("inspection de TeamPass", "err", err)
		reply(w, 502, map[string]string{"error": causeCoffre(err)})
		return
	}
	reply(w, 200, map[string]any{"empreinte": emp.String(), "expire": expire.Unix(), "url": c.url, "reseaux": c.reseaux})
}

// adresseCoffre contrôle l'adresse et déduit ou contrôle les réseaux où TeamPass peut être joint.
func adresseCoffre(adresse, reseaux string) (c reglagesCoffre, err error) {
	u, err := coffre.Adresse(adresse)
	if err != nil {
		return c, err
	}
	c.url = u.String()
	c.reseaux, err = netsPour(u.Hostname(), reseaux)
	return c, err
}

// coffreSave enregistre les réglages. Le mot de passe et la clé d'API ne suivent jamais une autre adresse, un
// autre certificat, un autre réseau ou un autre compte : ils sont alors à ressaisir.
func (g *Gateway) coffreSave(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	s := g.administrateurComplet(w, r)
	if s == nil {
		return
	}
	var in struct {
		Actif                                                          bool
		URL, Reseaux, Empreinte, Login, MotDePasse, Cle, Code, Facteur string
	}
	if !body(w, r, &in) {
		return
	}
	refus := func(code int, texte string) { reply(w, code, map[string]string{"error": texte}) }
	ancien, err := g.lireCoffre(ctx)
	if err != nil {
		g.fail(w, err)
		return
	}
	c, err := adresseCoffre(in.URL, in.Reseaux)
	if err != nil {
		refus(400, err.Error())
		return
	}
	emp, err := confiance.ParseEmpreinte(in.Empreinte)
	if err != nil {
		refus(400, "empreinte du certificat manquante ou invalide : lisez-la d'abord avec « Lire le certificat »")
		return
	}
	c.actif, c.empreinte, c.login = in.Actif, emp.String(), strings.TrimSpace(in.Login)
	if c.login == "" || len(c.login) > 200 || len(in.MotDePasse) > 500 || len(in.Cle) > 500 {
		refus(400, "compte du bastion dans TeamPass manquant ou trop long")
		return
	}
	var clair []byte
	switch {
	case in.MotDePasse != "" && in.Cle != "":
		if clair, err = json.Marshal(secretsCoffre{in.MotDePasse, strings.TrimSpace(in.Cle)}); err != nil {
			g.fail(w, err)
			return
		}
	case in.MotDePasse != "" || in.Cle != "":
		refus(400, "saisissez le mot de passe ET la clé d'API, ou aucun des deux pour garder ceux enregistrés")
		return
	case len(ancien.boite) == 0:
		refus(400, "saisissez le mot de passe et la clé d'API du compte du bastion dans TeamPass")
		return
	case c.url != ancien.url || c.empreinte != ancien.empreinte || c.reseaux != ancien.reseaux || c.login != ancien.login:
		refus(400, "adresse, réseaux, certificat ou compte changés : ressaisissez le mot de passe et la clé d'API")
		return
	default:
		if clair, err = g.Vault.Open(ancien.contexte(), ancien.boite); err != nil {
			refus(400, "réglages modifiés hors du bastion : ressaisissez le mot de passe et la clé d'API")
			return
		}
	}
	c.boite = g.Vault.Seal(c.contexte(), clair)
	clear(clair)
	if !g.facteurFrais(w, r, s.UserID, in.Code, in.Facteur) {
		return
	}
	if err := audit.Log(ctx, g.DB, s.Name, clientIP(r), "coffre.modifie", fmt.Sprintf("%s, réseaux %s, compte %s, certificat %s, actif=%t",
		c.url, c.reseaux, c.login, c.empreinte, c.actif)); err != nil {
		g.fail(w, err)
		return
	}
	if _, err := g.DB.ExecContext(ctx, `UPDATE coffre SET actif=?,url=?,empreinte=?,reseaux=?,login=?,secret_enc=?,maj=? WHERE id=1`,
		c.actif, c.url, c.empreinte, c.reseaux, c.login, c.boite, time.Now().Unix()); err != nil {
		g.fail(w, err)
		return
	}
	g.noterCoffre(nil)
	liens := 0 // liens que la nouvelle adresse rend nuls
	if c.url != ancien.url {
		if err := g.DB.QueryRowContext(ctx, `SELECT count(*) FROM accounts WHERE coffre_fiche<>0`).Scan(&liens); err != nil {
			g.fail(w, err)
			return
		}
	}
	reply(w, 200, map[string]any{"ok": true, "liens": liens})
}

// coffreTester ouvre TeamPass avec les réglages enregistrés, même désactivé, et lit une fiche si on en donne
// une. Le mot de passe lu n'est jamais rendu : seulement le nom de la fiche et son identifiant. Lire une fiche
// demande un facteur frais : sans lui, une session volée ferait la liste de tout ce que le bastion peut lire.
func (g *Gateway) coffreTester(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	s := g.administrateurComplet(w, r)
	if s == nil {
		return
	}
	var in struct {
		Fiche         int64
		Code, Facteur string
	}
	if !body(w, r, &in) {
		return
	}
	if in.Fiche != 0 && !g.facteurFrais(w, r, s.UserID, in.Code, in.Facteur) {
		return
	}
	rendre, err := g.tourCoffre(ctx, s.Name)
	if err != nil {
		reply(w, 503, map[string]string{"error": causeCoffre(err)})
		return
	}
	defer rendre()
	c, err := g.lireCoffre(ctx)
	if err != nil {
		g.fail(w, err)
		return
	}
	if len(c.boite) == 0 {
		reply(w, 400, map[string]string{"error": "enregistrez d'abord les réglages de TeamPass"})
		return
	}
	cl, obtenu, fermer, err := g.clientCoffre(c)
	rep := map[string]any{}
	if err == nil {
		defer fermer()
		ctxEssai, fin := context.WithTimeout(ctx, delaiCoffre)
		defer fin()
		if in.Fiche > 0 {
			var f coffre.Fiche
			if f, err = cl.Lire(ctxEssai, in.Fiche); err == nil {
				clear(f.MotDePasse)
				rep["fiche"], rep["login"] = f.Nom, f.Login
			}
		} else {
			_, rep["version"], err = cl.Ouvrir(ctxEssai)
		}
		g.noterCoffre(err)
		rep["echange"] = echange.Phrase(*obtenu)
	}
	resultat := "réussi"
	if err != nil {
		slog.Warn("essai de TeamPass", "err", err)
		resultat = "échec : " + causeCoffre(err)
	}
	if in.Fiche > 0 {
		resultat += fmt.Sprintf(", fiche %d", in.Fiche)
	}
	if e := audit.Log(ctx, g.DB, s.Name, clientIP(r), "coffre.essai", resultat); e != nil {
		g.fail(w, e)
		return
	}
	if err != nil {
		reply(w, 422, map[string]string{"error": causeCoffre(err)})
		return
	}
	reply(w, 200, rep)
}

// coffreLier relie un équipement à une fiche de TeamPass (Fiche=0 : retire le lien). La fiche est lue avant
// d'être reliée, son identifiant doit être celui du compte, et le mot de passe local est effacé. Un équipement
// sans compte en reçoit un, créé dans la même écriture que le lien : un refus ne change rien. Réservé à un
// administrateur complet avec un facteur frais : relier une fiche fait partir son mot de passe vers
// l'équipement. Ouvert à qui gère les équipements, il permettrait de se faire envoyer n'importe quel mot de
// passe visible du compte du bastion.
func (g *Gateway) coffreLier(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	s := g.administrateurComplet(w, r)
	if s == nil {
		return
	}
	var in struct {
		Machine, Fiche      int64
		Nets, Code, Facteur string
	}
	if !body(w, r, &in) {
		return
	}
	refus := func(code int, texte string) { reply(w, code, map[string]string{"error": texte}) }
	if in.Fiche < 0 {
		refus(400, "numéro de fiche invalide")
		return
	}
	if !g.facteurFrais(w, r, s.UserID, in.Code, in.Facteur) {
		return
	}
	var nom, hote, genre, auth string
	var acc int64
	switch err := g.DB.QueryRowContext(ctx, `SELECT name,host,kind,auth,coalesce(account_id,0) FROM machines WHERE id=?`, in.Machine).
		Scan(&nom, &hote, &genre, &auth, &acc); {
	case errors.Is(err, sql.ErrNoRows):
		refus(404, "équipement inconnu")
		return
	case err != nil:
		g.fail(w, err)
		return
	case genre != "ssh" && (genre != "vnc" || auth == "none"):
		refus(400, "cet équipement n'utilise pas de mot de passe")
		return
	case acc == 0 && in.Fiche == 0:
		refus(400, "cet équipement n'est relié à aucune fiche")
		return
	}
	var user, reseaux string
	if acc == 0 {
		var err error
		if reseaux, err = netsPour(hote, in.Nets); err != nil {
			refus(400, err.Error())
			return
		}
	} else {
		verrou := g.compteVerrou(acc)
		verrou.Lock()
		defer verrou.Unlock()
		var attente bool
		if err := g.DB.QueryRowContext(ctx, `SELECT username,networks,secret_pending_enc IS NOT NULL FROM accounts WHERE id=?`, acc).
			Scan(&user, &reseaux, &attente); err != nil {
			g.fail(w, err)
			return
		}
		if attente {
			refus(409, "une rotation de mot de passe est en attente pour ce compte : relancez-la d'abord")
			return
		}
	}
	evenement, detail, url := "coffre.lien_retire", nom, ""
	if in.Fiche > 0 {
		if user == "" && (genre == "ssh" || auth == "mslogon") {
			refus(400, "enregistrez d'abord l'identifiant de l'équipement : il est comparé à celui de la fiche")
			return
		}
		if acc != 0 {
			autres, err := g.autresCibles(ctx, acc, in.Machine)
			if err != nil {
				g.fail(w, err)
				return
			}
			if autres > 0 {
				refus(409, "compte partagé par plusieurs cibles : lien refusé, les autres recevraient aussi le mot de passe de cette fiche")
				return
			}
		}
		c, err := g.lireCoffre(ctx)
		if err != nil {
			g.fail(w, err)
			return
		}
		f, err := g.lireFiche(ctx, c, in.Fiche, s.Name)
		if err != nil {
			slog.Warn("lien avec TeamPass", "fiche", in.Fiche, "err", err)
			refus(422, causeCoffre(err))
			return
		}
		clear(f.MotDePasse)
		if !coffre.MemeLogin(f.Login, user) {
			refus(409, fmt.Sprintf("la fiche « %s » est pour l'identifiant « %s », l'équipement attend « %s »", f.Nom, f.Login, user))
			return
		}
		evenement, detail, url = "coffre.lien", fmt.Sprintf("%s, fiche %d « %s », réseaux %s", nom, in.Fiche, f.Nom, reseaux), c.url
	}
	if err := audit.Log(ctx, g.DB, s.Name, clientIP(r), evenement, detail); err != nil {
		g.fail(w, err)
		return
	}
	if err := g.ecrireLien(ctx, in.Machine, acc, in.Fiche, nom, user, reseaux, url); err != nil {
		g.fail(w, err)
		return
	}
	reply(w, 200, map[string]bool{"ok": true})
}

// ecrireLien écrit le lien en une fois, avec le compte de l'équipement s'il n'en avait pas. Une fiche ou un
// compte changé entre-temps annule tout.
func (g *Gateway) ecrireLien(ctx context.Context, machine, acc, fiche int64, nom, user, reseaux, url string) error {
	tx, err := g.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	une := func(q string, args ...any) (int64, error) {
		r, err := tx.ExecContext(ctx, q, args...)
		if err != nil {
			return 0, err
		}
		if n, err := r.RowsAffected(); err != nil || n != 1 {
			return 0, fmt.Errorf("lien TeamPass : %d ligne(s) touchée(s) au lieu de 1 (équipement modifié entre-temps)", n)
		}
		return r.LastInsertId()
	}
	if acc == 0 {
		if acc, err = une(`INSERT INTO accounts(name,username,networks) VALUES(?,?,?)`, nom, user, reseaux); err != nil {
			return err
		}
		if _, err = une(`UPDATE machines SET account_id=? WHERE id=? AND account_id IS NULL`, acc, machine); err != nil {
			return err
		}
	}
	var sceau []byte
	if fiche > 0 {
		sceau = g.Vault.Seal(vault.LienCoffreContext(url, acc, user, reseaux, fiche), []byte(preuveValeur))
	}
	if _, err = une(`UPDATE accounts SET coffre_fiche=?,coffre_sceau=?,secret_enc=NULL WHERE id=? AND username=? AND networks=? AND secret_pending_enc IS NULL`,
		fiche, sceau, acc, user, reseaux); err != nil {
		return err
	}
	return tx.Commit()
}
