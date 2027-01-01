package portal

import (
	"bytes"
	"encoding/base64"
	"errors"
	"html/template"
	"image/png"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/pquerna/otp"

	"github.com/vigilium-project/vigilium/internal/access"
	"github.com/vigilium-project/vigilium/internal/audit"
	"github.com/vigilium-project/vigilium/internal/auth"
	"github.com/vigilium-project/vigilium/internal/gateway"
	"github.com/vigilium-project/vigilium/internal/ldapauth"
)

const badLogin = "Identifiant ou mot de passe refusé."

func setCookie(w http.ResponseWriter, v string) {
	c := &http.Cookie{Name: gateway.Cookie, Value: v, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode}
	if v == "" {
		c.MaxAge = -1
	}
	http.SetCookie(w, c)
}

func (p *Portal) loginPage(w http.ResponseWriter, r *http.Request) {
	c, err := p.load(w, r)
	if err == nil && c != nil {
		http.Redirect(w, r, map[string]string{auth.StageFull: "/", auth.StageMFA: "/totp", auth.StageChange: "/first-password"}[c.s.Stage], http.StatusSeeOther)
		return
	}
	p.write(w, 200, "login", map[string]any{"Err": "", "Fond": p.fondPresent()})
}

func (p *Portal) login(w http.ResponseWriter, r *http.Request) {
	refuse := func(code int, text string) {
		p.write(w, code, "login", map[string]any{"Err": text, "Fond": p.fondPresent()})
	}
	oops := func(err error) {
		slog.Error("connexion", "err", err)
		refuse(http.StatusInternalServerError, "Erreur interne, réessayez.")
	}
	ctx, ip := r.Context(), clientIP(r)
	name, pw := strings.ToLower(strings.TrimSpace(r.PostFormValue("name"))), r.PostFormValue("password")
	if name == "" || len(name) > 64 || len(pw) > 256 {
		refuse(http.StatusUnauthorized, badLogin)
		return
	}
	// Les compteurs portent sur le nom saisi, que le compte existe ou non : le blocage ne
	// révèle donc pas quels comptes existent.
	byUserIP, byIP, byUser := "login|"+name+"|"+ip, "ip|"+ip, "user|"+name
	connue, err := p.adresseConnue(ctx, name, ip)
	if err != nil {
		oops(err)
		return
	}
	for _, k := range []struct {
		key  string
		free int64
	}{{byIP, 20}, {byUserIP, 5}, {byUser, 50}} {
		if k.key == byUser && connue {
			continue
		}
		wait, err := auth.Reserve(ctx, p.db, k.key, k.free)
		if err != nil {
			oops(err)
			return
		}
		if wait > 0 {
			refuse(http.StatusTooManyRequests, "Trop d'essais. Réessayez dans quelques minutes.")
			return
		}
	}
	l, err := rows(ctx, p.db, `SELECT id,pw_hash,disabled,must_change,pw_expires,auth_source FROM users WHERE name=?`, name)
	if err != nil {
		oops(err)
		return
	}
	var id int64
	hash, source, blocked := "", "local", ""
	if len(l) == 1 {
		id, hash, source = l[0]["id"].(int64), l[0]["pw_hash"].(string), l[0]["auth_source"].(string)
		if l[0]["disabled"].(int64) != 0 {
			blocked = "compte désactivé"
		} else if source == "local" && l[0]["must_change"].(int64) != 0 && time.Now().Unix() > l[0]["pw_expires"].(int64) {
			// Le mot de passe provisoire ne concerne que les comptes locaux ; un compte AD/LDAP
			// n'a pas de mot de passe géré par le bastion.
			blocked = "mot de passe provisoire expiré"
		}
	}
	// Vérification du mot de passe. Un compte EXISTANT dont la source désigne un annuaire configuré
	// est vérifié contre cet annuaire (AD Windows ou LDAP Linux) ; sinon on vérifie le hachage
	// local. Un compte inconnu (id == 0) passe toujours par la voie locale avec un hachage vide :
	// le temps de réponse reste constant et ne révèle pas quels comptes existent.
	var ok bool
	if id != 0 && source != "local" {
		cfg, connu := p.Annuaires[source]
		if !connu {
			// Annuaire non configuré : échec fermé, on ne tente aucune connexion. Signalé pour
			// l'exploitant (compte mal provisionné ou annuaire retiré de la configuration).
			slog.Error("connexion ldap", "annuaire_inconnu", source, "utilisateur", name)
			ok = false
		} else {
			_, lerr := p.ldapAuth(ctx, cfg, name, pw)
			switch {
			case lerr == nil:
				ok = true
			case errors.Is(lerr, ldapauth.ErrRefus):
				ok = false // identifiant ou mot de passe refusé par l'annuaire
			default:
				// Erreur de configuration ou de réseau de l'annuaire : échec fermé, tracé.
				slog.Error("connexion ldap", "err", lerr, "annuaire", source)
				ok = false
			}
		}
	} else {
		ok, err = auth.VerifyPassword(ctx, hash, pw)
		if err != nil {
			oops(err)
			return
		}
	}
	if !ok || blocked != "" {
		if !ok {
			blocked = "mot de passe refusé"
		}
		// Un nom inconnu n'est pas recopié : c'est parfois un mot de passe tapé dans le mauvais champ.
		if id == 0 {
			name = "inconnu"
		}
		if err := audit.Log(ctx, p.db, name, ip, "connexion.refusee", blocked); err != nil {
			slog.Error("journal", "err", err)
		}
		refuse(http.StatusUnauthorized, badLogin)
		return
	}
	// Pour l'adresse, on n'efface que cet essai : un compte valide ne doit pas servir à remettre
	// à zéro les essais faits sur les autres.
	if err := errors.Join(auth.Clear(ctx, p.db, byUserIP, byUser), p.noterAdresse(ctx, name, ip)); err != nil {
		oops(err)
		return
	}
	if err := auth.Forgive(ctx, p.db, byIP); err != nil {
		oops(err)
		return
	}
	tok, err := auth.NewSession(ctx, p.db, id, auth.StageMFA, ip)
	if err != nil {
		oops(err)
		return
	}
	setCookie(w, tok)
	http.Redirect(w, r, "/totp", http.StatusSeeOther)
}

func (p *Portal) totpPage(c *req) error {
	kind, err := c.facteurKind()
	if err != nil {
		return err
	}
	if kind == "email" {
		// Compte dont le facteur est l'e-mail seul : page d'envoi et de saisie du code, jamais d'inscription TOTP.
		return p.write(c.w, 200, "mfacourriel", map[string]any{"Err": "", "Sent": false, "Totp": false, "Inscrire": false})
	}
	// Courriel : un compte à deux facteurs ('both') peut aussi recevoir un code par e-mail ; on propose le lien.
	cle := p.Fido != nil && p.aDesCles(c.ctx(), c.s.UserID)
	if c.s.TOTPOK {
		return p.write(c.w, 200, "totp", map[string]any{"Err": "", "Enroll": false, "QR": nil, "Secret": "", "Cle": cle, "Courriel": kind == "both"})
	}
	return c.inscrireTOTP(kind, "")
}

// inscrireTOTP montre le QR code d'inscription. Un compte aux deux facteurs doit d'abord donner le code reçu
// par e-mail : la passerelle répond alors 428 (code à fournir), 401 (refusé) ou 429 (trop d'essais).
func (c *req) inscrireTOTP(kind, saisi string) error {
	p, cle := c.p, c.p.Fido != nil && c.p.aDesCles(c.ctx(), c.s.UserID)
	code, out, err := c.call("/totp/begin", map[string]any{"User": c.s.UserID, "Code": saisi})
	if err != nil {
		return err
	}
	switch texte := ""; code {
	case http.StatusTooManyRequests, http.StatusUnauthorized:
		if err := c.audit("connexion.refusee", "code e-mail refusé"); err != nil {
			return err
		}
		texte = "Code refusé. Demandez un nouveau code et réessayez."
		if out["wait"] != nil {
			texte = "Trop d'essais. Réessayez dans quelques minutes."
		}
		fallthrough
	case http.StatusPreconditionRequired:
		return p.write(c.w, map[bool]int{true: 200, false: code}[texte == ""], "mfacourriel", map[string]any{"Err": texte, "Sent": texte != "", "Totp": false, "Inscrire": true})
	}
	uri, _ := out["uri"].(string)
	if code != 200 || uri == "" {
		return bad("Inscription TOTP impossible. Recommencez la connexion.")
	}
	k, err := otp.NewKeyFromURL(uri)
	if err != nil {
		return err
	}
	img, err := k.Image(200, 200)
	if err != nil {
		return err
	}
	var b bytes.Buffer
	if err := png.Encode(&b, img); err != nil {
		return err
	}
	return p.write(c.w, 200, "totp", map[string]any{"Err": "", "Enroll": true, "Secret": k.Secret(),
		"QR": template.URL("data:image/png;base64," + base64.StdEncoding.EncodeToString(b.Bytes())), "Cle": cle, "Courriel": kind == "both"})
}

func (p *Portal) totp(c *req) error {
	kind, err := c.facteurKind()
	if err != nil {
		return err
	}
	// Un compte dont le facteur est l'e-mail seul n'utilise pas ce formulaire : on le renvoie à sa page.
	if kind == "email" {
		http.Redirect(c.w, c.r, "/totp", http.StatusSeeOther)
		return nil
	}
	code, out, err := c.call("/totp/verify", map[string]any{"User": c.s.UserID, "Code": c.f("code")})
	if err != nil {
		return err
	}
	if code != 200 {
		if err := c.audit("connexion.refusee", "code TOTP refusé"); err != nil {
			return err
		}
		text := "Code refusé. Attendez le code suivant et réessayez."
		if out["wait"] != nil {
			text = "Trop d'essais. Réessayez dans quelques minutes."
		}
		return p.write(c.w, http.StatusUnauthorized, "totp", map[string]any{"Err": text, "Enroll": !c.s.TOTPOK, "QR": nil, "Secret": "", "Cle": p.Fido != nil && p.aDesCles(c.ctx(), c.s.UserID), "Courriel": kind == "both"})
	}
	if !c.s.TOTPOK {
		if err := c.audit("totp.inscrit", ""); err != nil {
			return err
		}
	}
	stage, to := c.apresMFA()
	return c.elevate(stage, to)
}

// facteurKind rend le facteur de 2e authentification du compte courant ('totp', 'email' ou 'both'), lu en
// base. Le portail s'en sert pour présenter la bonne page de MFA et proposer le bon choix à un compte à
// deux facteurs ; la passerelle reste seule juge à la vérification.
func (c *req) facteurKind() (string, error) {
	m, err := c.one(`SELECT mfa_kind FROM users WHERE id=?`, c.s.UserID)
	if err != nil {
		return "", err
	}
	k, _ := m["mfa_kind"].(string)
	return k, nil
}

// mfaEmailPage présente la page du code par e-mail à l'étape MFA, pour un compte qui a ce facteur :
// e-mail seul, ou 'both' (qui peut aussi utiliser le TOTP, d'où le lien de bascule). Un compte sans
// facteur e-mail est renvoyé à la page TOTP.
func (p *Portal) mfaEmailPage(c *req) error {
	kind, err := c.facteurKind()
	if err != nil {
		return err
	}
	if kind != "email" && kind != "both" {
		http.Redirect(c.w, c.r, "/totp", http.StatusSeeOther)
		return nil
	}
	return p.write(c.w, 200, "mfacourriel", map[string]any{"Err": "", "Sent": false, "Totp": kind == "both" && c.f("inscrire") == "", "Inscrire": c.f("inscrire") != "" && kind == "both" && !c.s.TOTPOK})
}

// mfaEmailSend fait envoyer un code de connexion par la passerelle, pour un compte à facteur e-mail
// (e-mail seul ou 'both').
func (p *Portal) mfaEmailSend(c *req) error {
	kind, err := c.facteurKind()
	if err != nil {
		return err
	}
	if kind != "email" && kind != "both" {
		http.Redirect(c.w, c.r, "/totp", http.StatusSeeOther)
		return nil
	}
	code, out, err := c.call("/email-code/send", map[string]any{"User": c.s.UserID})
	if b := bad(""); errors.As(err, &b) {
		return p.write(c.w, http.StatusOK, "mfacourriel", map[string]any{"Err": string(b), "Sent": false, "Totp": kind == "both" && c.f("inscrire") == "", "Inscrire": c.f("inscrire") != "" && kind == "both" && !c.s.TOTPOK})
	}
	if err != nil {
		return err
	}
	if code != http.StatusOK {
		msg := "Envoi du code impossible. Prévenez l'administrateur."
		if e, _ := out["error"].(string); e != "" {
			msg = e
		}
		return p.write(c.w, http.StatusOK, "mfacourriel", map[string]any{"Err": msg, "Sent": false, "Totp": kind == "both" && c.f("inscrire") == "", "Inscrire": c.f("inscrire") != "" && kind == "both" && !c.s.TOTPOK})
	}
	return p.write(c.w, http.StatusOK, "mfacourriel", map[string]any{"Err": "", "Sent": true, "Totp": kind == "both" && c.f("inscrire") == "", "Inscrire": c.f("inscrire") != "" && kind == "both" && !c.s.TOTPOK})
}

// mfaEmailVerify valide le code de connexion reçu par e-mail, puis élève la session comme le TOTP.
func (p *Portal) mfaEmailVerify(c *req) error {
	kind, err := c.facteurKind()
	if err != nil {
		return err
	}
	if kind != "email" && kind != "both" {
		http.Redirect(c.w, c.r, "/totp", http.StatusSeeOther)
		return nil
	}
	code, out, err := c.call("/email-code/verify", map[string]any{"User": c.s.UserID, "Code": c.f("code")})
	if err != nil {
		return err
	}
	if code != http.StatusOK {
		if err := c.audit("connexion.refusee", "code e-mail refusé"); err != nil {
			return err
		}
		text := "Code refusé. Demandez un nouveau code et réessayez."
		if out["wait"] != nil {
			text = "Trop d'essais. Réessayez dans quelques minutes."
		}
		return p.write(c.w, http.StatusUnauthorized, "mfacourriel", map[string]any{"Err": text, "Sent": true, "Totp": kind == "both" && c.f("inscrire") == "", "Inscrire": c.f("inscrire") != "" && kind == "both" && !c.s.TOTPOK})
	}
	stage, to := c.apresMFA()
	return c.elevate(stage, to)
}

// avance fait passer la session au niveau indiqué : audit (pour une session complète),
// remplacement du jeton et pose du cookie. Elle NE redirige pas, pour que l'appelant choisisse
// la suite : redirection classique pour un formulaire, réponse JSON pour une cérémonie WebAuthn
// menée en fetch (où une redirection 303 ne ferait pas naviguer la page).
func (c *req) avance(stage string) error {
	if stage == auth.StageFull {
		m, err := perms(c.ctx(), c.p.db, c.s.UserID)
		if err != nil {
			return err
		}
		event := "connexion.ouverte"
		if m[access.Full] > 0 {
			event = "connexion.administrateur_complet" // signalée sur le tableau de bord
		}
		if err := c.audit(event, ""); err != nil {
			return err
		}
	}
	if _, err := c.p.db.ExecContext(c.ctx(), `DELETE FROM web_sessions WHERE hash=?`, c.s.Hash); err != nil {
		return err
	}
	t, err := auth.NewSession(c.ctx(), c.p.db, c.s.UserID, stage, c.ip)
	if err != nil {
		return err
	}
	setCookie(c.w, t)
	return nil
}

// elevate avance la session puis redirige : parcours de connexion par formulaire.
func (c *req) elevate(stage, to string) error {
	if err := c.avance(stage); err != nil {
		return err
	}
	http.Redirect(c.w, c.r, to, http.StatusSeeOther)
	return nil
}

// apresMFA indique le niveau et la page à atteindre après une seconde authentification réussie
// (code TOTP ou clé FIDO2) : changer d'abord le mot de passe provisoire s'il est imposé, sinon
// ouvrir la session complète. Partagé par le TOTP et la clé pour un comportement identique.
func (c *req) apresMFA() (stage, to string) {
	if c.s.MustChange {
		return auth.StageChange, "/first-password"
	}
	return auth.StageFull, "/"
}

func (p *Portal) passwordPage(c *req) error {
	return p.write(c.w, 200, "password", map[string]any{"Err": "", "First": c.s.Stage == auth.StageChange, "Action": c.r.URL.Path})
}

func (p *Portal) password(c *req) error {
	first := c.s.Stage == auth.StageChange
	refuse := func(text string) error {
		return p.write(c.w, http.StatusBadRequest, "password", map[string]any{"Err": text, "First": first, "Action": c.r.URL.Path})
	}
	pw := c.r.PostFormValue("new")
	if pw != c.r.PostFormValue("again") {
		return refuse("Les deux saisies sont différentes.")
	}
	if err := auth.CheckPolicy(c.s.Name, pw); err != nil {
		return refuse("Mot de passe refusé : " + err.Error() + ".")
	}
	me, err := c.one(`SELECT pw_hash FROM users WHERE id=?`, c.s.UserID)
	if err != nil {
		return err
	}
	hash := me["pw_hash"].(string)
	if first {
		same, err := auth.VerifyPassword(c.ctx(), hash, pw)
		if err != nil {
			return err
		}
		if same {
			return refuse("Choisissez un mot de passe différent du provisoire.")
		}
	} else {
		key := "pw|" + c.s.Name
		wait, err := auth.Reserve(c.ctx(), p.db, key, 5)
		if err != nil {
			return err
		}
		ok := false
		if wait == 0 {
			if ok, err = auth.VerifyPassword(c.ctx(), hash, c.r.PostFormValue("old")); err != nil {
				return err
			}
		}
		if !ok {
			return refuse("Mot de passe actuel refusé.")
		}
		if err := auth.Clear(c.ctx(), p.db, key); err != nil {
			return err
		}
	}
	h, err := auth.HashPassword(c.ctx(), pw)
	if err != nil {
		return err
	}
	if err := c.audit("motdepasse.change", ""); err != nil {
		return err
	}
	if _, err := p.db.ExecContext(c.ctx(), `UPDATE users SET pw_hash=?,must_change=0,pw_expires=0 WHERE id=?`, h, c.s.UserID); err != nil {
		return err
	}
	// Toutes les autres sessions du compte sont fermées.
	if _, err := p.db.ExecContext(c.ctx(), `DELETE FROM web_sessions WHERE user_id=?`, c.s.UserID); err != nil {
		return err
	}
	return c.elevate(auth.StageFull, "/")
}

func (p *Portal) logout(c *req) error {
	c.audit("connexion.fermee", "")
	if _, err := p.db.ExecContext(c.ctx(), `DELETE FROM web_sessions WHERE hash=?`, c.s.Hash); err != nil {
		return err
	}
	setCookie(c.w, "")
	http.Redirect(c.w, c.r, "/login", http.StatusSeeOther)
	return nil
}
