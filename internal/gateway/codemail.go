package gateway

// Deuxième facteur par code e-mail (alternative au TOTP) et enregistrement des réglages SMTP. Tout
// est décidé et exécuté CÔTÉ PASSERELLE : le portail ne fait que relayer, et c'est la passerelle qui
// choisit le facteur d'un compte, jamais le portail.
//
// Le ou les facteurs d'un compte sont fixés par un administrateur (users.mfa_kind : 'totp', 'email' ou
// 'both' — les deux ; au moins un, jamais les deux exigés ensemble). Un compte qui a l'e-mail se connecte
// par mot de passe + code e-mail, et ne peut valider une action sensible (déblocage, rotation, mise à jour,
// réglages SMTP) par code e-mail QUE si l'administrateur l'y a autorisé (users.email_sensible). Le code
// e-mail est lié à l'utilisateur ET à l'usage ('connexion' ou 'sensible') : un code de connexion ne vaut
// jamais pour une action, et inversement. Limite assumée : pour un compte qui vaut par l'e-mail seul, une
// boîte e-mail volée (avec le mot de passe) suffit — voir SECURITY.md.
//
// Le mot de passe SMTP est un secret : scellé par le coffre (vault.SMTPContext), ouvert seulement ici,
// jamais par le portail (invariant 1). L'envoi sort toujours chiffré (voir internal/courriel).

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/vigilium-project/vigilium/internal/access"
	"github.com/vigilium-project/vigilium/internal/audit"
	"github.com/vigilium-project/vigilium/internal/auth"
	"github.com/vigilium-project/vigilium/internal/courriel"
	"github.com/vigilium-project/vigilium/internal/echange"
	"github.com/vigilium-project/vigilium/internal/vault"
)

// Réglages du code e-mail.
const (
	codeLongueur  = 6
	codeValidite  = 10 * time.Minute
	codeEssaisMax = 3                // essais par code avant invalidation
	codeCadence   = 60 * time.Second // délai minimal entre deux envois
	codeParHeure  = 5                // envois au plus par heure glissante
)

// Usages d'un code e-mail. Un code est lié à son usage et n'est jamais réutilisable pour l'autre.
const (
	usageConnexion = "connexion"
	usageSensible  = "sensible"
)

// envoyeur construit l'envoyeur réel à partir des réglages SMTP. Remplaçable en test par un
// envoyeur simulé (g.fabriqueEnvoyeur).
func (g *Gateway) envoyeur(cfg courriel.SMTP) courriel.Envoyeur {
	if g.fabriqueEnvoyeur != nil {
		return g.fabriqueEnvoyeur(cfg)
	}
	return cfg // courriel.SMTP implémente Envoyeur
}

// lireSMTP lit les réglages SMTP. actif est faux quand l'envoi e-mail est désactivé : ils ne sont alors
// pas rendus.
func (g *Gateway) lireSMTP(ctx context.Context) (cfg courriel.SMTP, actif bool, err error) {
	if err = g.DB.QueryRowContext(ctx, `SELECT enabled FROM smtp WHERE id=1`).Scan(&actif); err != nil || !actif {
		return courriel.SMTP{}, false, err
	}
	cfg, err = g.reglagesSMTP(ctx)
	return cfg, err == nil, err
}

// reglagesSMTP rend les réglages enregistrés, activés ou non, et ouvre le mot de passe scellé.
func (g *Gateway) reglagesSMTP(ctx context.Context) (cfg courriel.SMTP, err error) {
	var port int
	var host, sec, sender, user string
	var pwEnc []byte
	err = g.DB.QueryRowContext(ctx, `SELECT host,port,security,sender,username,password_enc FROM smtp WHERE id=1`).
		Scan(&host, &port, &sec, &sender, &user, &pwEnc)
	if err != nil {
		return courriel.SMTP{}, err
	}
	cfg = courriel.SMTP{Hote: host, Port: port, Expediteur: sender, Utilisateur: user, Securite: courriel.STARTTLS}
	if sec == "tls" {
		cfg.Securite = courriel.TLSDirect
	}
	if len(pwEnc) > 0 {
		pw, err := g.Vault.Open(vault.SMTPContext(host, port, sec, user), pwEnc)
		if err != nil {
			return courriel.SMTP{}, errSMTPModifie
		}
		cfg.MotDePasse = string(pw)
	}
	return cfg, nil
}

var errSMTPModifie = errors.New("les réglages SMTP ont changé hors de la page Réglages SMTP : le mot de passe n'est pas envoyé, il est à saisir de nouveau")

// lierSMTP lie à son serveur un mot de passe SMTP enregistré avant la v0.14.0, une seule fois : ensuite, un
// ancien sceau remis en base ne vaut plus rien.
func (g *Gateway) lierSMTP(ctx context.Context) error {
	g.repMu.Lock()
	defer g.repMu.Unlock()
	if g.rep.SMTP {
		return nil
	}
	var port int
	var host, sec, user string
	var boite []byte
	if err := g.DB.QueryRowContext(ctx, `SELECT host,port,security,username,password_enc FROM smtp WHERE id=1`).Scan(&host, &port, &sec, &user, &boite); err != nil {
		return err
	}
	if clair, err := g.Vault.Open(vault.SMTPContextAncien(), boite); err == nil {
		if _, err := g.DB.ExecContext(ctx, `UPDATE smtp SET password_enc=? WHERE id=1`, g.Vault.Seal(vault.SMTPContext(host, port, sec, user), clair)); err != nil {
			return err
		}
	}
	g.rep.SMTP = true
	return g.ecrireReperes()
}

// codeAvantTOTP exige un code de connexion reçu par e-mail avant qu'un compte aux deux facteurs, encore sans
// TOTP, ne s'en inscrive un : sinon le mot de passe seul suffirait à prendre le compte. Sans envoi d'e-mail
// configuré, le code ne peut pas arriver : l'inscription se fait comme pour un compte à TOTP seul.
func (g *Gateway) codeAvantTOTP(w http.ResponseWriter, r *http.Request, user int64, code string) bool {
	var actif bool
	if err := g.DB.QueryRowContext(r.Context(), `SELECT s.enabled=1 AND u.email<>'' FROM smtp s, users u WHERE s.id=1 AND u.id=?`, user).Scan(&actif); err != nil {
		g.fail(w, err)
		return false
	}
	if !actif {
		return true
	}
	if code == "" {
		reply(w, 428, map[string]string{"error": "code de connexion reçu par e-mail exigé avant d'inscrire un TOTP"})
		return false
	}
	ok, trop, wait, err := g.verifierCode(r.Context(), user, usageConnexion, code)
	switch {
	case err != nil:
		g.fail(w, err)
	case trop:
		reply(w, 429, map[string]any{"error": "trop d'essais", "wait": wait})
	case !ok:
		reply(w, 401, map[string]string{"error": "code refusé"})
	}
	return err == nil && ok
}

// cadenceCode applique la cadence (délai minimal entre deux envois) et le plafond horaire d'envoi
// pour un usage donné, et rend les compteurs de fenêtre à écrire. tooSoon/tooMany signalent un refus.
func (g *Gateway) cadenceCode(ctx context.Context, user int64, purpose string, now time.Time) (winStart, winCount int64, tooSoon, tooMany bool, err error) {
	var lastSent int64
	// Ligne absente : les trois valeurs restent à 0, ce qui autorise le premier envoi.
	e := g.DB.QueryRowContext(ctx, `SELECT last_sent,win_start,win_count FROM email_codes WHERE user_id=? AND purpose=?`, user, purpose).Scan(&lastSent, &winStart, &winCount)
	if e != nil && !errors.Is(e, sql.ErrNoRows) {
		return 0, 0, false, false, e
	}
	if now.Unix()-lastSent < int64(codeCadence.Seconds()) {
		return winStart, winCount, true, false, nil
	}
	if now.Unix()-winStart < 3600 {
		if winCount >= codeParHeure {
			return winStart, winCount, false, true, nil
		}
	} else {
		winStart, winCount = now.Unix(), 0
	}
	return winStart, winCount, false, false, nil
}

// poserCode engendre un code à usage unique pour l'usage donné, le stocke haché et le rend en clair
// pour l'envoi. Remplace tout code précédent du même usage, et remet les essais à zéro.
func (g *Gateway) poserCode(ctx context.Context, user int64, purpose string, now time.Time, winStart, winCount int64) (string, error) {
	code, err := courriel.GenererCode(codeLongueur)
	if err != nil {
		return "", err
	}
	_, err = g.DB.ExecContext(ctx, `INSERT INTO email_codes(user_id,purpose,code_hash,expires,tries,last_sent,win_start,win_count)
VALUES(?,?,?,?,0,?,?,?)
ON CONFLICT(user_id,purpose) DO UPDATE SET code_hash=excluded.code_hash,expires=excluded.expires,tries=0,
  last_sent=excluded.last_sent,win_start=excluded.win_start,win_count=excluded.win_count`,
		user, purpose, courriel.Hacher(code), now.Add(codeValidite).Unix(), now.Unix(), winStart, winCount+1)
	return code, err
}

// verifierCode valide et CONSOMME le code d'un usage : une seule fois, dans son délai, essais bornés,
// comparaison à temps constant, et une limite globale d'essais (auth.Reserve). tropEssais (avec wait)
// signale le dépassement de cette limite (429) ; sinon ok dit si le code est bon.
func (g *Gateway) verifierCode(ctx context.Context, user int64, purpose, code string) (ok, tropEssais bool, wait int, err error) {
	key := fmt.Sprintf("emailcode|%s|%d", purpose, user)
	w, err := auth.Reserve(ctx, g.DB, key, 5)
	if err != nil {
		return false, false, 0, err
	}
	if w > 0 {
		return false, true, int(w.Seconds()), nil
	}
	var hash string
	var expires, tries int64
	e := g.DB.QueryRowContext(ctx, `SELECT code_hash,expires,tries FROM email_codes WHERE user_id=? AND purpose=?`, user, purpose).Scan(&hash, &expires, &tries)
	if errors.Is(e, sql.ErrNoRows) || (e == nil && (time.Now().Unix() > expires || tries >= codeEssaisMax)) {
		// Aucun code, expiré, ou essais épuisés : on nettoie et on refuse.
		g.DB.ExecContext(ctx, `DELETE FROM email_codes WHERE user_id=? AND purpose=?`, user, purpose)
		return false, false, 0, nil
	}
	if e != nil {
		return false, false, 0, e
	}
	if !courriel.Correspond(hash, code) {
		if _, err := g.DB.ExecContext(ctx, `UPDATE email_codes SET tries=tries+1 WHERE user_id=? AND purpose=?`, user, purpose); err != nil {
			return false, false, 0, err
		}
		return false, false, 0, nil
	}
	// Succès : un code ne sert qu'une fois, même présenté deux fois au même instant.
	res, err := g.DB.ExecContext(ctx, `DELETE FROM email_codes WHERE user_id=? AND purpose=? AND code_hash=?`, user, purpose, hash)
	if err != nil {
		return false, false, 0, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return false, false, 0, nil
	}
	if err := auth.Clear(ctx, g.DB, key); err != nil {
		return false, false, 0, err
	}
	return true, false, 0, nil
}

// messageCode rend le sujet, le corps et l'événement d'audit d'un code, selon son usage.
func messageCode(purpose, code string) (sujet, corps, event string) {
	min := int(codeValidite.Minutes())
	switch purpose {
	case usageSensible:
		return "Votre code pour une action sensible au bastion",
			fmt.Sprintf("Votre code de validation est : %s\n\nIl confirme une action sensible (déblocage, rotation, mise à jour ou réglages).\nIl est valable %d minutes et ne sert qu'une fois.\nSi vous n'êtes pas à l'origine de cette demande, prévenez l'administrateur.\n", code, min),
			"action.code_envoye"
	default:
		return "Votre code de connexion au bastion",
			fmt.Sprintf("Votre code de connexion est : %s\n\nIl est valable %d minutes et ne sert qu'une fois.\nSi vous n'êtes pas à l'origine de cette demande, ignorez ce message.\n", code, min),
			"connexion.code_envoye"
	}
}

// codeEnvoyer applique la cadence, pose un code pour l'usage donné et l'envoie à l'adresse, puis
// journalise. Écrit la réponse HTTP (429, 409, 502 ou 200). Facteur commun aux deux envois.
func (g *Gateway) codeEnvoyer(w http.ResponseWriter, r *http.Request, user int64, name, email, purpose string) {
	ctx := r.Context()
	cfg, actif, err := g.lireSMTP(ctx)
	if err != nil {
		g.fail(w, err)
		return
	}
	if !actif {
		reply(w, 409, map[string]string{"error": "envoi e-mail non configuré"})
		return
	}
	g.codeMu.Lock() // cadence puis pose : deux demandes au même instant ne passent pas toutes les deux
	defer g.codeMu.Unlock()
	now := time.Now()
	winStart, winCount, tooSoon, tooMany, err := g.cadenceCode(ctx, user, purpose, now)
	if err != nil {
		g.fail(w, err)
		return
	}
	if tooSoon {
		reply(w, 429, map[string]string{"error": "un code vient d'être envoyé ; patientez une minute"})
		return
	}
	if tooMany {
		reply(w, 429, map[string]string{"error": "trop de codes demandés ; réessayez plus tard"})
		return
	}
	code, err := g.poserCode(ctx, user, purpose, now, winStart, winCount)
	if err != nil {
		g.fail(w, err)
		return
	}
	sujet, corps, event := messageCode(purpose, code)
	if err := g.envoyeur(cfg).Envoyer(ctx, email, sujet, corps); err != nil {
		slog.Error("envoi du code e-mail", "err", err)
		repondreRaison(w, 502, RaisonEnvoiCourriel)
		return
	}
	if err := audit.Log(ctx, g.DB, name, clientIP(r), event, ""); err != nil {
		g.fail(w, err)
		return
	}
	reply(w, 200, map[string]bool{"ok": true})
}

// emailCodeSend engendre et envoie un code de CONNEXION. Appelé pendant l'étape MFA : le mot de passe
// vient d'être validé, le portail transmet l'identifiant (il n'a pas encore de session complète).
func (g *Gateway) emailCodeSend(w http.ResponseWriter, r *http.Request) {
	var in struct{ User int64 }
	if !body(w, r, &in) {
		return
	}
	var name, email, kind string
	if err := g.DB.QueryRowContext(r.Context(), `SELECT name,email,mfa_kind FROM users WHERE id=? AND disabled=0`, in.User).Scan(&name, &email, &kind); err != nil {
		reply(w, 409, map[string]string{"error": "aucune adresse e-mail pour ce compte"})
		return
	}
	// Exigé CÔTÉ PASSERELLE, pas seulement caché côté portail (invariant) : un code de connexion n'est
	// émis que pour un compte dont un des facteurs est l'e-mail, sinon le facteur du compte serait contournable.
	if kind != "email" && kind != "both" {
		reply(w, 403, map[string]string{"error": "ce compte ne se connecte pas par code e-mail"})
		return
	}
	if email == "" {
		reply(w, 409, map[string]string{"error": "aucune adresse e-mail pour ce compte"})
		return
	}
	g.codeEnvoyer(w, r, in.User, name, email, usageConnexion)
}

// emailSensibleSend engendre et envoie un code pour une ACTION SENSIBLE. Réservé à un compte dont
// l'administrateur a fixé le facteur 'email' ET autorisé le sensible. L'utilisateur est pris dans la
// session complète (jamais dans le corps) : on n'envoie jamais un code au nom d'un autre.
func (g *Gateway) emailSensibleSend(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	s, err := g.session(r)
	if err != nil {
		g.fail(w, err)
		return
	}
	if s == nil {
		reply(w, 403, map[string]string{"error": "accès refusé"})
		return
	}
	var name, email, kind string
	var sensible int
	if err := g.DB.QueryRowContext(ctx, `SELECT name,email,mfa_kind,email_sensible FROM users WHERE id=? AND disabled=0`, s.UserID).Scan(&name, &email, &kind, &sensible); err != nil {
		g.fail(w, err)
		return
	}
	if (kind != "email" && kind != "both") || sensible == 0 {
		reply(w, 403, map[string]string{"error": "ce compte ne valide pas les actions sensibles par code e-mail"})
		return
	}
	if email == "" {
		reply(w, 409, map[string]string{"error": "aucune adresse e-mail pour ce compte"})
		return
	}
	g.codeEnvoyer(w, r, s.UserID, name, email, usageSensible)
}

// emailCodeVerify valide un code de CONNEXION : une seule fois, dans son délai, essais bornés,
// comparaison à temps constant. En cas de succès, le portail élève la session (comme pour le TOTP).
func (g *Gateway) emailCodeVerify(w http.ResponseWriter, r *http.Request) {
	var in struct {
		User int64
		Code string
	}
	if !body(w, r, &in) {
		return
	}
	ok, trop, wait, err := g.verifierCode(r.Context(), in.User, usageConnexion, in.Code)
	switch {
	case err != nil:
		g.fail(w, err)
	case trop:
		reply(w, 429, map[string]any{"error": "trop d'essais", "wait": wait})
	case !ok:
		reply(w, 401, map[string]string{"error": "code refusé"})
	default:
		reply(w, 200, map[string]bool{"ok": true})
	}
}

// facteurFrais exige un facteur frais avant une action sensible, selon le ou les facteurs du compte :
// un code TOTP frais (facteur 'totp'), ou un code e-mail frais à usage unique (facteur 'email' autorisé
// au sensible). Un compte à deux facteurs ('both') peut présenter l'un ou l'autre : le portail indique
// lequel (facteur "totp" ou "email") ; sans indication, on retient le seul facteur actif, et s'ils le
// sont tous les deux le TOTP (le plus fort). Un compte dont aucun facteur ne vaut pour le sensible est
// refusé (403), tout comme une indication qui nomme un facteur indisponible. En cas de refus, la réponse
// est déjà écrite et l'appelant s'arrête. C'est ici, côté passerelle, que le facteur est tranché : le
// portail propose, la passerelle décide.
func (g *Gateway) facteurFrais(w http.ResponseWriter, r *http.Request, user int64, code, facteur string) bool {
	var kind string
	var sensible int
	if err := g.DB.QueryRowContext(r.Context(), `SELECT mfa_kind,email_sensible FROM users WHERE id=? AND disabled=0`, user).Scan(&kind, &sensible); err != nil && !errors.Is(err, sql.ErrNoRows) {
		g.fail(w, err)
		return false
	}
	totpActif := kind == "totp" || kind == "both"
	emailActif := (kind == "email" || kind == "both") && sensible == 1
	if !totpActif && !emailActif {
		reply(w, 403, map[string]string{"error": "ce compte n'est pas autorisé à valider les actions sensibles ; demandez un administrateur"})
		return false
	}
	switch {
	case facteur == "email" && emailActif:
		return g.codemailFrais(w, r, user, code)
	case facteur == "totp" && totpActif:
		return g.totpFrais(w, r, user, code)
	case facteur == "" && emailActif && !totpActif:
		return g.codemailFrais(w, r, user, code)
	case facteur == "":
		return g.totpFrais(w, r, user, code)
	default:
		reply(w, 403, map[string]string{"error": "facteur indisponible pour ce compte"})
		return false
	}
}

// codemailFrais vérifie et CONSOMME un code e-mail frais d'action sensible. Même contrat que
// totpFrais : en cas de refus, la réponse est déjà écrite et l'appelant s'arrête.
func (g *Gateway) codemailFrais(w http.ResponseWriter, r *http.Request, user int64, code string) bool {
	ok, trop, wait, err := g.verifierCode(r.Context(), user, usageSensible, code)
	switch {
	case err != nil:
		g.fail(w, err)
		return false
	case trop:
		reply(w, 429, map[string]any{"error": "trop d'essais", "wait": wait})
		return false
	case !ok:
		reply(w, 401, map[string]string{"error": "code e-mail refusé"})
		return false
	default:
		return true
	}
}

// smtpSave enregistre les réglages SMTP. Décidé ICI : administrateur complet et facteur frais (action
// sensible). Le mot de passe, quand il est fourni, est scellé par le coffre et n'est jamais renvoyé ni
// manipulé par le portail.
func (g *Gateway) smtpSave(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	s, err := g.session(r)
	if err != nil {
		g.fail(w, err)
		return
	}
	if s == nil {
		reply(w, 403, map[string]string{"error": "accès refusé"})
		return
	}
	lvl, err := access.Level(ctx, g.DB, s.UserID, access.Full)
	if err != nil {
		g.fail(w, err)
		return
	}
	if lvl < access.Edit {
		reply(w, 403, map[string]string{"error": "accès refusé"})
		return
	}
	var in struct {
		Enabled     bool
		Host        string
		Port        int
		Security    string
		Sender      string
		Username    string
		Password    string
		SetPassword bool
		Code        string
		Facteur     string
	}
	if !body(w, r, &in) {
		return
	}
	if in.Security != "starttls" && in.Security != "tls" {
		reply(w, 400, map[string]string{"error": "sécurité invalide"})
		return
	}
	if in.Port < 1 || in.Port > 65535 {
		reply(w, 400, map[string]string{"error": "port invalide"})
		return
	}
	if in.Enabled && (in.Host == "" || in.Sender == "") {
		reply(w, 400, map[string]string{"error": "serveur et adresse d'expéditeur requis pour activer l'envoi"})
		return
	}
	// Le mot de passe enregistré ne part que vers le serveur pour lequel il a été saisi : changer de serveur
	// ou d'identifiant demande de le ressaisir. Dit avant le facteur, pour ne pas consommer de code.
	var garde, meme bool
	if err := g.DB.QueryRowContext(ctx, `SELECT length(coalesce(password_enc,x''))>0,host=? AND port=? AND security=? AND username=? FROM smtp WHERE id=1`,
		in.Host, in.Port, in.Security, in.Username).Scan(&garde, &meme); err != nil {
		g.fail(w, err)
		return
	}
	if garde && !meme && !in.SetPassword {
		reply(w, 400, map[string]string{"error": "le serveur ou l'identifiant change : cochez « Changer le mot de passe » et ressaisissez-le"})
		return
	}
	if !g.facteurFrais(w, r, s.UserID, in.Code, in.Facteur) {
		return
	}
	var en int
	if in.Enabled {
		en = 1
	}
	if in.SetPassword {
		var enc []byte
		if in.Password != "" {
			enc = g.Vault.Seal(vault.SMTPContext(in.Host, in.Port, in.Security, in.Username), []byte(in.Password))
		}
		_, err = g.DB.ExecContext(ctx, `UPDATE smtp SET enabled=?,host=?,port=?,security=?,sender=?,username=?,password_enc=? WHERE id=1`,
			en, in.Host, in.Port, in.Security, in.Sender, in.Username, enc)
	} else {
		_, err = g.DB.ExecContext(ctx, `UPDATE smtp SET enabled=?,host=?,port=?,security=?,sender=?,username=? WHERE id=1`,
			en, in.Host, in.Port, in.Security, in.Sender, in.Username)
	}
	if err != nil {
		g.fail(w, err)
		return
	}
	if err := audit.Log(ctx, g.DB, s.Name, clientIP(r), "smtp.modifie", fmt.Sprintf("actif=%t", in.Enabled)); err != nil {
		g.fail(w, err)
		return
	}
	reply(w, 200, map[string]bool{"ok": true})
}

// smtpTester envoie un message d'essai avec les réglages ENREGISTRÉS, même si l'envoi n'est pas encore
// activé, pour les vérifier avant que des comptes en dépendent. Réservé à l'administrateur complet. Le
// destinataire n'est pas un paramètre : c'est l'adresse du compte connecté, et le texte est fixe. La cause
// d'un échec lui est rendue telle quelle ; elle ne contient jamais le mot de passe.
func (g *Gateway) smtpTester(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	s, err := g.session(r)
	if err != nil {
		g.fail(w, err)
		return
	}
	if s == nil {
		reply(w, 403, map[string]string{"error": "accès refusé"})
		return
	}
	lvl, err := access.Level(ctx, g.DB, s.UserID, access.Full)
	if err != nil {
		g.fail(w, err)
		return
	}
	if lvl < access.Edit {
		reply(w, 403, map[string]string{"error": "accès refusé"})
		return
	}
	var dest string
	if err := g.DB.QueryRowContext(ctx, `SELECT email FROM users WHERE id=?`, s.UserID).Scan(&dest); err != nil {
		g.fail(w, err)
		return
	}
	if dest == "" {
		reply(w, 400, map[string]string{"error": "votre compte n'a pas d'adresse e-mail"})
		return
	}
	cfg, err := g.reglagesSMTP(ctx)
	if errors.Is(err, errSMTPModifie) {
		reply(w, 409, map[string]string{"error": err.Error()})
		return
	}
	if err != nil {
		g.fail(w, err)
		return
	}
	if cfg.Hote == "" || cfg.Expediteur == "" {
		reply(w, 400, map[string]string{"error": "enregistrez d'abord le serveur et l'adresse d'expéditeur"})
		return
	}
	cle := fmt.Sprintf("smtpessai|%d", s.UserID)
	wait, err := auth.Reserve(ctx, g.DB, cle, 10)
	if err != nil {
		g.fail(w, err)
		return
	}
	if wait > 0 {
		reply(w, 429, map[string]string{"error": fmt.Sprintf("trop d'essais, attendez %d minute(s)", int(wait.Minutes())+1)})
		return
	}
	ctxEnvoi, fin := context.WithTimeout(ctx, 20*time.Second)
	defer fin()
	obtenu := ""
	cfg.Echange = func(e string) { obtenu = e }
	echec := g.envoyeur(cfg).Envoyer(ctxEnvoi, dest, "Essai d'envoi du bastion",
		"Ce message confirme que le bastion peut envoyer des e-mails avec les réglages enregistrés.\n")
	resultat := "envoyé"
	if echec != nil {
		resultat = "échec"
	}
	if err := audit.Log(ctx, g.DB, s.Name, clientIP(r), "smtp.essai", resultat); err != nil {
		g.fail(w, err)
		return
	}
	if echec != nil {
		cause := []rune(echec.Error())
		if len(cause) > 300 {
			cause = append(cause[:300], '…')
		}
		reply(w, 422, map[string]string{"error": string(cause)})
		return
	}
	if err := auth.Clear(ctx, g.DB, cle); err != nil {
		slog.Error("compteur d'essais SMTP", "err", err)
	}
	reply(w, 200, map[string]any{"ok": true, "echange": echange.Phrase(obtenu)})
}

// emailNotice envoie un avis à une adresse e-mail. Réservé à l'administration des comptes (droit 'users'
// en écriture). Sert à prévenir l'ANCIENNE adresse d'un compte quand un administrateur en change l'adresse
// ou les facteurs : aussi sensible que changer le TOTP. Le corps est FIXE (aucun texte libre relayé), la
// cadence est bornée par destinataire, et l'absence de SMTP ou d'adresse n'est pas une erreur — l'avis est
// au mieux et ne doit jamais faire échouer la modification du compte. Décidé côté passerelle.
func (g *Gateway) emailNotice(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	s, err := g.session(r)
	if err != nil {
		g.fail(w, err)
		return
	}
	if s == nil {
		reply(w, 403, map[string]string{"error": "accès refusé"})
		return
	}
	lvl, err := access.Level(ctx, g.DB, s.UserID, "users")
	if err != nil {
		g.fail(w, err)
		return
	}
	if lvl < access.Edit {
		reply(w, 403, map[string]string{"error": "accès refusé"})
		return
	}
	var in struct{ To string }
	if !body(w, r, &in) {
		return
	}
	cfg, actif, err := g.lireSMTP(ctx)
	if err != nil {
		g.fail(w, err)
		return
	}
	if !actif || in.To == "" {
		reply(w, 200, map[string]bool{"ok": true}) // rien à envoyer : au mieux
		return
	}
	// Cadence par destinataire : l'avis est fixe, on borne seulement les envois pour ne pas inonder.
	wait, err := auth.Reserve(ctx, g.DB, "emailnotice|"+in.To, 3)
	if err != nil {
		g.fail(w, err)
		return
	}
	if wait > 0 {
		reply(w, 200, map[string]bool{"ok": true}) // déjà prévenu récemment
		return
	}
	sujet := "Votre compte au bastion a été modifié"
	corps := "Un administrateur vient de modifier l'adresse e-mail ou les facteurs d'authentification de votre compte au bastion.\n\n" +
		"Si vous n'êtes pas à l'origine de cette demande ou ne reconnaissez pas ce changement, prévenez immédiatement l'administrateur : il peut s'agir d'une tentative de prise de contrôle de votre compte.\n"
	if err := g.envoyeur(cfg).Envoyer(ctx, in.To, sujet, corps); err != nil {
		slog.Error("envoi de l'avis de modification", "err", err)
		reply(w, 200, map[string]bool{"ok": true}) // au mieux : on n'échoue pas la modification
		return
	}
	if err := audit.Log(ctx, g.DB, s.Name, clientIP(r), "utilisateur.courriel_notifie", ""); err != nil {
		g.fail(w, err)
		return
	}
	reply(w, 200, map[string]bool{"ok": true})
}
