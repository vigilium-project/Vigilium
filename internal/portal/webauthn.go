package portal

// Second facteur fort par clé FIDO2/WebAuthn. Les cérémonies sont menées CÔTÉ PORTAIL : la clé
// publique et le compteur conservés ne sont pas des secrets, donc le portail n'a pas besoin de la
// clé du coffre et l'invariant « le portail ne charge jamais la clé du coffre » est préservé (à
// la différence du TOTP, qui passe par la passerelle). Le TOTP reste le second facteur
// obligatoire ; la clé est une option en plus, qu'un compte enrôle depuis sa page profil.
//
// Les points /begin et /finish sont appelés en fetch par ui/static/webauthn.js et répondent en
// JSON : une redirection 303 ne ferait pas naviguer la page. Après une connexion par clé réussie,
// /finish fait avancer la session (nouveau cookie) puis renvoie la page à atteindre.

import (
	"context"
	"database/sql"
	"encoding/binary"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/vigilium-project/vigilium/internal/fido"
)

// ceremonie garde la donnée de session d'une cérémonie WebAuthn en cours (enrôlement ou
// connexion), le temps que le navigateur réponde. Ce n'est pas un secret : c'est le défi lié à
// l'origine et, pour une connexion, la liste des clés attendues.
type ceremonie struct {
	data []byte
	exp  time.Time
}

const dureeCeremonie = 2 * time.Minute

// deposer enregistre la donnée de session d'une cérémonie pour cette session, à usage unique.
func (p *Portal) deposer(hash string, data []byte) {
	p.waMu.Lock()
	defer p.waMu.Unlock()
	if p.waSess == nil {
		p.waSess = map[string]ceremonie{}
	}
	if len(p.waSess) > 1000 { // garde-fou : purge des cérémonies expirées
		now := time.Now()
		for k, v := range p.waSess {
			if now.After(v.exp) {
				delete(p.waSess, k)
			}
		}
	}
	p.waSess[hash] = ceremonie{data: data, exp: time.Now().Add(dureeCeremonie)}
}

// retirer rend la donnée de session de la cérémonie et l'efface (usage unique). Faux si absente
// ou expirée.
func (p *Portal) retirer(hash string) ([]byte, bool) {
	p.waMu.Lock()
	defer p.waMu.Unlock()
	c, ok := p.waSess[hash]
	delete(p.waSess, hash)
	if !ok || time.Now().After(c.exp) {
		return nil, false
	}
	return c.data, true
}

// handleWA est l'identifiant WebAuthn opaque d'un compte : son id sur 8 octets (big-endian).
// Stable et propre au compte, identique à l'enrôlement et à la connexion (jamais affiché).
func handleWA(uid int64) []byte {
	b := make([]byte, 8)
	binary.BigEndian.PutUint64(b, uint64(uid))
	return b
}

// clesWA charge les clés enrôlées d'un compte.
func (p *Portal) clesWA(ctx context.Context, uid int64) ([]webauthn.Credential, error) {
	rs, err := rows(ctx, p.db, `SELECT cred_json FROM webauthn_creds WHERE user_id=? ORDER BY id`, uid)
	if err != nil {
		return nil, err
	}
	cles := make([]webauthn.Credential, 0, len(rs))
	for _, r := range rs {
		b, _ := r["cred_json"].([]byte)
		c, err := fido.DeserialiserCle(b)
		if err != nil {
			return nil, err
		}
		cles = append(cles, c)
	}
	return cles, nil
}

// aDesCles indique si la fonctionnalité est active ET si le compte a au moins une clé enrôlée :
// la page MFA ne propose la clé que dans ce cas.
func (p *Portal) aDesCles(ctx context.Context, uid int64) bool {
	if p.Fido == nil {
		return false
	}
	var n int
	if err := p.db.QueryRowContext(ctx, `SELECT count(*) FROM webauthn_creds WHERE user_id=?`, uid).Scan(&n); err != nil {
		slog.Error("lecture des clés de sécurité", "err", err) // le code TOTP reste proposé
	}
	return n > 0
}

// utilisateurWA construit l'adaptateur fido pour le compte de la session.
func (p *Portal) utilisateurWA(c *req) (*fido.Utilisateur, error) {
	cles, err := p.clesWA(c.ctx(), c.s.UserID)
	if err != nil {
		return nil, err
	}
	return fido.NouvelUtilisateur(handleWA(c.s.UserID), c.s.Name, c.s.Display, cles), nil
}

// erreurJSON répond une erreur JSON à une requête de cérémonie (fetch). Le message reste
// volontairement vague : on ne renseigne pas un attaquant sur la cause exacte d'un refus.
func (c *req) erreurJSON(code int, msg string) error {
	reply(c.w, code, map[string]string{"error": msg})
	return nil
}

// optionsJSON écrit telles quelles les options d'une cérémonie (déjà en JSON) pour le navigateur.
func optionsJSON(w http.ResponseWriter, raw []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.Write(raw)
}

// ---- Connexion par clé (étape MFA)

func (p *Portal) mfaWebauthnBegin(c *req) error {
	if p.Fido == nil {
		return c.erreurJSON(http.StatusNotFound, "Clé de sécurité non configurée.")
	}
	u, err := p.utilisateurWA(c)
	if err != nil {
		return err
	}
	options, session, err := p.Fido.DebutConnexion(u)
	if err != nil {
		if errors.Is(err, fido.ErrRefus) { // aucune clé enrôlée sur ce compte
			return c.erreurJSON(http.StatusBadRequest, "Aucune clé enrôlée.")
		}
		return err
	}
	p.deposer(c.s.Hash, session)
	optionsJSON(c.w, options)
	return nil
}

func (p *Portal) mfaWebauthnFinish(c *req) error {
	if p.Fido == nil {
		return c.erreurJSON(http.StatusNotFound, "Clé de sécurité non configurée.")
	}
	session, ok := p.retirer(c.s.Hash)
	if !ok {
		return c.erreurJSON(http.StatusBadRequest, "Cérémonie expirée. Recommencez.")
	}
	u, err := p.utilisateurWA(c)
	if err != nil {
		return err
	}
	cred, err := p.Fido.FinConnexion(u, session, c.r)
	if err != nil {
		if errors.Is(err, fido.ErrRefus) {
			if e := c.audit("connexion.refusee", "clé de sécurité refusée"); e != nil {
				return e
			}
			return c.erreurJSON(http.StatusUnauthorized, "Clé refusée.")
		}
		return err
	}
	// Re-persistance de la clé : le compteur anti-clone a été mis à jour par la vérification.
	b, err := fido.SerialiserCle(cred)
	if err != nil {
		return err
	}
	if _, err := p.db.ExecContext(c.ctx(), `UPDATE webauthn_creds SET cred_json=? WHERE user_id=? AND cred_id=?`, b, c.s.UserID, cred.ID); err != nil {
		return err
	}
	if err := c.audit("connexion.cle", ""); err != nil {
		return err
	}
	stage, to := c.apresMFA()
	if err := c.avance(stage); err != nil {
		return err
	}
	reply(c.w, http.StatusOK, map[string]string{"redirect": to})
	return nil
}

// ---- Enrôlement et retrait (session complète, page profil)

func (p *Portal) profilPage(c *req) error {
	rs, err := c.rows(`SELECT id,name,created FROM webauthn_creds WHERE user_id=? ORDER BY id`, c.s.UserID)
	if err != nil {
		return err
	}
	return c.render("profil", "profil", "Mes clés de sécurité", "Second facteur fort FIDO2, en plus du code TOTP", map[string]any{
		"Cles":  rs,
		"Actif": p.Fido != nil,
	})
}

func (p *Portal) profilWebauthnBegin(c *req) error {
	if p.Fido == nil {
		return c.erreurJSON(http.StatusNotFound, "Clé de sécurité non configurée.")
	}
	u, err := p.utilisateurWA(c)
	if err != nil {
		return err
	}
	options, session, err := p.Fido.DebutEnrolement(u)
	if err != nil {
		return err
	}
	p.deposer(c.s.Hash, session)
	optionsJSON(c.w, options)
	return nil
}

func (p *Portal) profilWebauthnFinish(c *req) error {
	if p.Fido == nil {
		return c.erreurJSON(http.StatusNotFound, "Clé de sécurité non configurée.")
	}
	session, ok := p.retirer(c.s.Hash)
	if !ok {
		return c.erreurJSON(http.StatusBadRequest, "Cérémonie expirée. Recommencez.")
	}
	u, err := p.utilisateurWA(c)
	if err != nil {
		return err
	}
	cred, err := p.Fido.FinEnrolement(u, session, c.r)
	if err != nil {
		if errors.Is(err, fido.ErrRefus) {
			return c.erreurJSON(http.StatusBadRequest, "Enrôlement refusé.")
		}
		return err
	}
	b, err := fido.SerialiserCle(cred)
	if err != nil {
		return err
	}
	// Le nom lisible de la clé vient de l'URL (le corps porte la réponse d'attestation).
	nom := strings.TrimSpace(c.r.URL.Query().Get("nom"))
	if nom == "" {
		nom = "Clé de sécurité"
	}
	if r := []rune(nom); len(r) > 64 {
		nom = string(r[:64])
	}
	// Journal avant l'écriture : sans journal, pas d'enrôlement.
	if err := c.audit("cle.inscrite", nom); err != nil {
		return err
	}
	if _, err := p.db.ExecContext(c.ctx(), `INSERT INTO webauthn_creds(user_id,cred_id,cred_json,name,created) VALUES(?,?,?,?,?)`,
		c.s.UserID, cred.ID, b, nom, time.Now().Unix()); err != nil {
		if strings.Contains(err.Error(), "UNIQUE constraint") {
			c.audit("cle.inscrite.annule", "clé déjà enrôlée")
			return c.erreurJSON(http.StatusConflict, "Cette clé est déjà enrôlée.")
		}
		return err
	}
	reply(c.w, http.StatusOK, map[string]string{"redirect": "/profil"})
	return nil
}

func (p *Portal) profilWebauthnSuppr(c *req) error {
	id := c.num("id")
	r, err := c.one(`SELECT name FROM webauthn_creds WHERE id=? AND user_id=?`, id, c.s.UserID)
	if err != nil {
		return err
	}
	nom, _ := r["name"].(string)
	if err := c.change("cle.supprimee", nom, func(tx *sql.Tx) error {
		_, e := tx.ExecContext(c.ctx(), `DELETE FROM webauthn_creds WHERE id=? AND user_id=?`, id, c.s.UserID)
		return e
	}); err != nil {
		return err
	}
	return c.done("Clé supprimée.", "/profil")
}
