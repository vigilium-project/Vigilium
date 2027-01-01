package portal

import (
	"context"
	"database/sql"
	"net/http"
	"time"

	"github.com/vigilium-project/vigilium/internal/auth"
)

// connueVie est la durée pendant laquelle une adresse d'où une personne s'est déjà connectée garde l'accès au
// formulaire, même si d'autres adresses essaient des mots de passe sur son compte.
const connueVie = 30 * 24 * time.Hour

func cleConnue(nom, ip string) string { return auth.PrefixeConnue + nom + "|" + ip }

// adresseConnue dit si cette personne s'est déjà connectée depuis cette adresse. Le blocage par compte ne s'y
// applique pas : sinon n'importe qui, sans mot de passe, pourrait fermer le bastion à un administrateur. Les
// essais faits depuis cette adresse restent, eux, comptés et bloqués comme avant.
func (p *Portal) adresseConnue(ctx context.Context, nom, ip string) (bool, error) {
	var ok bool
	err := p.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM throttle WHERE key=? AND last>?)`, cleConnue(nom, ip), time.Now().Add(-connueVie).Unix()).Scan(&ok)
	return ok, err
}

func (p *Portal) noterAdresse(ctx context.Context, nom, ip string) error {
	_, err := p.db.ExecContext(ctx, `INSERT OR REPLACE INTO throttle(key,fails,until,last) VALUES(?,0,0,?)`, cleConnue(nom, ip), time.Now().Unix())
	return err
}

// fermerSessions déconnecte un compte partout.
func fermerSessions(ctx context.Context, tx *sql.Tx, id int64) error {
	_, err := tx.ExecContext(ctx, `DELETE FROM web_sessions WHERE user_id=?`, id)
	return err
}

// changerFacteurs applique les facteurs choisis par l'administrateur. S'ils changent, le compte est déconnecté ;
// un facteur retiré ne sert plus : TOTP et clés de sécurité sont effacés, et seraient à inscrire de nouveau.
func changerFacteurs(ctx context.Context, tx *sql.Tx, id int64, email, kind string, sensible int) error {
	var avantEmail, avantKind string
	var avantSensible int
	if err := tx.QueryRowContext(ctx, `SELECT email,mfa_kind,email_sensible FROM users WHERE id=?`, id).Scan(&avantEmail, &avantKind, &avantSensible); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE users SET email=?,mfa_kind=?,email_sensible=? WHERE id=?`, email, kind, sensible, id); err != nil {
		return err
	}
	if kind == "email" && avantKind != "email" {
		if _, err := tx.ExecContext(ctx, `UPDATE users SET totp_ok=0,totp_enc=NULL WHERE id=?`, id); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM webauthn_creds WHERE user_id=?`, id); err != nil {
			return err
		}
	}
	if email == avantEmail && kind == avantKind && sensible == avantSensible {
		return nil
	}
	return fermerSessions(ctx, tx, id)
}

// changerSource relie un compte à un annuaire, ou le rend local avec un mot de passe provisoire neuf. Dans les
// deux cas l'ancien mot de passe local disparaît : il ne doit pas revivre des mois plus tard.
func changerSource(ctx context.Context, tx *sql.Tx, id int64, source, hash string) error {
	var err error
	if source == "local" {
		_, err = tx.ExecContext(ctx, `UPDATE users SET auth_source='local',pw_hash=?,must_change=1,pw_expires=? WHERE id=?`, hash, time.Now().Add(tempLife).Unix(), id)
	} else {
		_, err = tx.ExecContext(ctx, `UPDATE users SET auth_source=?,pw_hash='',must_change=0,pw_expires=0 WHERE id=?`, source, id)
	}
	if err != nil {
		return err
	}
	return fermerSessions(ctx, tx, id)
}

// totpInscrire (POST) montre le QR code d'inscription à un compte aux deux facteurs, une fois le code reçu par
// e-mail accepté par la passerelle.
func (p *Portal) totpInscrire(c *req) error {
	kind, err := c.facteurKind()
	if err != nil {
		return err
	}
	if kind != "both" || c.s.TOTPOK {
		http.Redirect(c.w, c.r, "/totp", http.StatusSeeOther)
		return nil
	}
	return c.inscrireTOTP(kind, c.f("code"))
}

// numeroMachine donne le numéro d'un nouvel équipement, jamais celui d'un équipement supprimé : la passerelle
// et les navigateurs gardent des repères par numéro (clé SSH validée, adresse de console).
func numeroMachine(ctx context.Context, tx *sql.Tx) (id int64, err error) {
	err = tx.QueryRowContext(ctx, `UPDATE numeros SET dernier=max(dernier,(SELECT coalesce(max(id),0) FROM machines))+1 WHERE nom='machine' RETURNING dernier`).Scan(&id)
	return id, err
}
