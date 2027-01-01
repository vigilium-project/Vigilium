// Package auth : mots de passe, sessions du portail et freinage des essais.
package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

const (
	aMem, aTime, aPar = 64 * 1024, 3, 2
	IdleTimeout       = 10 * time.Minute
	AbsoluteTimeout   = 10 * time.Hour
	StageMFA          = "mfa"    // mot de passe validé, TOTP attendu
	StageChange       = "change" // TOTP validé, mot de passe provisoire à changer
	StageFull         = "full"
)

// Argon2id consomme 64 Mio : on limite les calculs simultanés pour éviter l'épuisement mémoire.
var slots = make(chan struct{}, 4)

func derive(ctx context.Context, pw string, salt []byte) ([]byte, error) {
	select {
	case slots <- struct{}{}:
		defer func() { <-slots }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	return argon2.IDKey([]byte(pw), salt, aTime, aMem, aPar, 32), nil
}

func HashPassword(ctx context.Context, pw string) (string, error) {
	salt := make([]byte, 16)
	rand.Read(salt)
	k, err := derive(ctx, pw, salt)
	if err != nil {
		return "", err
	}
	e := base64.RawStdEncoding
	return fmt.Sprintf("$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s", aMem, aTime, aPar, e.EncodeToString(salt), e.EncodeToString(k)), nil
}

// VerifyPassword fait le même calcul que le compte existe ou non (hash vide).
func VerifyPassword(ctx context.Context, hash, pw string) (bool, error) {
	p := strings.Split(hash, "$")
	if len(p) != 6 {
		_, err := derive(ctx, pw, make([]byte, 16))
		return false, err
	}
	salt, e1 := base64.RawStdEncoding.DecodeString(p[4])
	want, e2 := base64.RawStdEncoding.DecodeString(p[5])
	if e1 != nil || e2 != nil {
		return false, errors.New("empreinte illisible")
	}
	k, err := derive(ctx, pw, salt)
	if err != nil {
		return false, err
	}
	return subtle.ConstantTimeCompare(k, want) == 1, nil
}

func CheckPolicy(user, pw string) error {
	seen := map[rune]bool{}
	for _, r := range pw {
		seen[r] = true
	}
	switch {
	case utf8.RuneCountInString(pw) < 14:
		return errors.New("14 caractères minimum (une phrase de passe convient)")
	case len(pw) > 256:
		return errors.New("mot de passe trop long")
	case strings.Contains(strings.ToLower(pw), strings.ToLower(user)):
		return errors.New("le mot de passe ne doit pas contenir le nom du compte")
	case len(seen) < 6:
		return errors.New("mot de passe trop répétitif")
	}
	return nil
}

func Token() string {
	b := make([]byte, 32)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func Hash(tok string) string { s := sha256.Sum256([]byte(tok)); return hex.EncodeToString(s[:]) }

type Session struct {
	Hash, Stage, IP    string
	Created, UserID    int64
	Name, Display      string
	MustChange, TOTPOK bool
}

func NewSession(ctx context.Context, d *sql.DB, uid int64, stage, ip string) (string, error) {
	t, now := Token(), time.Now().Unix()
	_, err := d.ExecContext(ctx, `INSERT INTO web_sessions VALUES(?,?,?,?,?,?)`, Hash(t), uid, stage, now, now, ip)
	return t, err
}

// Lookup rend nil si la session n'existe pas, a expiré, ou si le compte est désactivé.
func Lookup(ctx context.Context, d *sql.DB, hash string) (*Session, error) {
	s := &Session{Hash: hash}
	var seen int64
	err := d.QueryRowContext(ctx, `SELECT s.stage,s.ip,s.created,s.last_seen,u.id,u.name,u.display,u.must_change,u.totp_ok
FROM web_sessions s JOIN users u ON u.id=s.user_id WHERE s.hash=? AND u.disabled=0`, hash).
		Scan(&s.Stage, &s.IP, &s.Created, &seen, &s.UserID, &s.Name, &s.Display, &s.MustChange, &s.TOTPOK)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	limit := AbsoluteTimeout
	if s.Stage != StageFull {
		limit = 10 * time.Minute
	}
	if time.Since(time.Unix(s.Created, 0)) > limit || time.Since(time.Unix(seen, 0)) > IdleTimeout {
		return nil, nil
	}
	return s, nil
}

func Touch(ctx context.Context, d *sql.DB, hash string) {
	n := time.Now().Unix()
	d.ExecContext(ctx, `UPDATE web_sessions SET last_seen=? WHERE hash=? AND last_seen<?`, n, hash, n-15)
}

// Reserve compte un essai AVANT la vérification, pour que des essais simultanés ne passent
// pas tous sous le seuil ; un succès efface le compteur. Après « free » essais, l'attente est
// de 1, 2, 4… minutes, 1 heure au plus. Une durée non nulle signifie : refuser sans vérifier.
func Reserve(ctx context.Context, d *sql.DB, key string, free int64) (time.Duration, error) {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	now := time.Now().Unix()
	var fails, until, last int64
	err = tx.QueryRowContext(ctx, `SELECT fails,until,last FROM throttle WHERE key=?`, key).Scan(&fails, &until, &last)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return 0, err
	}
	if until > now {
		return time.Duration(until-now) * time.Second, nil
	}
	if last < now-86400 {
		fails = 0
	}
	fails++
	until = 0
	if fails >= free {
		until = now + int64(min(3600, 60<<min(6, fails-free)))
	}
	if _, err = tx.ExecContext(ctx, `INSERT OR REPLACE INTO throttle VALUES(?,?,?,?)`, key, fails, until, now); err != nil {
		return 0, err
	}
	return 0, tx.Commit()
}

func Clear(ctx context.Context, d *sql.DB, keys ...string) error {
	for _, k := range keys {
		if _, err := d.ExecContext(ctx, `DELETE FROM throttle WHERE key=?`, k); err != nil {
			return err
		}
	}
	return nil
}

// Forgive retire le dernier essai compté, quand il a réussi.
func Forgive(ctx context.Context, d *sql.DB, key string) error {
	_, err := d.ExecContext(ctx, `UPDATE throttle SET fails=max(0,fails-1),until=0 WHERE key=?`, key)
	return err
}

// PrefixeConnue marque, dans les compteurs d'essais, une adresse d'où une personne s'est déjà connectée. Elle
// est gardée trente jours, les autres compteurs un seul.
const PrefixeConnue = "connue|"

// Purge retire les sessions, tickets et compteurs expirés.
func Purge(ctx context.Context, d *sql.DB) {
	n := time.Now().Unix()
	d.ExecContext(ctx, `DELETE FROM tickets WHERE expires<?`, n)
	d.ExecContext(ctx, `DELETE FROM throttle WHERE last<?1 AND (last<?2 OR substr(key,1,length(?3))<>?3)`, n-86400, n-30*86400, PrefixeConnue)
	d.ExecContext(ctx, `DELETE FROM web_sessions WHERE created<? OR last_seen<?`, n-int64(AbsoluteTimeout.Seconds()), n-int64(IdleTimeout.Seconds()))
}
