// Package audit tient un journal chaîné : chaque ligne contient l'empreinte de la précédente.
//
// Le chaînage détecte une modification isolée. Il n'arrête pas un attaquant root,
// capable de recalculer toute la chaîne : c'est le rôle de la copie vers un autre serveur.
// Chaque ligne validée est aussi émise en JSON vers journald avec son numéro et son
// empreinte ; un collecteur distant en garde ainsi une copie où un effacement se voit
// (numéro manquant) et une altération se détecte (empreinte).
package audit

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"time"
)

type Entry struct {
	ID, TS                               int64
	Actor, IP, Event, Detail, Prev, Hash string
}

func (e Entry) Time() time.Time { return time.Unix(e.TS, 0) }

func digest(e Entry) string {
	b, _ := json.Marshal([]any{e.ID, e.TS, e.Actor, e.IP, e.Event, e.Detail, e.Prev})
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func clip(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

// Log ajoute une ligne. Une erreur doit faire échouer l'action sensible qui l'appelle.
func Log(ctx context.Context, d *sql.DB, actor, ip, event, detail string) error {
	err := inscrire(ctx, d, actor, ip, event, detail)
	if err != nil {
		// Beaucoup d'appelants signalent un refus ou une fin de session et n'ont rien à annuler si l'écriture
		// échoue. La ligne part alors au moins dans le journal du système, au lieu de disparaître.
		slog.Error("ligne non inscrite au journal d'audit", "event", event, "actor", clip(actor, 100), "ip", ip, "detail", clip(detail, 500), "err", err)
	}
	return err
}

func inscrire(ctx context.Context, d *sql.DB, actor, ip, event, detail string) error {
	// Un client qui coupe la connexion ne doit pas empêcher l'écriture du journal.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 6*time.Second)
	defer cancel()
	e := Entry{TS: time.Now().Unix(), Actor: clip(actor, 100), IP: ip, Event: event, Detail: clip(detail, 500)}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	err = tx.QueryRowContext(ctx, `SELECT id,hash FROM audit ORDER BY id DESC LIMIT 1`).Scan(&e.ID, &e.Prev)
	if err != nil && err != sql.ErrNoRows {
		return err
	}
	e.ID++
	e.Hash = digest(e)
	if _, err = tx.ExecContext(ctx, `INSERT INTO audit VALUES(?,?,?,?,?,?,?,?)`, e.ID, e.TS, e.Actor, e.IP, e.Event, e.Detail, e.Prev, e.Hash); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	// Émis seulement après écriture, numéro et empreinte compris : la copie partie vers
	// journald puis vers un collecteur distant suffit à repérer un effacement ou une altération.
	slog.Info("audit", "id", e.ID, "event", e.Event, "actor", e.Actor, "ip", e.IP, "detail", e.Detail, "prev", e.Prev, "hash", e.Hash)
	return nil
}

// Verify relit toute la chaîne et rend le nombre de lignes vérifiées.
func Verify(ctx context.Context, d *sql.DB) (int64, error) {
	rows, err := d.QueryContext(ctx, `SELECT id,ts,actor,ip,event,detail,prev,hash FROM audit ORDER BY id`)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	var n int64
	prev := ""
	for rows.Next() {
		var e Entry
		if err := rows.Scan(&e.ID, &e.TS, &e.Actor, &e.IP, &e.Event, &e.Detail, &e.Prev, &e.Hash); err != nil {
			return n, err
		}
		n++
		if e.ID != n || e.Prev != prev || digest(e) != e.Hash {
			return n, fmt.Errorf("chaîne rompue à la ligne %d", e.ID)
		}
		prev = e.Hash
	}
	return n, rows.Err()
}
