package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/vigilium-project/vigilium/internal/audit"
	"github.com/vigilium-project/vigilium/internal/auth"
	"github.com/vigilium-project/vigilium/internal/db"
	"github.com/vigilium-project/vigilium/internal/portal"
)

// console porte les actions trop sensibles pour le web : elles demandent déjà un accès au serveur.
// Chacune est inscrite au journal avec le compte système qui l'a lancée.
func console(ctx context.Context, cmd string, args []string) error {
	want := 1
	if cmd == "user-add" {
		want = 2
	}
	if len(args) != want {
		return errors.New("nombre d'arguments incorrect, voir « bastion » sans argument")
	}
	path := filepath.Join(dataDir(), "bastion.db")
	if _, err := os.Stat(path); err != nil {
		return fmt.Errorf("base absente, démarrez d'abord le service : %w", err)
	}
	d, err := db.Open(path)
	if err != nil {
		return err
	}
	defer d.Close()

	login, pw, hash := strings.ToLower(args[0]), "", ""
	if cmd == "user-add" || cmd == "user-reset" {
		pw = portal.TempPassword()
		if hash, err = auth.HashPassword(ctx, pw); err != nil {
			return err
		}
	}
	var id int64
	if cmd != "user-add" {
		if err := d.QueryRowContext(ctx, `SELECT id FROM users WHERE name=?`, login).Scan(&id); err != nil {
			return fmt.Errorf("compte %q introuvable", login)
		}
	}
	who := "console"
	if u := os.Getenv("SUDO_USER"); u != "" {
		who += ":" + u
	}
	if err := audit.Log(ctx, d, who, "serveur", "console."+cmd, login); err != nil {
		return err
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	run := func(q string, a ...any) error { _, err := tx.ExecContext(ctx, q, a...); return err }
	closeWeb := func() error { return run(`DELETE FROM web_sessions WHERE user_id=?`, id) }
	switch cmd {
	case "user-add":
		_, err = portal.CreateUser(ctx, tx, login, args[1], hash)
	case "user-reset":
		err = portal.ResetUser(ctx, tx, id, hash)
	case "user-unlock":
		err = portal.Unlock(ctx, tx, id, login)
	case "user-disable":
		err = errors.Join(run(`UPDATE users SET disabled=1 WHERE id=?`, id), closeWeb())
	case "user-enable":
		err = run(`UPDATE users SET disabled=0 WHERE id=?`, id)
	case "full-admin-grant":
		err = run(`INSERT OR IGNORE INTO user_roles SELECT ?,role_id FROM role_perms WHERE perm='full'`, id)
	case "full-admin-revoke":
		err = errors.Join(run(`DELETE FROM user_roles WHERE user_id=? AND role_id IN(SELECT role_id FROM role_perms WHERE perm='full')`, id), closeWeb())
	}
	if err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	fmt.Println("Fait :", cmd, login)
	if pw != "" {
		fmt.Println("Mot de passe provisoire, valable 24 heures, affiché une seule fois :", pw)
	}
	return warnFull(ctx, d)
}

func warnFull(ctx context.Context, d *sql.DB) error {
	var n int
	if err := d.QueryRowContext(ctx, `SELECT count(DISTINCT r.user_id) FROM user_roles r JOIN role_perms p ON p.role_id=r.role_id AND p.perm='full'
JOIN users u ON u.id=r.user_id AND u.disabled=0`).Scan(&n); err != nil {
		return err
	}
	switch {
	case n == 0:
		fmt.Println("Attention : aucun administrateur complet actif.")
	case n > 2:
		fmt.Printf("Attention : %d administrateurs complets actifs. Deux suffisent.\n", n)
	}
	return nil
}
