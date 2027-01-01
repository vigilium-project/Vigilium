package gateway

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/vigilium-project/vigilium/internal/audit"
	"github.com/vigilium-project/vigilium/internal/echange"
)

// noterEchange retient sur la fiche d'un équipement l'échange de clés obtenu avec lui, et l'inscrit au journal
// quand il change : un équipement qui passait en hybride post-quantique et n'y passe plus se voit donc. C'est
// une information, jamais une condition d'accès : une écriture manquée n'empêche pas la session.
func (g *Gateway) noterEchange(ctx context.Context, machine int64, nom, acteur, ip, obtenu string) {
	if obtenu == "" {
		return
	}
	if v, ok := g.echanges.Load(machine); ok && v == obtenu {
		return
	}
	ctx = context.WithoutCancel(ctx)
	var avant string
	err := g.DB.QueryRowContext(ctx, `SELECT echange FROM machines WHERE id=?`, machine).Scan(&avant)
	if err == nil && avant != obtenu {
		if _, err = g.DB.ExecContext(ctx, `UPDATE machines SET echange=?,echange_le=? WHERE id=?`, obtenu, time.Now().Unix(), machine); err == nil {
			detail := fmt.Sprintf("%s : %s", nom, echange.Phrase(obtenu))
			if avant != "" {
				detail += ", avant : " + avant
			}
			evenement := "cible.echange"
			if echange.Hybride(avant) && !echange.Hybride(obtenu) {
				evenement = "cible.echange_affaibli"
			}
			err = audit.Log(ctx, g.DB, acteur, ip, evenement, detail)
		}
	}
	if err != nil {
		if !errors.Is(err, sql.ErrNoRows) {
			slog.Warn("échange de clés non retenu", "machine", nom, "err", err)
		}
		return
	}
	g.echanges.Store(machine, obtenu)
}
