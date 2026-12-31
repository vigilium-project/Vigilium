package gateway

// Repères : ce que la passerelle a constaté pour la dernière fois, gardé hors de la base.
//
// Un sceau prouve qu'une valeur vient de la passerelle, pas que c'est la dernière. Le portail écrit dans la
// même base : sans repère, il pourrait remettre une clé d'hôte SSH à « jamais validée », revenir à une plage
// des équipements plus ancienne, ou réécrire la fin du journal en recalculant toute la chaîne. Le fichier est
// scellé et rangé dans le dossier des enregistrements, que seule la passerelle peut lire et écrire.
//
// Une base restaurée ne correspond plus à ses repères : c'est signalé une fois au journal, puis les repères
// du journal repartent de là. Une clé SSH ou une plage plus ancienne que son repère est à valider de nouveau.

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/vigilium-project/vigilium/internal/audit"
	"github.com/vigilium-project/vigilium/internal/vault"
)

const (
	fichierReperes = ".reperes"
	repereDelai    = time.Minute // entre deux contrôles du journal
)

type reperes struct {
	Ligne int64  // dernière ligne du journal constatée
	Hash  string // son empreinte
	Cles  map[int64]string
	Plage string // empreinte du sceau de la plage en vigueur ; vide tant qu'elle n'a jamais été réglée
	SMTP  bool   // le mot de passe SMTP est lié à son serveur : l'ancien format n'est plus admis
}

func empreinteDe(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// PreparerReperes charge les repères au démarrage. Un fichier absent est normal une seule fois : sa création
// est inscrite au journal. Un fichier illisible arrête le démarrage plutôt que de repartir sans mémoire.
func (g *Gateway) PreparerReperes(ctx context.Context) error {
	if i, err := os.Lstat(g.RecDir); err == nil && i.IsDir() && i.Mode().Perm()&0o077 != 0 { // rétabli si c'est le nôtre
		if err := os.Chmod(g.RecDir, 0o700); err == nil {
			slog.Warn("dossier des enregistrements ouvert à d'autres comptes : droits rétablis", "dossier", g.RecDir)
		}
	}
	if err := g.dossierSur(); err != nil {
		return err
	}
	g.repMu.Lock()
	chemin := filepath.Join(g.RecDir, fichierReperes)
	b, err := os.ReadFile(chemin)
	neuf := errors.Is(err, fs.ErrNotExist)
	if err == nil {
		var clair []byte
		if clair, err = g.Vault.Open(vault.ReperesContext(), b); err == nil {
			err = json.Unmarshal(clair, &g.rep)
		}
	}
	g.repFichier = chemin
	g.repMu.Unlock()
	if err != nil && !neuf {
		return fmt.Errorf("repères de la passerelle (%s) : %w", chemin, err)
	}
	if neuf {
		if err := audit.Log(ctx, g.DB, "système", "", "reperes.crees", "premier démarrage avec les repères, ou fichier absent"); err != nil {
			return err
		}
	}
	if err := g.lierSMTP(ctx); err != nil {
		return err
	}
	return g.controlerJournal(ctx)
}

// ecrireReperes range les repères. À appeler avec repMu. Sans fichier (essais), la mémoire suffit.
func (g *Gateway) ecrireReperes() error {
	if g.repFichier == "" {
		return nil
	}
	b, err := json.Marshal(g.rep)
	if err != nil {
		return err
	}
	neuf := g.repFichier + ".neuf"
	f, err := os.OpenFile(neuf, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(g.Vault.Seal(vault.ReperesContext(), b))
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	return os.Rename(neuf, g.repFichier)
}

// controlerJournal vérifie que la dernière ligne constatée est toujours là, inchangée, puis avance. Réécrire
// une ligne plus ancienne change toutes les empreintes suivantes : ce seul contrôle le voit.
func (g *Gateway) controlerJournal(ctx context.Context) error {
	g.repMu.Lock()
	defer g.repMu.Unlock()
	if g.rep.Ligne > 0 {
		var h string
		err := g.DB.QueryRowContext(ctx, `SELECT hash FROM audit WHERE id=?`, g.rep.Ligne).Scan(&h)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if h != g.rep.Hash {
			slog.Error("journal différent du repère de la passerelle", "ligne", g.rep.Ligne, "attendue", g.rep.Hash, "lue", h)
			if err := audit.Log(ctx, g.DB, "système", "", "journal.repere_different",
				fmt.Sprintf("la ligne %d n'est plus celle constatée (empreinte %.16s…) : base restaurée, ou journal modifié hors du bastion", g.rep.Ligne, g.rep.Hash)); err != nil {
				return err
			}
		}
	}
	var ligne int64
	var hash string
	err := g.DB.QueryRowContext(ctx, `SELECT id,hash FROM audit ORDER BY id DESC LIMIT 1`).Scan(&ligne, &hash)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if ligne == g.rep.Ligne && hash == g.rep.Hash {
		return nil
	}
	g.rep.Ligne, g.rep.Hash = ligne, hash
	return g.ecrireReperes()
}

// SurveillerJournal compare le journal à son repère chaque minute.
func (g *Gateway) SurveillerJournal(ctx context.Context) {
	t := time.NewTicker(repereDelai)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := g.controlerJournal(ctx); err != nil && ctx.Err() == nil {
				slog.Error("contrôle du journal", "err", err)
			}
		}
	}
}

// noterCle retient l'état validé de la clé d'une cible, et noterPlage celui de la plage des équipements.
func (g *Gateway) noterCle(machine int64, empreinte string) error {
	if g.rep.Cles[machine] == empreinte {
		return nil
	}
	if g.rep.Cles == nil {
		g.rep.Cles = map[int64]string{}
	}
	g.rep.Cles[machine] = empreinte
	return g.ecrireReperes()
}

func (g *Gateway) noterPlage(sceau []byte) error {
	g.rep.Plage = empreinteDe(sceau)
	return g.ecrireReperes()
}

// dossierSur dit si le dossier des enregistrements est toujours celui de la passerelle : à elle seule, et
// fermé à tout autre compte. Son dossier parent est partagé avec le portail, qui pourrait le remplacer.
func (g *Gateway) dossierSur() error {
	i, err := os.Lstat(g.RecDir)
	if err != nil {
		return fmt.Errorf("dossier des enregistrements : %w", err)
	}
	st, ok := i.Sys().(*syscall.Stat_t)
	if !i.IsDir() || !ok || int(st.Uid) != os.Geteuid() || i.Mode().Perm()&0o077 != 0 {
		return errDossierRec
	}
	return nil
}

var errDossierRec = errors.New("dossier des enregistrements : ce n'est plus celui de la passerelle, ou il est ouvert à d'autres comptes")

// creerEnregistrement ouvre le fichier d'un enregistrement neuf, dans un dossier vérifié à l'instant.
func (g *Gateway) creerEnregistrement(ctx context.Context, fichier string) (*os.File, error) {
	if err := g.dossierSur(); err != nil {
		if e := audit.Log(ctx, g.DB, "système", "", "enregistrement.dossier_refuse", err.Error()); e != nil {
			slog.Error("journal", "err", e)
		}
		return nil, err
	}
	return os.OpenFile(filepath.Join(g.RecDir, fichier), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
}
