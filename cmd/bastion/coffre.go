package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/vigilium-project/vigilium/internal/db"
	"github.com/vigilium-project/vigilium/internal/gateway"
	"github.com/vigilium-project/vigilium/internal/vault"
)

// coffreVerify contrôle qu'une sauvegarde et une clé du coffre vont ensemble, en ouvrant tous les secrets de
// la sauvegarde. Il travaille sur une copie jetée à la fin, ne touche ni à la base ni à la clé en service, et
// n'affiche que des nombres. La clé vient d'un fichier, ou de l'entrée standard (« - ») pour qu'une clé gardée
// hors ligne ne soit jamais écrite sur le disque.
func coffreVerify(ctx context.Context, args []string, entree io.Reader, sortie io.Writer) error {
	if len(args) != 2 || args[0] == "" || args[1] == "" {
		return errors.New("usage : bastion vault-verify SAUVEGARDE FICHIER_CLE (ou « - » pour lire la clé sur l'entrée standard)")
	}
	var cle []byte
	var err error
	if args[1] == "-" {
		cle, err = io.ReadAll(io.LimitReader(entree, 1<<10))
	} else {
		cle, err = os.ReadFile(args[1])
	}
	if err != nil {
		return err
	}
	v, err := vault.FromKey(string(cle))
	if err != nil {
		return err
	}
	tmp, err := os.MkdirTemp("", "vigilium-coffre-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	copie := filepath.Join(tmp, "bastion.db")
	if err := copierFichier(args[0], copie); err != nil {
		return err
	}
	d, err := db.Open(copie) // amène la copie au schéma de ce binaire, comme le ferait une restauration
	if err != nil {
		return err
	}
	defer d.Close()
	bilan, err := gateway.ControlerCoffre(ctx, d, v)
	for _, s := range bilan {
		fmt.Fprintf(sortie, "%-40s %d lisible(s)", s.Nom, s.Lisibles)
		if len(s.Illisible) != 0 {
			fmt.Fprintf(sortie, ", %d ILLISIBLE(S), fiche(s) n° %v", len(s.Illisible), s.Illisible)
		}
		fmt.Fprintln(sortie)
	}
	if err != nil {
		return err
	}
	fmt.Fprintln(sortie, "la clé ouvre tous les secrets de cette sauvegarde")
	return nil
}

func copierFichier(src, dest string) error {
	s, err := os.Open(src)
	if err != nil {
		return err
	}
	defer s.Close()
	d, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = io.Copy(d, s)
	return errors.Join(err, d.Close())
}
