package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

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

// coffreRotate change la clé du coffre : il rescelle tous les secrets de la base sous une clé neuve. À lancer
// PASSERELLE ARRÊTÉE. Ordre sûr, pour ne jamais perdre un secret : l'ancienne clé doit d'abord ouvrir tous
// les secrets, une sauvegarde est prise (lisible avec l'ANCIENNE clé), la nouvelle clé est écrite dans un
// fichier à part AVANT le re-scellement, puis la base est re-scellée dans une transaction. Un échec avant le
// re-scellement laisse la base intacte et l'ancienne clé valable.
func coffreRotate(ctx context.Context, args []string, sortie io.Writer) error {
	if len(args) != 1 || args[0] == "" {
		return errors.New("usage : bastion vault-rotate FICHIER_NOUVELLE_CLE (passerelle arrêtée ; « - » pour la sortie standard). La nouvelle clé y est écrite ; garder l'ancienne pour les anciennes sauvegardes.")
	}
	// Lancée à la main (hors systemd), la commande n'a pas CREDENTIALS_DIRECTORY : la clé en service est à son
	// emplacement installé, sauf BASTION_KEY_FILE.
	ancien, err := vault.Load(env("BASTION_KEY_FILE", "/etc/bastion/vault-key"))
	if err != nil {
		return fmt.Errorf("ancienne clé : %w", err)
	}
	baseFichier := filepath.Join(dataDir(), "bastion.db")
	d, err := db.Open(baseFichier)
	if err != nil {
		return err
	}
	defer d.Close()
	// 1. L'ancienne clé doit ouvrir TOUS les secrets, sinon on ne touche à rien.
	if _, err := gateway.ControlerCoffre(ctx, d, ancien); err != nil {
		if errors.Is(err, gateway.ErrCoffreVide) {
			return errors.New("aucun secret dans la base : rien à re-sceller (utiliser « bastion genkey » pour une clé neuve)")
		}
		return fmt.Errorf("l'ancienne clé n'ouvre pas tous les secrets, rotation refusée : %w", err)
	}
	// 2. Sauvegarde de sécurité, lisible avec l'ANCIENNE clé.
	sauve := filepath.Join(dataDir(), fmt.Sprintf("bastion-avant-rotation-%d.db", time.Now().Unix()))
	if err := db.Backup(ctx, baseFichier, sauve); err != nil {
		return fmt.Errorf("sauvegarde avant rotation : %w", err)
	}
	fmt.Fprintf(sortie, "sauvegarde avant rotation : %s (à garder avec l'ANCIENNE clé)\n", sauve)
	// 3. Nouvelle clé, écrite AVANT le re-scellement : elle ne peut pas être perdue ensuite.
	cleTexte := vault.NewKey()
	nouveau, err := vault.FromKey(cleTexte)
	if err != nil {
		return err
	}
	if args[0] == "-" {
		fmt.Fprintln(sortie, cleTexte)
	} else {
		f, err := os.OpenFile(args[0], os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return fmt.Errorf("écriture de la nouvelle clé : %w", err)
		}
		if _, err := io.WriteString(f, cleTexte+"\n"); err != nil {
			f.Close()
			return err
		}
		if err := f.Close(); err != nil {
			return err
		}
	}
	// 4. Re-scellement (transaction ; un échec ici laisse la base intacte).
	recDir := env("BASTION_RECORDINGS", filepath.Join(dataDir(), "recordings"))
	n, err := gateway.RoterCle(ctx, d, ancien, nouveau, recDir)
	if err != nil {
		if n == 0 {
			return fmt.Errorf("rotation échouée, base inchangée (l'ancienne clé reste la bonne ; la nouvelle clé écrite est inutile, à supprimer) : %w", err)
		}
		return fmt.Errorf("base re-scellée mais étape finale incomplète : %w", err)
	}
	// 5. Contrôle : la nouvelle clé ouvre bien tout.
	if _, err := gateway.ControlerCoffre(ctx, d, nouveau); err != nil {
		return fmt.Errorf("re-scellement fait, mais contrôle avec la nouvelle clé échoué : %w", err)
	}
	fmt.Fprintf(sortie, "%d secret(s) re-scellé(s). Nouvelle clé : %s.\n", n, args[0])
	fmt.Fprintln(sortie, "À faire : installer cette clé comme fichier de clé du coffre, redémarrer la passerelle, garder l'ANCIENNE clé pour les anciennes sauvegardes.")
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
