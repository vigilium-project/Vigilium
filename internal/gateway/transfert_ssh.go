package gateway

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path"
	"strings"

	"github.com/pkg/sftp"

	"github.com/vigilium-project/vigilium/internal/audit"
	"github.com/vigilium-project/vigilium/internal/auth"
	"github.com/vigilium-project/vigilium/internal/chemin"
	"github.com/vigilium-project/vigilium/internal/rfb"
	"github.com/vigilium-project/vigilium/internal/ssh"
)

// connecterSFTP ouvre une seconde connexion SSH vers la cible, limitée au sous-système SFTP, avec les contrôles
// du terminal : réseaux du compte, clé d'hôte épinglée. Sans dossier réglé, l'explorateur part du dossier
// personnel du compte cible.
func (g *Gateway) connecterSFTP(v *vivante, p *plan, dossier string) (distant, net.Conn, error) {
	var port int
	if err := g.DB.QueryRowContext(v.ctx, `SELECT port FROM machine_ssh WHERE machine_id=?`, p.machine).Scan(&port); err != nil {
		return nil, nil, rfb.Refused{Msg: "accès SSH non configuré pour cette machine"}
	}
	up, err := g.dialPort(v.ctx, p, port, true)
	if err != nil {
		return nil, nil, err
	}
	stop := context.AfterFunc(v.ctx, func() { up.Close() })
	defer stop()
	c, fermer, err := ssh.ConnecterSFTP(v.ctx, ssh.Config{
		Conn: up, Adresse: fmt.Sprintf("%s:%d", p.host, port), Nom: p.mName, MachineID: p.machine,
		Anciens: p.anciens, Store: magasinCles{g}, User: p.user, MotDePasse: string(p.secret),
		Audit: func(ev, det string) { audit.Log(context.WithoutCancel(v.ctx), g.DB, p.sess.Name, v.ip, ev, det) },
	})
	if err != nil {
		return nil, nil, err
	}
	d := &posteSFTP{c: c, fermer: fermer, fin: v.ctx}
	if dossier == "" {
		dossier = "."
	}
	if d.racine, err = c.RealPath(dossier); err == nil {
		var fi os.FileInfo
		if fi, err = c.Stat(d.racine); err == nil && !fi.IsDir() {
			err = errPasDossier
		}
	}
	if err != nil {
		fermer()
		return nil, nil, rfb.Refused{Msg: "dossier autorisé absent ou inaccessible sur la cible"}
	}
	return d, up, nil
}

// posteSFTP est l'explorateur d'une cible SSH.
type posteSFTP struct {
	c      *ssh.SFTP
	fermer func()
	racine string
	fin    context.Context
}

func (s *posteSFTP) Racine() string { return s.racine }
func (s *posteSFTP) Fermer()        { s.fermer() }

func (s *posteSFTP) Casse(err error) bool {
	var n net.Error
	return errors.Is(err, sftp.ErrSSHFxConnectionLost) || errors.Is(err, sftp.ErrSSHFxNoConnection) ||
		errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.As(err, &n) || errors.Is(err, net.ErrClosed)
}

func traduireSFTP(err error) error {
	var st *sftp.StatusError
	switch {
	case errors.Is(err, os.ErrNotExist):
		return errAbsent
	case errors.Is(err, os.ErrPermission):
		return errRefusCible
	case errors.As(err, &st):
		return errRefusCible
	}
	return err
}

// suivre descend depuis le dossier autorisé, un niveau à la fois : chaque nom doit être un vrai dossier, jamais
// un lien symbolique. Le protocole ne permet pas d'ouvrir un fichier « sous ce dossier-là seulement » : une
// personne qui écrit déjà sur la cible pourrait changer un dossier en lien entre ce contrôle et l'opération.
// La barrière qui tient dans tous les cas reste les droits du compte cible.
func (s *posteSFTP) suivre(l []string) (string, error) {
	ici := s.racine
	for _, n := range l {
		ici = path.Join(ici, n)
		fi, err := s.c.Lstat(ici)
		switch {
		case err != nil:
			return "", traduireSFTP(err)
		case fi.Mode()&os.ModeSymlink != 0:
			return "", errLien
		case !fi.IsDir():
			return "", errPasDossier
		}
	}
	return ici, nil
}

func (s *posteSFTP) Lister(l []string) ([]entree, error) {
	ici, err := s.suivre(l)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(s.fin, fichierTimeout)
	defer cancel()
	fis, err := s.c.LireDossier(ctx, ici, maxEntrees)
	if errors.Is(err, ssh.ErrTropDeNoms) {
		return nil, errTropEntrees
	}
	if err != nil {
		return nil, traduireSFTP(err)
	}
	out := make([]entree, 0, len(fis))
	for _, fi := range fis {
		x := entree{Nom: fi.Name(), Dossier: fi.IsDir(), Taille: fi.Size(), Modifie: fi.ModTime().Unix()}
		if _, err := chemin.NomCible(chemin.SSH, x.Nom); err != nil {
			x.Bloque = bloqueNom
		}
		switch m := fi.Mode(); {
		case m&os.ModeSymlink != 0:
			x.Bloque = bloqueLien
		case !m.IsDir() && !m.IsRegular():
			x.Bloque = "fichier spécial"
		case x.Taille < 0:
			x.Bloque, x.Taille = "taille annoncée impossible", 0
		}
		out = append(out, x)
	}
	return out, nil
}

func (s *posteSFTP) Creer(l []string) (bool, error) {
	ici, err := s.suivre(l[:len(l)-1])
	if err != nil {
		return false, err
	}
	cible := path.Join(ici, l[len(l)-1])
	fi, err := s.c.Lstat(cible)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return true, traduireSFTP(s.c.Mkdir(cible))
	case err != nil:
		return false, traduireSFTP(err)
	case fi.Mode()&os.ModeSymlink != 0:
		return false, errLien
	case !fi.IsDir():
		return false, errDejaPresent
	}
	return false, nil
}

// Envoyer écrit sous un nom provisoire, créé pour l'occasion, puis renomme : la cible n'a jamais un fichier à
// moitié écrit sous le nom attendu, et un lien posé d'avance n'est pas suivi.
func (s *posteSFTP) Envoyer(ctx context.Context, l []string, taille int64, f *os.File, ecraser bool) (err error) {
	ici, err := s.suivre(l[:len(l)-1])
	if err != nil {
		return err
	}
	cible := path.Join(ici, l[len(l)-1])
	ancien, err := s.c.Lstat(cible)
	switch {
	case errors.Is(err, os.ErrNotExist):
		ancien = nil
	case err != nil:
		return traduireSFTP(err)
	case ancien.Mode()&os.ModeSymlink != 0:
		return errLien
	case ancien.IsDir():
		return errEstDossier
	case !ancien.Mode().IsRegular():
		return errPasFichier
	case !ecraser:
		return errDejaPresent
	}
	provisoire := path.Join(ici, ".vigilium-"+auth.Token()[:16]+".partiel")
	d, err := s.c.OpenFile(provisoire, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
	if err != nil {
		return traduireSFTP(err)
	}
	defer func() {
		if err != nil {
			s.c.Remove(provisoire)
		}
	}()
	_, err = d.ReadFromWithConcurrency(&lecteurAnnulable{ctx, s.fin, f}, 32)
	if cerr := d.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return traduireSFTP(err)
	}
	if fi, err := s.c.Lstat(provisoire); err != nil || fi.Size() != taille {
		return errIncomplet
	}
	if ancien == nil {
		return traduireSFTP(s.c.Rename(provisoire, cible)) // échoue si le nom a été pris entre-temps
	}
	s.c.Chmod(provisoire, ancien.Mode().Perm()) // garder les droits du fichier remplacé, si la cible le permet
	if _, ok := s.c.HasExtension("posix-rename@openssh.com"); ok {
		return traduireSFTP(s.c.PosixRename(provisoire, cible))
	}
	// Sans remplacement en une fois, l'ancien fichier est mis de côté et ne disparaît qu'une fois le nouveau
	// en place : un échec ne doit laisser perdus ni l'un ni l'autre.
	secours := strings.TrimSuffix(provisoire, ".partiel") + ".ancien"
	if err := s.c.Rename(cible, secours); err != nil {
		return traduireSFTP(err)
	}
	if err := s.c.Rename(provisoire, cible); err != nil {
		if r := s.c.Rename(secours, cible); r != nil {
			slog.Error("fichier remplacé non remis en place", "cible", cible, "sous", secours, "err", r)
			return refusTransfert{http.StatusBadGateway, "remplacement impossible ; l'ancien fichier est gardé sous le nom « " + path.Base(secours) + " »"}
		}
		return traduireSFTP(err)
	}
	if err := s.c.Remove(secours); err != nil {
		slog.Warn("ancienne copie non effacée sur la cible", "fichier", secours, "err", err)
	}
	return nil
}

// lecteurAnnulable s'arrête avec la requête ou avec la session.
type lecteurAnnulable struct {
	ctx, fin context.Context
	r        io.Reader
}

func (l *lecteurAnnulable) Read(b []byte) (int, error) {
	if err := l.ctx.Err(); err != nil {
		return 0, err
	}
	if l.fin.Err() != nil {
		return 0, errFermee
	}
	return l.r.Read(b)
}

func (s *posteSFTP) Recevoir(ctx context.Context, l []string, w io.Writer, max int64) (int64, error) {
	ici, err := s.suivre(l[:len(l)-1])
	if err != nil {
		return 0, err
	}
	cible := path.Join(ici, l[len(l)-1])
	fi, err := s.c.Lstat(cible)
	switch {
	case err != nil:
		return 0, traduireSFTP(err)
	case fi.Mode()&os.ModeSymlink != 0:
		return 0, errLien
	case !fi.Mode().IsRegular():
		return 0, errPasFichier
	case fi.Size() < 0 || fi.Size() > max:
		return 0, tropGrand(max)
	}
	f, err := s.c.Open(cible)
	if err != nil {
		return 0, traduireSFTP(err)
	}
	defer f.Close()
	n, err := f.WriteTo(w)
	return n, traduireSFTP(err)
}
