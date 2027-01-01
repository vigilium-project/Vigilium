package gateway

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"time"

	"github.com/vigilium-project/vigilium/internal/chemin"
	"github.com/vigilium-project/vigilium/internal/rfb"
)

var errHorsUltra = rfb.Refused{Msg: "le poste ne gère pas le transfert de fichiers (hors UltraVNC)"}

// connecterUltra ouvre une connexion dédiée au poste, authentifiée exactement comme la session. Elle ne
// demande JAMAIS de mise à jour d'image : le transfert n'a donc aucun effet sur l'écran en direct. Un poste
// qui n'est pas UltraVNC rend errHorsUltra : le transfert est une extension d'UltraVNC.
func (g *Gateway) connecterUltra(v *vivante, p *plan, dossier string) (distant, net.Conn, error) {
	up, err := g.dial(v.ctx, p)
	if err != nil {
		return nil, nil, err
	}
	stop := context.AfterFunc(v.ctx, func() { up.Close() })
	defer stop()
	up.SetDeadline(time.Now().Add(consentTimeout))
	_, _, _, ultra, err := rfb.Connect(up, rfb.Options{Mode: p.mode, AllowWeak: p.weak, User: p.user,
		Password: string(p.secret), Info: p.sess.Display + " (transfert via le bastion)"})
	if err == nil && !ultra {
		err = errHorsUltra
	}
	if err != nil {
		up.Close()
		return nil, nil, err
	}
	up.SetDeadline(time.Now().Add(permissionTimeout))
	t, err := rfb.OuvrirTransfert(up)
	if err != nil {
		up.Close()
		var delai net.Error
		if errors.As(err, &delai) && delai.Timeout() {
			err = rfb.Refused{Msg: "le poste n'a pas répondu à la demande de transfert : vérifier que le transfert de fichiers est activé dans UltraVNC"}
		} else if errors.Is(err, rfb.ErrTransfertInterdit) {
			err = rfb.Refused{Msg: err.Error()}
		}
		return nil, nil, err
	}
	up.SetDeadline(time.Time{})
	if dossier == "" {
		dossier = chemin.DefautVNC
	}
	return &posteUltra{t: t, conn: up, racine: dossier, fin: v.ctx}, up, nil
}

// posteUltra est l'explorateur d'un poste UltraVNC.
type posteUltra struct {
	t      *rfb.Transfert
	conn   net.Conn
	racine string
	fin    context.Context
}

func (u *posteUltra) Racine() string { return u.racine }
func (u *posteUltra) Fermer()        { u.conn.Close() }

// Casse : hors d'un refus propre, la suite du protocole est perdue, et la connexion avec elle.
func (u *posteUltra) Casse(err error) bool {
	var ref refusTransfert
	return !errors.As(err, &ref)
}

func traduire(err error) error {
	switch {
	case errors.Is(err, rfb.ErrTransfertRefuse):
		return errRefusCible
	case errors.Is(err, rfb.ErrDossierIllisible):
		return refusTransfert{errRefusCible.code, rfb.ErrDossierIllisible.Error()}
	case errors.Is(err, rfb.ErrDossierTropGrand):
		return errTropEntrees
	case errors.Is(err, rfb.ErrPlafond):
		return errFichierTropGrand
	}
	return err
}

// ouvrir descend depuis le dossier autorisé, un niveau à la fois : chaque nom doit être un vrai dossier dans la
// liste de son parent. Une jonction, un lien ou un nom court de Windows ne passent donc pas. Rend le chemin réel
// et son contenu.
func (u *posteUltra) ouvrir(l []string) (string, []rfb.Entree, error) {
	ici := u.racine
	es, err := u.t.Lister(ici, maxEntrees)
	for _, n := range l {
		if err != nil {
			break
		}
		e, ok := trouver(es, n)
		switch {
		case !ok:
			return "", nil, errAbsent
		case e.Lien:
			return "", nil, errLien
		case !e.Dossier:
			return "", nil, errPasDossier
		}
		ici = chemin.Joindre(chemin.VNC, ici, e.Nom)
		es, err = u.t.Lister(ici, maxEntrees)
	}
	return ici, es, traduire(err)
}

func trouver(l []rfb.Entree, nom string) (rfb.Entree, bool) {
	for _, e := range l {
		if strings.EqualFold(e.Nom, nom) { // Windows ne distingue pas la casse
			return e, true
		}
	}
	return rfb.Entree{}, false
}

func (u *posteUltra) Lister(l []string) ([]entree, error) {
	_, es, err := u.ouvrir(l)
	if err != nil {
		return nil, err
	}
	out := make([]entree, 0, len(es))
	for _, e := range es {
		x := entree{Nom: e.Nom, Dossier: e.Dossier, Taille: e.Taille}
		if !e.Modifie.IsZero() {
			x.Modifie = e.Modifie.Unix()
		}
		if _, err := chemin.NomCible(chemin.VNC, e.Nom); err != nil {
			x.Bloque = bloqueNom
		}
		if e.Lien {
			x.Bloque = bloqueLien
		}
		out = append(out, x)
	}
	return out, nil
}

func (u *posteUltra) Creer(l []string) (bool, error) {
	nom := l[len(l)-1]
	ici, es, err := u.ouvrir(l[:len(l)-1])
	if err != nil {
		return false, err
	}
	if e, ok := trouver(es, nom); ok {
		switch {
		case e.Lien:
			return false, errLien
		case !e.Dossier:
			return false, errDejaPresent
		}
		return false, nil
	}
	return true, traduire(u.t.CreerDossier(chemin.Joindre(chemin.VNC, ici, nom)))
}

// Envoyer relit le dossier après l'envoi : le protocole n'a pas d'accusé de réception, un envoi sans erreur ne
// prouve rien. Une fois commencé, il va jusqu'au bout même si le navigateur s'en va, pour ne pas laisser de
// fichier tronqué sur le poste ; seule la fin de la session l'interrompt.
func (u *posteUltra) Envoyer(_ context.Context, l []string, taille int64, f *os.File, ecraser bool) error {
	nom := l[len(l)-1]
	ici, es, err := u.ouvrir(l[:len(l)-1])
	if err != nil {
		return err
	}
	if e, ok := trouver(es, nom); ok {
		switch {
		case e.Lien:
			return errLien
		case e.Dossier:
			return errEstDossier
		case !ecraser:
			return errDejaPresent
		}
		nom = e.Nom
	}
	stop := context.AfterFunc(u.fin, func() { u.conn.Close() })
	defer stop()
	if err := u.t.Envoyer(chemin.Joindre(chemin.VNC, ici, nom), uint64(taille), time.Now(), f); err != nil { //#nosec G115 -- taille de fichier positive
		return traduire(err)
	}
	if es, err = u.t.Lister(ici, maxEntrees); err != nil {
		return traduire(err)
	}
	if e, ok := trouver(es, nom); !ok || e.Taille != taille {
		return errIncomplet
	}
	return nil
}

func (u *posteUltra) Recevoir(ctx context.Context, l []string, w io.Writer, max int64) (int64, error) {
	ici, es, err := u.ouvrir(l[:len(l)-1])
	if err != nil {
		return 0, err
	}
	e, ok := trouver(es, l[len(l)-1])
	switch {
	case !ok:
		return 0, errAbsent
	case e.Lien:
		return 0, errLien
	case e.Dossier:
		return 0, errPasFichier
	case e.Taille > max:
		return 0, tropGrand(max)
	}
	stop := context.AfterFunc(ctx, func() { u.conn.Close() })
	defer stop()
	n, err := u.t.Recevoir(chemin.Joindre(chemin.VNC, ici, e.Nom), w, max)
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	return n, traduire(err)
}
