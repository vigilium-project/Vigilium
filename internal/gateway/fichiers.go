package gateway

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
)

// Erreurs typées du dépôt : elles permettent à la passerelle de répondre par un message distinct
// (fichier trop grand pour le plafond, ou zone pleine) au lieu d'un refus générique.
var (
	errFichierTropGrand = errors.New("fichier trop grand")
	errQuotaDepot       = errors.New("quota de la zone de transfert atteint")
	errDisque           = errors.New("espace disque insuffisant sur le bastion")
)

// fichierStocke décrit un fichier déposé dans la zone de transfert : `chemin` est le fichier réel sur le
// bastion (nom temporaire unique, jamais un nom choisi par l'utilisateur), `taille` les octets exacts et
// `sha` leur SHA-256.
type fichierStocke struct {
	chemin string
	taille int64
	sha    string
}

// depot est la zone de dépôt des transferts de fichiers, côté passerelle, dans un dossier 0700 qu'elle seule
// lit. `capFichier` borne un fichier, `quota` borne le dépôt entier. La place est réservée avant d'écrire,
// donc plusieurs transferts peuvent avancer ensemble sans jamais dépasser le quota.
type depot struct {
	racine     string
	capFichier int64
	quota      int64
	minLibre   uint64 // octets à laisser libres sur le disque (0 = sans contrôle)

	mu  sync.Mutex
	occ int64 // octets réservés ou occupés
}

const prefixeDepot = "ft-"

// purger efface ce qu'un arrêt brutal aurait laissé. Seuls les fichiers du dépôt lui-même sont touchés.
func (d *depot) purger() error {
	restes, err := filepath.Glob(filepath.Join(d.racine, prefixeDepot+"*"))
	if err != nil {
		return err
	}
	for _, f := range restes {
		if err := os.Remove(f); err != nil {
			return err
		}
	}
	return nil
}

// reserver retient n octets ; liberer les rend.
func (d *depot) reserver(n int64) error {
	if n < 0 { // taille annoncée par une cible : jamais crue
		return errFichierTropGrand
	}
	if d.minLibre > 0 {
		if libre, err := freeBytes(d.racine); err == nil && libre < d.minLibre+uint64(n) {
			return errDisque
		}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if n > d.quota-d.occ {
		return errQuotaDepot
	}
	d.occ += n
	return nil
}

func (d *depot) liberer(n int64) {
	d.mu.Lock()
	d.occ -= n
	d.mu.Unlock()
}

// recevoir écrit le flux r dans le dépôt. annonce est la taille déclarée par le navigateur, ou -1 : elle
// évite de recevoir pour rien un fichier trop grand, mais seule la taille lue fait foi.
func (d *depot) recevoir(annonce int64, r io.Reader) (*fichierStocke, error) {
	borne := d.capFichier
	if annonce > borne {
		return nil, errFichierTropGrand
	}
	if annonce >= 0 {
		borne = annonce
	}
	return d.ecrire(borne, func(w io.Writer) (int64, error) {
		n, err := io.Copy(w, io.LimitReader(r, borne+1)) // un octet de plus trahit un dépassement
		if err == nil && n > borne {
			err = errFichierTropGrand
		}
		if err == nil && annonce >= 0 && n != annonce {
			err = io.ErrUnexpectedEOF
		}
		return n, err
	})
}

// ecrire crée un fichier temporaire unique, y laisse `lire` écrire au plus borne octets, et calcule la taille
// et le SHA-256 exacts au vol. En cas d'erreur, aucun fichier n'est laissé derrière.
func (d *depot) ecrire(borne int64, lire func(io.Writer) (int64, error)) (_ *fichierStocke, err error) {
	if err := d.reserver(borne); err != nil {
		return nil, err
	}
	pris := borne
	defer func() {
		if err != nil {
			d.liberer(pris)
		}
	}()
	f, err := os.CreateTemp(d.racine, prefixeDepot+"*")
	if err != nil {
		return nil, err
	}
	h := sha256.New()
	n, err := lire(io.MultiWriter(f, h))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil && n > borne {
		err = errFichierTropGrand
	}
	if err != nil {
		os.Remove(f.Name())
		return nil, err
	}
	d.liberer(borne - n)
	pris = n
	return &fichierStocke{chemin: f.Name(), taille: n, sha: hex.EncodeToString(h.Sum(nil))}, nil
}

// supprimer efface un fichier déposé, à la fin du transfert ou en cas d'échec.
func (d *depot) supprimer(f *fichierStocke) {
	if f == nil || f.chemin == "" {
		return
	}
	os.Remove(f.chemin)
	d.liberer(f.taille)
	f.chemin = ""
}
