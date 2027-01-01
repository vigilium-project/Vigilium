package ssh

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"sync/atomic"

	"github.com/pkg/sftp"
)

// SFTP est un client de transfert de fichiers dont la lecture d'un dossier est bornée.
type SFTP struct {
	*sftp.Client
	noms *compteurNoms
}

// ErrTropDeNoms signale un dossier plus grand que la limite demandée.
var ErrTropDeNoms = errors.New("trop d'entrées dans ce dossier")

// ConnecterSFTP ouvre une connexion SSH pour le seul transfert de fichiers : même vérification de la clé d'hôte
// et même authentification qu'un terminal, puis le sous-système « sftp » du serveur. Aucun terminal, aucune
// commande, aucune redirection. La fonction rendue ferme tout.
func ConnecterSFTP(ctx context.Context, cfg Config) (*SFTP, func(), error) {
	client, err := connecter(ctx, cfg)
	if err != nil {
		return nil, nil, err
	}
	s, err := client.NewSession()
	if err != nil {
		client.Close()
		return nil, nil, err
	}
	c, err := func() (*SFTP, error) {
		w, err := s.StdinPipe()
		if err != nil {
			return nil, err
		}
		r, err := s.StdoutPipe()
		if err != nil {
			return nil, err
		}
		e, err := s.StderrPipe()
		if err != nil {
			return nil, err
		}
		if err := s.RequestSubsystem("sftp"); err != nil {
			return nil, err
		}
		go io.Copy(io.Discard, e) // sinon la cible finirait par attendre
		n := &compteurNoms{r: r}
		c, err := sftp.NewClientPipe(n, w)
		if err != nil {
			return nil, err
		}
		return &SFTP{c, n}, nil
	}()
	if err != nil {
		client.Close()
		return nil, nil, err
	}
	return c, func() { c.Close(); client.Close() }, nil
}

// LireDossier rend les entrées d'un dossier, ou ErrTropDeNoms dès que la cible en a envoyé plus de max : la
// bibliothèque accumule tout avant de rendre la main, et une cible hostile peut ne jamais finir.
func (c *SFTP) LireDossier(ctx context.Context, chemin string, max int64) ([]os.FileInfo, error) {
	ctx, arreter := context.WithCancelCause(ctx)
	defer arreter(nil)
	c.noms.borner(max+2, func() { arreter(ErrTropDeNoms) }) // « . » et « .. » en plus
	defer c.noms.borner(0, nil)
	l, err := c.ReadDirContext(ctx, chemin)
	if errors.Is(context.Cause(ctx), ErrTropDeNoms) || int64(len(l)) > max {
		return nil, ErrTropDeNoms
	}
	return l, err
}

// compteurNoms laisse passer le flux du serveur SFTP et y compte les noms de dossier annoncés, sans rien
// garder. Un paquet : longueur (4 octets), type (1), puis pour une réponse « noms » numéro (4) et nombre (4).
type compteurNoms struct {
	r     io.Reader
	tete  [13]byte
	lus   int    // octets de l'en-tête du paquet en cours
	reste uint32 // octets du paquet encore attendus après l'en-tête
	noms  atomic.Int64
	borne atomic.Pointer[borneNoms]
}

type borneNoms struct {
	max     int64
	depasse func()
}

const paquetNoms = 104 // SSH_FXP_NAME

func (n *compteurNoms) borner(max int64, depasse func()) {
	n.noms.Store(0)
	if depasse == nil {
		n.borne.Store(nil)
		return
	}
	n.borne.Store(&borneNoms{max, depasse})
}

func (n *compteurNoms) Read(b []byte) (int, error) {
	l, err := n.r.Read(b)
	n.suivre(b[:l])
	return l, err
}

func (n *compteurNoms) suivre(b []byte) {
	for len(b) > 0 {
		if n.reste > 0 {
			k := min(uint32(len(b)), n.reste) //#nosec G115 -- longueur d un tampon de lecture en memoire borne
			n.reste -= k
			b = b[k:]
			continue
		}
		// L'en-tête utile fait 13 octets pour une réponse « noms », 5 pour les autres (moins si le paquet est vide).
		but := 4
		if n.lus >= 4 {
			taille := binary.BigEndian.Uint32(n.tete[:4])
			but = 4 + int(min(taille, 1))
			if n.lus >= 5 && n.tete[4] == paquetNoms {
				but = 4 + int(min(taille, 9))
			}
		}
		k := copy(n.tete[n.lus:but], b)
		n.lus += k
		b = b[k:]
		n.finirTete()
	}
}

// finirTete passe au corps du paquet quand son en-tête est complet.
func (n *compteurNoms) finirTete() {
	if n.lus < 4 {
		return
	}
	taille := binary.BigEndian.Uint32(n.tete[:4])
	lu := uint32(n.lus - 4) //#nosec G115 -- en-tete SFTP borne a 13 octets
	switch {
	case taille == 0:
	case lu == 0, n.tete[4] == paquetNoms && lu < min(taille, 9):
		return // il manque le type, ou le nombre de noms
	case n.tete[4] == paquetNoms && lu == 9:
		total := n.noms.Add(int64(binary.BigEndian.Uint32(n.tete[9:13])))
		if b := n.borne.Load(); b != nil && total > b.max {
			b.depasse()
		}
	}
	n.reste, n.lus = taille-lu, 0
}
