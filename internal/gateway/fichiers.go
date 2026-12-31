package gateway

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// Erreurs typées du dépôt : elles permettent à la passerelle de répondre par un message distinct
// (fichier trop grand pour le plafond, ou zone pleine) au lieu d'un refus générique.
var (
	errFichierTropGrand = errors.New("fichier trop grand")
	errQuotaDepot       = errors.New("quota de la zone de transfert atteint")
)

// nomSur assainit un nom de fichier reçu pour un transfert. Il n'autorise qu'un nom simple,
// sans chemin : pas de séparateur, pas de « . » ni « .. », pas de caractère de contrôle, taille
// bornée. C'est la première barrière contre la traversée de chemin (modèle courtier : le fichier
// est ensuite écrit dans la zone de dépôt dédiée de la passerelle, jamais dans un chemin choisi
// par l'utilisateur). Les espaces de bord sont retirés. Renvoie le nom sûr ou une erreur.
func nomSur(nom string) (string, error) {
	n := strings.TrimSpace(nom)
	if n == "" {
		return "", errors.New("nom de fichier vide")
	}
	if len(n) > 255 {
		return "", errors.New("nom de fichier trop long")
	}
	if strings.ContainsAny(n, `/\`) {
		return "", errors.New("nom de fichier avec séparateur de chemin")
	}
	for _, r := range n {
		if r < 0x20 || r == 0x7f {
			return "", errors.New("nom de fichier avec caractère de contrôle")
		}
	}
	if n == "." || n == ".." {
		return "", errors.New("nom de fichier réservé")
	}
	if filepath.Base(n) != n {
		return "", errors.New("nom de fichier non simple")
	}
	return n, nil
}

// nomPoste ajoute à nomSur ce que Windows interdit : « : » désignerait un flux caché d'un autre fichier, et
// un point ou une espace en fin de nom disparaît sur le poste, donc le contrôle porterait sur un autre nom.
func nomPoste(nom string) (string, error) {
	n, err := nomSur(nom)
	if err != nil {
		return "", err
	}
	if strings.ContainsAny(n, `<>:"|?*`) || strings.HasSuffix(n, ".") {
		return "", errors.New("nom de fichier interdit sous Windows")
	}
	base, _, _ := strings.Cut(strings.ToUpper(n), ".")
	switch base = strings.TrimRight(base, " "); {
	case base == "CON", base == "PRN", base == "AUX", base == "NUL",
		len(base) == 4 && (base[:3] == "COM" || base[:3] == "LPT") && base[3] >= '0' && base[3] <= '9':
		return "", errors.New("nom de fichier réservé par Windows")
	}
	return n, nil
}

// fichierStocke décrit un fichier déposé dans la zone de transfert. `nom` est le nom d'origine
// assaini (transmis au poste), `chemin` le fichier réel sur le bastion (nom temporaire unique,
// jamais un nom choisi par l'utilisateur), `taille` les octets exacts et `sha` leur SHA-256.
type fichierStocke struct {
	chemin string
	nom    string
	taille int64
	sha    string
}

// depot est la zone de dépôt dédiée du transfert de fichiers (modèle courtier), côté passerelle,
// dans un dossier 0700 qu'elle seule lit. `capFichier` borne un fichier, `quota` borne le dépôt
// entier. capFichier <= 0 signifie transfert désactivé. Les transferts sont sérialisés par `mu`
// pour que le contrôle du quota reste juste : acceptable ici (transferts d'admin peu fréquents).
type depot struct {
	racine     string
	capFichier int64
	quota      int64
	mu         sync.Mutex
}

// usage somme la taille des fichiers présents dans le dépôt.
func (d *depot) usage() (int64, error) {
	entrees, err := os.ReadDir(d.racine)
	if err != nil {
		return 0, err
	}
	var total int64
	for _, e := range entrees {
		info, err := e.Info()
		if err != nil {
			// Un transfert concurrent peut effacer son fichier (supprimer) entre ReadDir et Info :
			// l'entrée a disparu, elle ne compte simplement plus dans l'usage courant. Toute autre
			// erreur reste remontée.
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return 0, err
		}
		if !info.IsDir() {
			total += info.Size()
		}
	}
	return total, nil
}

// recevoir écrit le flux r dans le dépôt sous un nom temporaire unique, en imposant le plafond
// par fichier ET le quota du dépôt, et calcule la taille et le SHA-256 exacts. En cas d'erreur
// (nom refusé, plafond ou quota dépassé, écriture), aucun fichier n'est laissé derrière.
func (d *depot) recevoir(nom string, r io.Reader) (*fichierStocke, error) {
	sr, err := nomSur(nom)
	if err != nil {
		return nil, err
	}
	if d.capFichier <= 0 {
		return nil, errors.New("transfert de fichiers désactivé")
	}

	d.mu.Lock()
	defer d.mu.Unlock()

	u, err := d.usage()
	if err != nil {
		return nil, err
	}
	limite := d.capFichier
	if reste := d.quota - u; reste < limite {
		limite = reste
	}
	if limite <= 0 {
		return nil, errQuotaDepot
	}

	f, err := os.CreateTemp(d.racine, "ft-*")
	if err != nil {
		return nil, err
	}
	chemin := f.Name()
	h := sha256.New()
	// LimitReader à limite+1 : si l'on peut lire plus que `limite`, le fichier dépasse.
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(r, limite+1))
	cerr := f.Close()
	if err != nil {
		os.Remove(chemin)
		return nil, err
	}
	if cerr != nil {
		os.Remove(chemin)
		return nil, cerr
	}
	if n > limite {
		os.Remove(chemin)
		if n > d.capFichier {
			return nil, errFichierTropGrand
		}
		return nil, errQuotaDepot
	}
	return &fichierStocke{chemin: chemin, nom: sr, taille: n, sha: hex.EncodeToString(h.Sum(nil))}, nil
}

// recevoirDepuis dépose dans la zone un fichier reçu DEPUIS une source (le poste). Il crée un
// fichier temporaire unique dans le dossier 0700, calcule le plafond autorisé (plafond par fichier
// ET quota du dépôt), puis appelle `lire` qui doit écrire le contenu dans le writer fourni sans
// dépasser `borne` et renvoyer le nombre d'octets. La taille et le SHA-256 exacts sont calculés au
// vol. En cas d'erreur (nom refusé, quota, échec de lecture), aucun fichier n'est laissé derrière.
func (d *depot) recevoirDepuis(nom string, lire func(w io.Writer, borne int64) (int64, error)) (*fichierStocke, error) {
	sr, err := nomSur(nom)
	if err != nil {
		return nil, err
	}
	if d.capFichier <= 0 {
		return nil, errors.New("transfert de fichiers désactivé")
	}

	d.mu.Lock()
	defer d.mu.Unlock()

	u, err := d.usage()
	if err != nil {
		return nil, err
	}
	limite := d.capFichier
	if reste := d.quota - u; reste < limite {
		limite = reste
	}
	if limite <= 0 {
		return nil, errQuotaDepot
	}

	f, err := os.CreateTemp(d.racine, "ft-*")
	if err != nil {
		return nil, err
	}
	chemin := f.Name()
	h := sha256.New()
	n, err := lire(io.MultiWriter(f, h), limite)
	cerr := f.Close()
	if err != nil {
		os.Remove(chemin)
		return nil, err
	}
	if cerr != nil {
		os.Remove(chemin)
		return nil, cerr
	}
	return &fichierStocke{chemin: chemin, nom: sr, taille: n, sha: hex.EncodeToString(h.Sum(nil))}, nil
}

// supprimer efface un fichier déposé (à la fin du transfert ou en cas d'échec). Au mieux.
func (d *depot) supprimer(f *fichierStocke) {
	if f == nil || f.chemin == "" {
		return
	}
	os.Remove(f.chemin)
}
