// Package chemin valide les noms et les dossiers des transferts de fichiers.
//
// Le navigateur n'envoie jamais un chemin complet : seulement une suite de noms, relative au dossier
// autorisé de la cible. Chaque nom est vérifié seul, donc « .. », un chemin absolu ou un flux caché de
// Windows ne peuvent pas s'écrire. Un raccourci du poste (lien, jonction) échappe à ce contrôle : la
// passerelle le cherche sur la cible avant chaque opération.
package chemin

import (
	"errors"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"
)

const (
	VNC = "vnc" // poste Windows
	SSH = "ssh"

	// DefautVNC est le dossier autorisé d'un poste tant que l'administrateur n'en a pas réglé un autre. Celui
	// d'une cible SSH est vide : le dossier personnel du compte cible, que seul le serveur connaît.
	DefautVNC = `C:\Users`

	maxNiveaux = 32
	maxChemin  = 1024
)

// Nom assainit un nom de fichier : pas de séparateur, pas de « . » ni « .. », pas de caractère de contrôle,
// taille bornée. Les espaces de bord sont retirés.
func Nom(nom string) (string, error) {
	n := strings.TrimSpace(nom)
	if n == "" {
		return "", errors.New("nom de fichier vide")
	}
	if len(n) > 255 {
		return "", errors.New("nom de fichier trop long")
	}
	if !utf8.ValidString(n) {
		return "", errors.New("nom de fichier illisible")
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

// NomWindows ajoute à Nom ce que Windows interdit : « : » désignerait un flux caché d'un autre fichier, et
// un point ou une espace en fin de nom disparaît sur le poste, donc le contrôle porterait sur un autre nom.
func NomWindows(nom string) (string, error) {
	n, err := Nom(nom)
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

// NomCible applique la règle du type de cible (VNC ou SSH). Le nom rendu est celui reçu, à la lettre : un
// nom que l'assainissement changerait désignerait un autre fichier, il est refusé.
func NomCible(genre, nom string) (string, error) {
	f := Nom
	if genre == VNC {
		f = NomWindows
	}
	n, err := f(nom)
	if err == nil && n != nom {
		err = errors.New("nom de fichier bordé d'espaces")
	}
	return n, err
}

// Relatif découpe un chemin reçu du navigateur, relatif au dossier autorisé, en noms vérifiés un par un.
// Vide désigne le dossier autorisé lui-même.
func Relatif(genre, s string) ([]string, error) {
	if s == "" {
		return nil, nil
	}
	if len(s) > maxChemin {
		return nil, errors.New("chemin trop long")
	}
	l := strings.Split(s, "/")
	if len(l) > maxNiveaux {
		return nil, errors.New("chemin trop profond")
	}
	for _, n := range l {
		if _, err := NomCible(genre, n); err != nil {
			return nil, err
		}
	}
	return l, nil
}

// Dossier vérifie le dossier autorisé saisi par l'administrateur, et le rend sous sa forme normale. Vide
// remet le réglage d'origine.
func Dossier(genre, s string) (string, error) {
	if s = strings.TrimSpace(s); s == "" {
		return "", nil
	}
	if len(s) > maxChemin {
		return "", errors.New("dossier trop long")
	}
	if genre == SSH {
		if !strings.HasPrefix(s, "/") {
			return "", errors.New("indiquez un dossier complet, par exemple /srv/echange")
		}
		if slices.Contains(strings.Split(s, "/"), "..") {
			return "", errors.New("écrivez le dossier sans « .. »")
		}
		s = path.Clean(s)
		if s != "/" {
			if _, err := Relatif(genre, s[1:]); err != nil {
				return "", err
			}
		}
		return s, nil
	}
	if len(s) < 3 || (s[0]|0x20) < 'a' || (s[0]|0x20) > 'z' || s[1:3] != `:\` {
		return "", errors.New(`indiquez un dossier complet, par exemple C:\Echange`)
	}
	reste := strings.TrimRight(s[3:], `\`)
	if reste != "" {
		for _, n := range strings.Split(reste, `\`) {
			if _, err := NomCible(VNC, n); err != nil {
				return "", err
			}
		}
	}
	return strings.ToUpper(s[:1]) + `:\` + reste, nil
}

// Joindre pose des noms déjà vérifiés sous un dossier de la cible.
func Joindre(genre, dossier string, noms ...string) string {
	sep := "/"
	if genre == VNC {
		sep = `\`
	}
	if len(noms) == 0 {
		return dossier
	}
	return strings.TrimRight(dossier, sep) + sep + strings.Join(noms, sep)
}
