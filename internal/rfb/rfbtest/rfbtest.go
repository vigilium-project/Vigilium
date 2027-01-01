// Package rfbtest simule, pour les tests seulement, la partie « transfert de fichiers » d'un poste
// UltraVNC. Il est écrit d'après LibVNCServer et reproduit ce qui a déjà piégé la passerelle : seul un
// chemin absolu est accepté, le nom d'une offre est coupé à sa dernière virgule, et un fichier demandé ne
// part qu'après le feu vert du client.
package rfbtest

import (
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf16"
)

// Poste sert le dossier Racine comme le lecteur C: d'un poste Windows.
type Poste struct {
	Racine   string
	Interdit bool   // transfert désactivé dans les réglages du poste
	Ansi     bool   // ancien poste : noms en ANSI
	Lent     func() // appelé avant chaque bloc envoyé, s'il est posé
}

const erreur = 0xFFFFFFFF

func message(ct byte, param uint16, size uint32, data []byte) []byte {
	b := []byte{7, ct}
	b = binary.LittleEndian.AppendUint16(b, param)
	b = binary.BigEndian.AppendUint32(b, size)
	b = binary.BigEndian.AppendUint32(b, uint32(len(data))) //#nosec G115 -- longueur d un message de test borne
	return append(b, data...)
}

// local traduit « C:\a\b » en chemin réel. Tout autre chemin est refusé, comme le fait UltraVNC.
func (p Poste) local(s string) (string, bool) {
	r, ok := strings.CutPrefix(s, `C:\`)
	if !ok || strings.Contains(r, "..") {
		return "", false
	}
	return filepath.Join(p.Racine, filepath.FromSlash(strings.ReplaceAll(r, `\`, "/"))), true
}

// Servir répond aux demandes de transfert jusqu'à la fermeture de la connexion.
func (p Poste) Servir(c io.ReadWriter) {
	permis := false
	var recu *os.File
	defer func() {
		if recu != nil {
			recu.Close()
		}
	}()
	for {
		var h [12]byte
		if _, err := io.ReadFull(c, h[:]); err != nil || h[0] != 7 {
			return
		}
		param := binary.LittleEndian.Uint16(h[2:])
		size := binary.BigEndian.Uint32(h[4:])
		var data []byte
		if ct := h[1]; ct == 1 || ct == 3 || ct == 5 || ct == 8 || ct == 10 {
			data = make([]byte, binary.BigEndian.Uint32(h[8:]))
			if _, err := io.ReadFull(c, data); err != nil {
				return
			}
		}
		if h[1] != 7 && !permis {
			return
		}
		switch h[1] {
		case 7: // demande de permission
			if p.Interdit {
				c.Write(message(14, 3, erreur, nil))
				continue
			}
			permis = true
			c.Write(message(14, 3, 1, nil))
		case 1:
			if param&0x7FFF == 2 {
				c.Write(message(2, 3, 0, []byte("C:l\x00\x00")))
				continue
			}
			p.dossier(c, string(data), param&0x8000 != 0 && !p.Ansi)
		case 3:
			chemin, ok := p.local(string(data))
			var contenu []byte
			err := os.ErrNotExist
			if ok {
				contenu, err = os.ReadFile(chemin)
			}
			if err != nil {
				c.Write(append(message(4, 0, erreur, data), 0xFF, 0xFF, 0xFF, 0xFF))
				continue
			}
			c.Write(append(message(4, 0, uint32(len(contenu)), append(data, ",12/31/2026 10:00"...)), 0, 0, 0, 0)) //#nosec G115 -- longueur d un contenu de test borne
			if _, err := io.ReadFull(c, h[:]); err != nil || h[1] != 4 {                                           // feu vert du client
				return
			}
			if binary.BigEndian.Uint32(h[4:]) == erreur {
				continue
			}
			for len(contenu) > 0 {
				if p.Lent != nil {
					p.Lent()
				}
				n := min(len(contenu), 32768)
				if _, err := c.Write(message(5, 0, 0, contenu[:n])); err != nil {
					return
				}
				contenu = contenu[n:]
			}
			c.Write(message(6, 0, 0, nil))
		case 8:
			var haut [4]byte
			if _, err := io.ReadFull(c, haut[:]); err != nil {
				return
			}
			nom := string(data)
			if i := strings.LastIndexByte(nom, ','); i >= 0 {
				nom = nom[:i]
			}
			recu = nil
			if chemin, ok := p.local(nom); ok {
				recu, _ = os.Create(chemin)
			}
			if recu == nil {
				c.Write(message(9, 0, erreur, []byte(nom)))
				continue
			}
			c.Write(message(9, 0, 0, []byte(nom)))
		case 5:
			if recu != nil && size == 0 {
				recu.Write(data)
			}
		case 6:
			if recu != nil {
				recu.Close()
				recu = nil
			}
		case 10:
			res := uint32(erreur)
			if chemin, ok := p.local(string(data)); ok && param == 1 && os.Mkdir(chemin, 0o755) == nil {
				res = 0
			}
			c.Write(message(11, 4, res, data))
		}
	}
}

func (p Poste) dossier(c io.Writer, nom string, large bool) {
	chemin, ok := p.local(nom)
	entrees, err := os.ReadDir(chemin)
	if !ok || err != nil {
		c.Write(message(2, 1, 0, nil))
		return
	}
	c.Write(message(2, 1, 0, []byte(nom)))
	for _, e := range entrees {
		info, err := e.Info()
		if err != nil {
			continue
		}
		b := make([]byte, 44)
		attributs := uint32(0x80)
		if info.IsDir() {
			attributs = 0x10
		}
		if info.Mode()&os.ModeSymlink != 0 {
			attributs = 0x410
		}
		binary.LittleEndian.PutUint32(b, attributs)
		ft := uint64(info.ModTime().Unix())*10000000 + 116444736000000000 //#nosec G115 -- horodatage de test
		binary.LittleEndian.PutUint32(b[20:], uint32(ft))                 //#nosec G115 -- horodatage de test, octets bas
		binary.LittleEndian.PutUint32(b[24:], uint32(ft>>32))
		binary.LittleEndian.PutUint32(b[32:], uint32(info.Size())) //#nosec G115 -- taille de fichier de test
		param := uint16(1)
		if large {
			param |= 0x8000
			for _, u := range utf16.Encode([]rune(e.Name())) {
				b = binary.LittleEndian.AppendUint16(b, u)
			}
		} else {
			b = append(b, e.Name()...)
		}
		c.Write(message(2, param, 0, b))
	}
	c.Write(message(2, 0, 0, nil))
}
