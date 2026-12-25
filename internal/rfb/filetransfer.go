package rfb

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// Constructeurs et pilote des messages de transfert de fichiers UltraVNC (RFB type 7), côté
// « client », c'est-à-dire ceux que la PASSERELLE envoie au poste sur sa connexion dédiée (modèle
// courtier : le navigateur ne parle jamais ce sous-protocole). Formats vérifiés dans la source
// UltraVNC (rfb/rfbproto.h pour la structure, vncviewer/FileTransfer.cpp pour la séquence côté
// client, winvnc/winvnc/vncclient.cpp pour les réponses du serveur).
//
// En-tête rfbFileTransferMsg, 12 octets, en gros-boutien (ordre réseau RFB) :
//   type(1)=7 · contentType(1) · contentParam(2) · size(4) · length(4) · puis data[length].

const ftType = 7 // type de message RFB « FileTransfer »

// Sous-commandes (contentType). Source : rfb/rfbproto.h.
const (
	ftDirContentRequest = 1  // demande le contenu d'un dossier du poste
	ftFileRequest       = 3  // demande le téléchargement d'un fichier du poste (-> le serveur répond)
	ftFileHeader        = 4  // en-tête de fichier (réponse d'un téléchargement)
	ftFilePacket        = 5  // un bloc de fichier
	ftEndOfFile         = 6  // fin de transfert
	ftAbort             = 7  // abandon du transfert
	ftFileOffer         = 8  // offre d'envoi d'un fichier vers le poste
	ftFileAccept        = 9  // le serveur accepte/refuse l'offre (size=0xFFFFFFFF -> refus)
	ftCommand           = 10 // suppression/création/renommage : jamais émis par la passerelle
	ftFileChecksums     = 12 // sommes de contrôle du fichier destination (si déjà présent), avant l'accord
)

// ftPacketRaw vaut 0 dans le champ size d'un FilePacket : bloc NON compressé. La passerelle
// n'émet que des blocs non compressés, pour un flux simple et une empreinte directe.
const ftPacketRaw = 0

// ftChunk est la taille des blocs d'envoi. Dans la plage acceptée par le serveur (4096..1048576).
const ftChunk = 32 * 1024

// ftAcceptErreur est la valeur du champ size d'un FileAcceptHeader qui signale un refus/erreur.
const ftAcceptErreur = 0xFFFFFFFF

// maxFTReponse borne les données d'une réponse de transfert (nom de destination, sommes de
// contrôle) qu'on accepte de lire, par prudence contre un poste qui annoncerait une taille absurde.
const maxFTReponse = 1 << 20

// maxBlocFT borne la charge d'un bloc de téléchargement lue sur le réseau (avant décompression).
const maxBlocFT = 4 << 20

// ErrTransfertRefuse indique que le poste a refusé l'offre (transfert désactivé, accès refusé,
// chemin invalide ou abandon).
var ErrTransfertRefuse = errors.New("le poste a refusé le transfert de fichier")

// ftHeader écrit l'en-tête de 12 octets d'un message de transfert.
func ftHeader(contentType byte, contentParam uint16, size, length uint32) []byte {
	h := make([]byte, 12)
	h[0] = ftType
	h[1] = contentType
	binary.BigEndian.PutUint16(h[2:], contentParam)
	binary.BigEndian.PutUint32(h[4:], size)
	binary.BigEndian.PutUint32(h[8:], length)
	return h
}

// ftOffer construit l'offre d'envoi d'un fichier vers le poste (contentType 8).
// La taille basse va dans le champ size, le nom dans data[length], puis la taille haute (sizeH)
// est ajoutée APRÈS le nom, hors du champ length (protocole moderne, FileTransfer.cpp:3710-3713).
func ftOffer(name string, fileSize uint64) []byte {
	b := ftHeader(ftFileOffer, 0, uint32(fileSize), uint32(len(name)))
	b = append(b, name...)
	return binary.BigEndian.AppendUint32(b, uint32(fileSize>>32)) // sizeH
}

// ftFilePacketMsg construit un bloc de fichier non compressé (contentType 5, size 0).
func ftFilePacketMsg(data []byte) []byte {
	return append(ftHeader(ftFilePacket, 0, ftPacketRaw, uint32(len(data))), data...)
}

// ftEndOfFileMsg construit la fin de transfert (contentType 6, en-tête seul).
func ftEndOfFileMsg() []byte {
	return ftHeader(ftEndOfFile, 0, 0, 0)
}

// ftRequestMsg construit la demande de téléchargement d'un fichier du poste (contentType 3).
// Le champ size à 0 demande des blocs non compressés, pour une reconstruction simple.
func ftRequestMsg(name string) []byte {
	return append(ftHeader(ftFileRequest, 0, 0, uint32(len(name))), name...)
}

// jeter lit et jette n octets.
func jeter(r io.Reader, n uint32) error {
	_, err := io.CopyN(io.Discard, r, int64(n))
	return err
}

// lireMessageFT lit le prochain message serveur->client et renvoie, dès qu'il s'agit d'un message
// de transfert (type 7), son contentType, son size et son length (les data[length] restent à lire
// par l'appelant). Les messages serveur standard non sollicités sont consommés sans bruit pour ne
// pas désynchroniser le flux : Bell (2, sans charge), ServerCutText (3), SetColourMapEntries (1).
// FramebufferUpdate (0) ne doit pas survenir (la passerelle ne demande jamais d'image) et un autre
// type est une erreur de protocole.
func lireMessageFT(r io.Reader) (contentType byte, size, length uint32, err error) {
	for {
		var t [1]byte
		if _, err = io.ReadFull(r, t[:]); err != nil {
			return
		}
		switch t[0] {
		case ftType: // message de transfert
			var h [11]byte
			if _, err = io.ReadFull(r, h[:]); err != nil {
				return
			}
			return h[0], binary.BigEndian.Uint32(h[3:7]), binary.BigEndian.Uint32(h[7:11]), nil
		case 2: // Bell, sans charge
		case 3: // ServerCutText : 3 octets de bourrage, 4 de longueur, puis le texte
			var p [7]byte
			if _, err = io.ReadFull(r, p[:]); err != nil {
				return
			}
			if err = jeter(r, binary.BigEndian.Uint32(p[3:7])); err != nil {
				return
			}
		case 1: // SetColourMapEntries : bourrage(1) + first(2) + nombre(2) + nombre*6 octets
			var p [5]byte
			if _, err = io.ReadFull(r, p[:]); err != nil {
				return
			}
			if err = jeter(r, uint32(binary.BigEndian.Uint16(p[3:5]))*6); err != nil {
				return
			}
		default:
			err = fmt.Errorf("message serveur inattendu pendant un transfert : type %d", t[0])
			return
		}
	}
}

// EnvoyerFichier pousse un fichier vers le poste sur une connexion RFB déjà établie (après
// rfb.Connect, modèle courtier, connexion dédiée au transfert). Séquence vérifiée dans la source
// UltraVNC : offre -> (sommes de contrôle éventuelles) -> accord -> blocs -> fin. En cas de refus
// du poste, renvoie ErrTransfertRefuse. Les octets envoyés sont ceux de data, non compressés.
func EnvoyerFichier(rw io.ReadWriter, nom string, taille uint64, data io.Reader) error {
	if _, err := rw.Write(ftOffer(nom, taille)); err != nil {
		return err
	}
	// Attendre l'accord, en consommant d'éventuelles sommes de contrôle du fichier destination.
	for {
		ct, size, length, err := lireMessageFT(rw)
		if err != nil {
			return err
		}
		switch ct {
		case ftFileChecksums:
			if length > maxFTReponse {
				return fmt.Errorf("sommes de contrôle trop grandes : %d", length)
			}
			if err := jeter(rw, length); err != nil {
				return err
			}
		case ftFileAccept:
			if length > maxFTReponse {
				return fmt.Errorf("nom de destination trop grand : %d", length)
			}
			if err := jeter(rw, length); err != nil { // consomme le nom de destination
				return err
			}
			if size == ftAcceptErreur {
				return ErrTransfertRefuse
			}
			return envoyerBlocs(rw, data)
		case ftAbort:
			return ErrTransfertRefuse
		default:
			return fmt.Errorf("réponse de transfert inattendue : contentType %d", ct)
		}
	}
}

// envoyerBlocs émet le contenu de data en blocs non compressés, puis la fin de transfert.
func envoyerBlocs(w io.Writer, data io.Reader) error {
	buf := make([]byte, ftChunk)
	for {
		n, err := data.Read(buf)
		if n > 0 {
			if _, werr := w.Write(ftFilePacketMsg(buf[:n])); werr != nil {
				return werr
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
	}
	_, err := w.Write(ftEndOfFileMsg())
	return err
}

// RecevoirFichier télécharge un fichier du poste sur une connexion RFB déjà établie (modèle
// courtier). Il demande le fichier, lit l'en-tête (nom + sizeH), puis les blocs jusqu'à la fin :
// un bloc marqué size==1 est compressé zlib (décompressé ici), size==0 est brut. Les octets
// reconstruits sont écrits dans w ; la taille totale est renvoyée. max borne la taille (après
// décompression) pour parer une bombe de décompression ; au-delà, erreur. Un refus du poste
// (fichier introuvable/verrouillé, abandon) rend ErrTransfertRefuse.
func RecevoirFichier(rw io.ReadWriter, nom string, w io.Writer, max int64) (int64, error) {
	if _, err := rw.Write(ftRequestMsg(nom)); err != nil {
		return 0, err
	}
	ct, size, length, err := lireMessageFT(rw)
	if err != nil {
		return 0, err
	}
	if ct == ftAbort {
		return 0, ErrTransfertRefuse
	}
	if ct != ftFileHeader {
		return 0, fmt.Errorf("réponse de téléchargement inattendue : contentType %d", ct)
	}
	if length > maxFTReponse {
		return 0, fmt.Errorf("nom de fichier trop grand : %d", length)
	}
	if err := jeter(rw, length); err != nil { // nom distant du fichier
		return 0, err
	}
	var hb [4]byte
	if _, err := io.ReadFull(rw, hb[:]); err != nil { // sizeH (protocole moderne)
		return 0, err
	}
	if size == ftAcceptErreur && binary.BigEndian.Uint32(hb[:]) == ftAcceptErreur {
		return 0, ErrTransfertRefuse
	}

	var total int64
	for {
		ct, flag, plen, err := lireMessageFT(rw)
		if err != nil {
			return total, err
		}
		switch ct {
		case ftFilePacket:
			if plen > maxBlocFT {
				return total, fmt.Errorf("bloc de transfert trop grand : %d", plen)
			}
			if flag == 2 {
				return total, errors.New("bloc delta inattendu sur un téléchargement neuf")
			}
			buf := make([]byte, plen)
			if _, err := io.ReadFull(rw, buf); err != nil {
				return total, err
			}
			var sortie []byte
			if flag == 1 { // bloc compressé zlib
				zr, err := zlib.NewReader(bytes.NewReader(buf))
				if err != nil {
					return total, err
				}
				// Plafond de décompression : au plus ce qui reste sous `max`, +1 pour détecter le dépassement.
				sortie, err = io.ReadAll(io.LimitReader(zr, max-total+1))
				zr.Close()
				if err != nil {
					return total, err
				}
			} else { // bloc brut (flag 0)
				sortie = buf
			}
			total += int64(len(sortie))
			if total > max {
				return total, errors.New("fichier au-delà du plafond")
			}
			if _, err := w.Write(sortie); err != nil {
				return total, err
			}
		case ftEndOfFile:
			return total, nil
		case ftAbort:
			return total, ErrTransfertRefuse
		default:
			return total, fmt.Errorf("message de transfert inattendu : contentType %d", ct)
		}
	}
}
