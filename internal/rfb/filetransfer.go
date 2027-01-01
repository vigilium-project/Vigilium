package rfb

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"
)

// Constructeurs et pilote des messages de transfert de fichiers UltraVNC (RFB type 7), côté
// « client », c'est-à-dire ceux que la PASSERELLE envoie au poste sur sa connexion dédiée (modèle
// courtier : le navigateur ne parle jamais ce sous-protocole). Formats vérifiés dans la source
// UltraVNC (rfb/rfbproto.h pour la structure, vncviewer/FileTransfer.cpp pour la séquence côté
// client, winvnc/winvnc/vncclient.cpp pour les réponses du serveur).
//
// En-tête rfbFileTransferMsg, 12 octets :
//   type(1)=7 · contentType(1) · contentParam(2) · size(4) · length(4) · puis data[length].
// size et length sont en gros-boutien (ordre réseau RFB) ; contentParam, jamais retourné par UltraVNC,
// voyage en PETIT-boutien. Séquence recoupée avec LibVNCServer (libvncserver/rfbserver.c), qui joue le
// même protocole côté serveur, et essayée contre x11vnc (TestTransfertX11vnc).

const ftType = 7 // type de message RFB « FileTransfer »

// Sous-commandes (contentType). Source : rfb/rfbproto.h.
const (
	ftDirContentRequest = 1  // demande le contenu d'un dossier du poste, ou la liste des lecteurs
	ftDirPacket         = 2  // une entrée de dossier, ou la liste des lecteurs
	ftFileRequest       = 3  // demande le téléchargement d'un fichier du poste (-> le serveur répond)
	ftFileHeader        = 4  // en-tête de fichier (réponse d'un téléchargement), puis feu vert du client
	ftFilePacket        = 5  // un bloc de fichier
	ftEndOfFile         = 6  // fin de transfert
	ftAbort             = 7  // abandon du transfert ; hors transfert, demande de permission du client
	ftFileOffer         = 8  // offre d'envoi d'un fichier vers le poste
	ftFileAccept        = 9  // le serveur accepte/refuse l'offre (size=0xFFFFFFFF -> refus)
	ftCommand           = 10 // création de dossier ; la passerelle n'émet jamais ni suppression ni renommage
	ftCommandReturn     = 11 // résultat d'une commande
	ftFileChecksums     = 12 // sommes de contrôle du fichier destination (si déjà présent), avant l'accord
	ftAccess            = 14 // réponse à la demande de permission
	ftSessionStart      = 15 // début de séance (serveurs de version 3 et plus)
)

// Paramètres (contentParam). Le bit fort demande, ou signale, des noms en UTF-16.
const (
	ftParamDossier     = 1  // demande : contenu d'un dossier ; réponse : entrée de dossier
	ftParamLecteurs    = 2  // demande : liste des lecteurs
	ftReponseLecteurs  = 3  // réponse : liste des lecteurs
	ftReponseInterdit  = 18 // réponse : dossier inaccessible
	ftParamCreer       = 1  // commande : créer un dossier
	ftParamUnicode     = 0x8000
	ftVersion          = 3 // version du protocole annoncée par le client
	attributDossier    = 0x10
	attributLien       = 0x400 // point d'analyse : jonction ou lien symbolique
	tailleEntree       = 44    // WIN32_FIND_DATA jusqu'au nom de fichier
	maxDonneesEntree   = 4096
	maxDonneesLecteurs = 1024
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

// Refus du poste, distingués pour que la personne sache quoi faire.
var (
	// ErrTransfertRefuse : le poste a refusé ce fichier ou ce dossier (droits, chemin, abandon).
	ErrTransfertRefuse = errors.New("le poste a refusé le transfert de fichier")
	// ErrTransfertInterdit : le transfert de fichiers est désactivé dans UltraVNC sur le poste.
	ErrTransfertInterdit = errors.New("le poste interdit le transfert de fichiers (réglage d'UltraVNC)")
	// ErrDossierIllisible : dossier absent ou inaccessible sur le poste.
	ErrDossierIllisible = errors.New("dossier absent ou inaccessible sur le poste")
	// ErrDossierTropGrand : plus d'entrées que la passerelle n'accepte d'en garder.
	ErrDossierTropGrand = errors.New("dossier trop grand pour être affiché")
	// ErrPlafond : le fichier dépasse la taille maximale.
	ErrPlafond = errors.New("fichier au-delà du plafond")
)

// ftHeader écrit l'en-tête de 12 octets d'un message de transfert.
func ftHeader(contentType byte, contentParam uint16, size, length uint32) []byte {
	h := make([]byte, 12)
	h[0] = ftType
	h[1] = contentType
	binary.LittleEndian.PutUint16(h[2:], contentParam)
	binary.BigEndian.PutUint32(h[4:], size)
	binary.BigEndian.PutUint32(h[8:], length)
	return h
}

// ftOffer construit l'offre d'envoi d'un fichier vers le poste (contentType 8). Le champ nom porte le
// chemin PUIS « ,MM/JJ/AAAA HH:MM » : le serveur coupe à la dernière virgule, donc un nom qui en contient
// une serait tronqué sans cette date. La taille basse va dans size, la taille haute (sizeH) suit le nom,
// hors du champ length.
func ftOffer(chemin []byte, fileSize uint64, date time.Time) []byte {
	nom := append(append([]byte{}, chemin...), date.Format(",01/02/2006 15:04")...)
	b := ftHeader(ftFileOffer, 0, uint32(fileSize), uint32(len(nom))) //#nosec G115 -- longueur du nom bornee et taille scindee bas/haut a dessein par le protocole FT
	b = append(b, nom...)
	return binary.BigEndian.AppendUint32(b, uint32(fileSize>>32))
}

// ftFilePacketMsg construit un bloc de fichier non compressé (contentType 5, size 0).
func ftFilePacketMsg(data []byte) []byte {
	return append(ftHeader(ftFilePacket, 0, ftPacketRaw, uint32(len(data))), data...) //#nosec G115 -- longueur d un bloc de fichier en memoire borne
}

// ftEndOfFileMsg construit la fin de transfert (contentType 6, en-tête seul).
func ftEndOfFileMsg() []byte {
	return ftHeader(ftEndOfFile, 0, 0, 0)
}

// ftRequestMsg construit la demande de téléchargement d'un fichier du poste (contentType 3).
// Le champ size à 0 demande des blocs non compressés, pour une reconstruction simple.
func ftRequestMsg(name []byte) []byte {
	return append(ftHeader(ftFileRequest, 0, 0, uint32(len(name))), name...) //#nosec G115 -- longueur d un nom de fichier en memoire borne
}

// jeter lit et jette n octets.
func jeter(r io.Reader, n uint32) error {
	_, err := io.CopyN(io.Discard, r, int64(n))
	return err
}

// lireMessageFT lit le prochain message serveur->client et renvoie, dès qu'il s'agit d'un message
// de transfert (type 7), son contentType, son contentParam, son size et son length (les data[length] restent à lire
// par l'appelant). Les messages serveur standard non sollicités sont consommés sans bruit pour ne
// pas désynchroniser le flux : Bell (2, sans charge), ServerCutText (3), SetColourMapEntries (1).
// FramebufferUpdate (0) ne doit pas survenir (la passerelle ne demande jamais d'image) et un autre
// type est une erreur de protocole.
func lireMessageFT(r io.Reader) (contentType byte, param uint16, size, length uint32, err error) {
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
			return h[0], binary.LittleEndian.Uint16(h[1:3]), binary.BigEndian.Uint32(h[3:7]), binary.BigEndian.Uint32(h[7:11]), nil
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

// Transfert est une séance de transfert sur une connexion RFB dédiée, déjà authentifiée. Une seule
// opération à la fois : l'appelant sérialise.
type Transfert struct {
	rw   io.ReadWriter
	ansi bool // le poste répond en noms ANSI : lui parler de même
}

// OuvrirTransfert demande la permission de transférer, comme le fait le client UltraVNC, et ouvre la
// séance. ErrTransfertInterdit si le poste refuse. Un poste qui ne répond pas est coupé par le délai de la
// connexion, posé par l'appelant.
func OuvrirTransfert(rw io.ReadWriter) (*Transfert, error) {
	if _, err := rw.Write(ftHeader(ftAbort, ftVersion, 0, 0)); err != nil {
		return nil, err
	}
	ct, param, size, length, err := lireMessageFT(rw)
	if err != nil {
		return nil, err
	}
	if length > maxFTReponse {
		return nil, fmt.Errorf("réponse de permission trop grande : %d", length)
	}
	if err := jeter(rw, length); err != nil {
		return nil, err
	}
	if ct != ftAccess && ct != ftAbort {
		return nil, fmt.Errorf("réponse de permission inattendue : contentType %d", ct)
	}
	if size == ftAcceptErreur {
		return nil, ErrTransfertInterdit
	}
	if param >= ftVersion && param < 256 {
		if _, err := rw.Write(ftHeader(ftSessionStart, 0, 0, 0)); err != nil {
			return nil, err
		}
	}
	return &Transfert{rw: rw}, nil
}

// Entree est une ligne d'un dossier du poste. Lien marque une jonction ou un lien symbolique, qui peut
// mener hors du dossier affiché.
type Entree struct {
	Nom     string
	Dossier bool
	Lien    bool
	Taille  int64
	Modifie time.Time
}

// chemin encode un chemin pour le poste : UTF-8 pour un serveur Unicode, Windows-1252 pour un ancien.
func (t *Transfert) chemin(s string) ([]byte, error) {
	if !t.ansi {
		return []byte(s), nil
	}
	b := make([]byte, 0, len(s))
	for _, r := range s {
		c, ok := versCP1252(r)
		if !ok {
			return nil, fmt.Errorf("ce poste ne sait pas lire le caractère « %c »", r)
		}
		b = append(b, c)
	}
	return b, nil
}

// Lecteurs rend les lecteurs du poste, par exemple « C: » et « D: ».
func (t *Transfert) Lecteurs() ([]string, error) {
	if _, err := t.rw.Write(ftHeader(ftDirContentRequest, ftParamLecteurs, 0, 0)); err != nil {
		return nil, err
	}
	ct, param, _, length, err := lireMessageFT(t.rw)
	if err != nil {
		return nil, err
	}
	if ct != ftDirPacket || param&^ftParamUnicode != ftReponseLecteurs || length > maxDonneesLecteurs {
		return nil, fmt.Errorf("liste des lecteurs inattendue : contentType %d, paramètre %d", ct, param)
	}
	b := make([]byte, length)
	if _, err := io.ReadFull(t.rw, b); err != nil {
		return nil, err
	}
	var l []string
	for ; len(b) >= 4 && b[0] != 0; b = b[4:] {
		if c := b[0] &^ 0x20; c >= 'A' && c <= 'Z' && b[1] == ':' {
			l = append(l, string(c)+":")
		}
	}
	return l, nil
}

// Lister rend le contenu d'un dossier du poste, sans « . » ni « .. ». Au plus max entrées sont gardées ; au-delà,
// la réponse est lue jusqu'au bout, pour rester synchronisé, puis refusée.
func (t *Transfert) Lister(dossier string, max int) ([]Entree, error) {
	if !strings.HasSuffix(dossier, `\`) {
		dossier += `\`
	}
	c, err := t.chemin(dossier)
	if err != nil {
		return nil, err
	}
	if _, err := t.rw.Write(append(ftHeader(ftDirContentRequest, ftParamDossier|ftParamUnicode, 0, uint32(len(c))), c...)); err != nil { //#nosec G115 -- longueur d un chemin en memoire borne
		return nil, err
	}
	var l []Entree
	trop := false
	for n := 0; ; n++ {
		ct, param, _, length, err := lireMessageFT(t.rw)
		if err != nil {
			return nil, err
		}
		if ct != ftDirPacket {
			return nil, fmt.Errorf("réponse de dossier inattendue : contentType %d", ct)
		}
		if length > maxDonneesEntree {
			return nil, fmt.Errorf("entrée de dossier trop grande : %d", length)
		}
		b := make([]byte, length)
		if _, err := io.ReadFull(t.rw, b); err != nil {
			return nil, err
		}
		genre := param &^ ftParamUnicode
		switch {
		case genre == ftReponseInterdit, n == 0 && length == 0:
			return nil, ErrDossierIllisible
		case genre == 0: // fin de la liste
			if trop {
				return nil, ErrDossierTropGrand
			}
			return l, nil
		case n == 0: // rappel du chemin demandé
			continue
		case length <= tailleEntree:
			return nil, fmt.Errorf("entrée de dossier trop courte : %d", length)
		}
		if param&ftParamUnicode == 0 {
			t.ansi = !utf8.Valid(b[tailleEntree:]) || t.ansi
		}
		if e, ok := lireEntree(b, param&ftParamUnicode != 0); !ok {
			continue
		} else if len(l) >= max {
			trop = true
		} else {
			l = append(l, e)
		}
	}
}

// lireEntree décode un WIN32_FIND_DATA, en petit-boutien. Le nom est tronqué par le serveur à sa longueur.
// Un nom que Windows ne permet pas (séparateur, caractère de contrôle) est ignoré : le poste ne doit pas
// pouvoir faire fabriquer un chemin à la passerelle.
func lireEntree(b []byte, large bool) (Entree, bool) {
	le := binary.LittleEndian
	attributs := le.Uint32(b)
	e := Entree{Dossier: attributs&attributDossier != 0, Lien: attributs&attributLien != 0}
	if ft := uint64(le.Uint32(b[24:]))<<32 | uint64(le.Uint32(b[20:])); ft > 116444736000000000 {
		e.Modifie = time.Unix(int64((ft-116444736000000000)/10000000), 0) //#nosec G115 -- horodatage divise donc borne ; 100 ns depuis 1601
	} else if ft > 0 && ft>>32 == 0 {
		e.Modifie = time.Unix(int64(ft), 0) // LibVNCServer y met directement des secondes Unix
	}
	e.Taille = int64(uint64(le.Uint32(b[28:]))<<32 | uint64(le.Uint32(b[32:]))) //#nosec G115 -- taille reconstruite depuis l en-tete FT du poste epingle
	nom := b[tailleEntree:]
	if large {
		var u []uint16
		for ; len(nom) >= 2 && len(u) < 260; nom = nom[2:] {
			c := le.Uint16(nom)
			if c == 0 {
				break
			}
			u = append(u, c)
		}
		e.Nom = string(utf16.Decode(u))
	} else {
		if i := bytes.IndexByte(nom, 0); i >= 0 {
			nom = nom[:i]
		}
		if e.Nom = string(nom); !utf8.Valid(nom) {
			e.Nom = depuisCP1252(nom)
		}
	}
	if e.Nom == "" || e.Nom == "." || e.Nom == ".." || e.Taille < 0 || strings.ContainsAny(e.Nom, `/\:`) ||
		strings.ContainsFunc(e.Nom, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return Entree{}, false
	}
	return e, true
}

// CreerDossier crée un dossier sur le poste. ErrTransfertRefuse s'il refuse, y compris s'il existe déjà.
func (t *Transfert) CreerDossier(dossier string) error {
	c, err := t.chemin(dossier)
	if err != nil {
		return err
	}
	if _, err := t.rw.Write(append(ftHeader(ftCommand, ftParamCreer, 0, uint32(len(c))), c...)); err != nil { //#nosec G115 -- longueur d un chemin en memoire borne
		return err
	}
	ct, _, size, length, err := lireMessageFT(t.rw)
	if err != nil {
		return err
	}
	if ct != ftCommandReturn || length > maxFTReponse {
		return fmt.Errorf("réponse de création inattendue : contentType %d", ct)
	}
	if err := jeter(t.rw, length); err != nil {
		return err
	}
	if size == ftAcceptErreur {
		return ErrTransfertRefuse
	}
	return nil
}

// Envoyer pousse un fichier vers le chemin complet donné. Un fichier déjà présent est REMPLACÉ par le poste
// sans avertir : à l'appelant de regarder avant. Le protocole n'a pas d'accusé de réception final : à
// l'appelant de relire le dossier. Séquence : offre -> (sommes de contrôle éventuelles) -> accord -> blocs
// -> fin. En cas de refus, ErrTransfertRefuse. Les octets de data partent non compressés.
func (t *Transfert) Envoyer(chemin string, taille uint64, date time.Time, data io.Reader) error {
	rw := t.rw
	c, err := t.chemin(chemin)
	if err != nil {
		return err
	}
	if _, err := rw.Write(ftOffer(c, taille, date)); err != nil {
		return err
	}
	// Attendre l'accord, en consommant d'éventuelles sommes de contrôle du fichier destination.
	for {
		ct, _, size, length, err := lireMessageFT(rw)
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

// Recevoir télécharge le fichier du poste au chemin complet donné. Il demande le fichier, lit l'en-tête (nom
// et sizeH), donne son FEU VERT (sans lui, le poste n'envoie rien), puis lit les blocs jusqu'à la fin : un
// bloc marqué size==1 est compressé zlib (décompressé ici), size==0 est brut. Les octets sont écrits dans w ;
// la taille totale est renvoyée. max borne la taille (après décompression) pour parer une bombe de
// décompression ; au-delà, ErrPlafond. Un refus du poste (fichier introuvable ou verrouillé, abandon) rend
// ErrTransfertRefuse. Après toute autre erreur, la connexion est désynchronisée : la fermer.
func (t *Transfert) Recevoir(chemin string, w io.Writer, max int64) (int64, error) {
	rw := t.rw
	c, err := t.chemin(chemin)
	if err != nil {
		return 0, err
	}
	if _, err := rw.Write(ftRequestMsg(c)); err != nil {
		return 0, err
	}
	ct, _, size, length, err := lireMessageFT(rw)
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
	haut := binary.BigEndian.Uint32(hb[:])
	if size == ftAcceptErreur && haut == ftAcceptErreur {
		return 0, ErrTransfertRefuse
	}
	if annonce := uint64(haut)<<32 | uint64(size); annonce > uint64(max) { //#nosec G115 -- plafond positif configure
		if _, err := rw.Write(ftHeader(ftFileHeader, 0, ftAcceptErreur, 0)); err != nil { // renoncer proprement
			return 0, err
		}
		return 0, ErrPlafond
	}
	if _, err := rw.Write(ftHeader(ftFileHeader, 0, size, 0)); err != nil {
		return 0, err
	}

	var total int64
	for {
		ct, _, flag, plen, err := lireMessageFT(rw)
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
				return total, ErrPlafond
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

// cp1252 : caractères de Windows-1252 entre 0x80 et 0x9F ; ailleurs, la table suit Latin-1.
var cp1252 = [32]rune{'€', 0, '‚', 'ƒ', '„', '…', '†', '‡', 'ˆ', '‰', 'Š', '‹', 'Œ', 0, 'Ž', 0,
	0, '‘', '’', '“', '”', '•', '–', '—', '˜', '™', 'š', '›', 'œ', 0, 'ž', 'Ÿ'}

func depuisCP1252(b []byte) string {
	var s strings.Builder
	for _, c := range b {
		r := rune(c)
		if c >= 0x80 && c < 0xa0 {
			if r = cp1252[c-0x80]; r == 0 {
				r = utf8.RuneError
			}
		}
		s.WriteRune(r)
	}
	return s.String()
}

func versCP1252(r rune) (byte, bool) {
	if r < 0x80 || r >= 0xa0 && r <= 0xff {
		return byte(r), true //#nosec G115 -- rune bornee a 0xff juste au-dessus
	}
	for i, c := range cp1252 {
		if c == r && c != 0 {
			return byte(0x80 + i), true
		}
	}
	return 0, false
}
