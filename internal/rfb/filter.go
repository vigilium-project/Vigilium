package rfb

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"

	"github.com/vigilium-project/vigilium/internal/access"
)

const maxClip = 1 << 20
const maxChat = 4096    // rfbTextMaxSize d'UltraVNC
const maxFile = 1 << 20 // plafond par message d'un transfert de fichiers

// Encodages transmis à la cible. Les pseudo-encodages qui activent des messages
// non filtrés ici (extinction XVP, boutons étendus…) sont retirés.
var encodings = map[int32]bool{
	0: true, 1: true, 2: true, 5: true, 6: true, 7: true, 16: true, 21: true, -260: true, // image
	-223: true, -224: true, -239: true, -258: true, -261: true, -307: true, -308: true,
	-312: true, -313: true, 0x574d5664: true,
}

const extClipboard = int32(-1063131698) // 0xC0A1E5CE

func encodingOK(e int32, f access.Features) bool {
	return encodings[e] || (e >= -32 && e <= -23) || (e >= -256 && e <= -247) || (e == extClipboard && f.Has(access.Clipboard))
}

// Filter lit les messages du navigateur et ne transmet que ce que l'autorisation permet.
// Un message inconnu termine la session : on ne transmet jamais ce qu'on ne sait pas lire.
// onChat, s'il n'est pas nil, reçoit le texte de chaque message de chat transmis
// au poste, pour le journal d'audit. Il n'est pas appelé pour les messages de
// contrôle ni pour un chat vide.
func Filter(src io.Reader, dst io.Writer, f access.Features, active func(), onChat func(string)) error {
	r := bufio.NewReaderSize(src, 4096)
	var ctrl, alt [2]bool // gauche, droite
	for {
		t, err := r.ReadByte()
		if err != nil {
			return err
		}
		msg := []byte{t}
		more := func(n int) error {
			p := len(msg)
			msg = append(msg, make([]byte, n)...)
			_, err := io.ReadFull(r, msg[p:])
			return err
		}
		send := true
		switch t {
		case 0: // SetPixelFormat
			err = more(19)
		case 2: // SetEncodings
			if err = more(3); err != nil {
				return err
			}
			n := int(binary.BigEndian.Uint16(msg[2:]))
			if n > 128 {
				return fmt.Errorf("trop d'encodages (%d)", n)
			}
			if err = more(4 * n); err != nil {
				return err
			}
			out := []byte{2, 0, 0, 0}
			for i := 4; i < len(msg); i += 4 {
				if encodingOK(int32(binary.BigEndian.Uint32(msg[i:])), f) {
					out = append(out, msg[i:i+4]...)
				}
			}
			binary.BigEndian.PutUint16(out[2:], uint16((len(out)-4)/4)) //#nosec G115 -- nombre d encodages borne a 128
			msg = out
		case 3, 150: // demande d'image, mises à jour continues
			err = more(9)
		case 4: // clavier
			if err = more(7); err == nil {
				send = keyOK(msg[1] != 0, binary.BigEndian.Uint32(msg[4:]), f, &ctrl, &alt)
				active()
			}
		case 255: // clavier étendu QEMU
			if err = more(11); err == nil {
				if msg[1] != 0 {
					return fmt.Errorf("message QEMU %d interdit", msg[1])
				}
				send = keyOK(binary.BigEndian.Uint16(msg[2:]) != 0, binary.BigEndian.Uint32(msg[4:]), f, &ctrl, &alt) &&
					scancodeOK(binary.BigEndian.Uint32(msg[8:]), f, ctrl, alt)
				active()
			}
		case 5: // souris
			err = more(5)
			send = f.Has(access.Input)
			active()
		case 6: // presse-papiers
			if err = more(7); err != nil {
				return err
			}
			n := int64(int32(binary.BigEndian.Uint32(msg[4:])))
			if n < 0 {
				n = -n
			}
			if n > maxClip {
				return fmt.Errorf("presse-papiers trop volumineux")
			}
			err = more(int(n))
			send = f.Has(access.Clipboard)
		case 9: // SetServerInput (UltraVNC) : bloque/débloque le clavier et la souris locaux du poste
			err = more(3)
			send = f.Has(access.BlockInput)
			active()
		case 254: // SetMonitor (UltraVNC) : choix de l'écran affiché
			err = more(3)
			send = f.Has(access.Screen)
			active()
		case 11: // TextChat (UltraVNC) : chat texte avec l'utilisateur du poste
			if err = more(7); err != nil {
				return err
			}
			var text string
			// length >= 0 : message texte ; valeur négative = contrôle (Open/Close/Finished), sans texte.
			if n := int32(binary.BigEndian.Uint32(msg[4:])); n >= 0 {
				if int64(n) > maxChat {
					return fmt.Errorf("message de chat trop long")
				}
				if err = more(int(n)); err != nil {
					return err
				}
				// Chat classique : un octet = un point de code Latin-1, inverse de
				// l'encodage d'envoi du navigateur, pour un journal lisible.
				runes := make([]rune, n)
				for i, b := range msg[8 : 8+int(n)] {
					runes[i] = rune(b)
				}
				text = string(runes)
			}
			send = f.Has(access.Chat)
			active()
			if send && onChat != nil && text != "" {
				onChat(text)
			}
		case 7: // FileTransfer (UltraVNC) : transfert de fichiers avec le poste
			if err = more(11); err != nil { // compléter l'en-tête de 12 octets
				return err
			}
			n := binary.BigEndian.Uint32(msg[8:12]) // longueur des données qui suivent
			if int64(n) > maxFile {
				return fmt.Errorf("transfert de fichiers trop volumineux")
			}
			if err = more(int(n)); err != nil {
				return err
			}
			// Modèle courtier (Solution A) : le navigateur ne pilote jamais le transfert ;
			// c'est la passerelle qui parle au poste sur une connexion dédiée. Tout message
			// de transfert venant du navigateur est donc écarté. On lit quand même ses octets,
			// pour ne pas désynchroniser le flux ni laisser saturer la mémoire (plafond).
			send = false
		case 248: // Fence
			if err = more(8); err != nil {
				return err
			}
			if msg[8] > 64 {
				return fmt.Errorf("fence trop long")
			}
			err = more(int(msg[8]))
		default:
			return fmt.Errorf("message VNC %d interdit", t)
		}
		if err != nil {
			return err
		}
		if send {
			if _, err := dst.Write(msg); err != nil {
				return err
			}
		}
	}
}

func keyOK(down bool, sym uint32, f access.Features, ctrl, alt *[2]bool) bool {
	switch sym {
	case 0xFFE3, 0xFFE4:
		ctrl[sym-0xFFE3] = down
	case 0xFFE9, 0xFFEA:
		alt[sym-0xFFE9] = down
	case 0xFE03: // AltGr vaut Ctrl+Alt sous Windows
		alt[1] = down
		ctrl[1] = down
	case 0xFFFF, 0xFF9F: // Suppr
		if down && (ctrl[0] || ctrl[1]) && (alt[0] || alt[1]) {
			return f.Has(access.Input | access.CtrlAltDel)
		}
	}
	return f.Has(access.Input)
}

// scancodeOK évite de contourner keyOK en mettant un autre symbole sur la touche Suppr.
func scancodeOK(code uint32, f access.Features, ctrl, alt [2]bool) bool {
	c := code & 0x7F
	if c == 0x53 && (ctrl[0] || ctrl[1]) && (alt[0] || alt[1]) {
		return f.Has(access.CtrlAltDel)
	}
	return true
}
