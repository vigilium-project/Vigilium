// Package rfb parle le protocole VNC des deux côtés de la passerelle.
//
// Écrit à partir de la description du protocole (RFC 6143) et de l'observation du format
// d'échange d'UltraVNC ; aucun code UltraVNC (GPL) n'est repris.
package rfb

import (
	"crypto/cipher"
	"crypto/des"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"net"
	"slices"
	"strings"
	"unicode/utf16"

	"golang.org/x/crypto/blake2b"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	secNone      = 1
	secVNC       = 2
	secUltra     = 17
	secMsLogon2  = 0x71
	secExtraInfo = 0x75
	secMsLogon3  = 0x76
	secMsLogon4  = 0x77
	resultMore   = 0xFFFFFFFF
)

type Options struct {
	Mode           string // mslogon, vnc, none
	AllowWeak      bool   // autorise MS-Logon III
	User, Password string
	Info           string // affiché par UltraVNC dans la demande d'accord

	// TLS active le chiffrement VeNCrypt quand la cible le propose : non nil, la passerelle
	// retient le type de sécurité VeNCrypt (sous-type X509) et met la connexion à niveau en TLS
	// avec cette configuration, qui porte l'épinglage du certificat de la cible. Nil (défaut) :
	// VeNCrypt n'est jamais retenu et le comportement est inchangé.
	TLS *tls.Config
}

// Refused : la cible a répondu, mais refuse ; le message est présentable à l'utilisateur.
type Refused struct{ Msg string }

func (e Refused) Error() string { return e.Msg }

func readReason(r io.Reader) string {
	var n uint32
	if binary.Read(r, binary.BigEndian, &n) != nil || n > 1024 {
		return "sans motif"
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return "sans motif"
	}
	return strings.Map(func(c rune) rune {
		if c < 32 || c == 127 || c == 0xFFFD {
			return ' '
		}
		return c
	}, string(b))
}

// Connect authentifie la passerelle auprès de la cible et rend le message ServerInit brut.
// ultra indique que la cible a proposé le type de sécurité UltraVNC (17) : les fonctions
// avancées (écran, chat, blocage, fichiers) ne sont envisageables que dans ce cas. Un poste
// VNC simple (TigerVNC/x11vnc) ne le propose pas, et ces fonctions restent alors masquées.
func Connect(c io.ReadWriter, o Options) (conn io.ReadWriter, serverInit []byte, method string, ultra bool, err error) {
	var ver [12]byte
	if _, err = io.ReadFull(c, ver[:]); err != nil {
		return nil, nil, "", false, err
	}
	var major, minor int
	if n, _ := fmt.Sscanf(string(ver[:]), "RFB %03d.%03d\n", &major, &minor); n != 2 || major != 3 || minor < 7 {
		// Des serveurs annoncent 3.3 pour refuser sans négocier, par exemple après trop d'essais.
		var typ uint32
		if n == 2 && major == 3 && minor == 3 && binary.Read(c, binary.BigEndian, &typ) == nil && typ == 0 {
			return nil, nil, "", false, Refused{"connexion refusée par le poste : " + readReason(c)}
		}
		return nil, nil, "", false, Refused{"le serveur VNC utilise une version de protocole trop ancienne"}
	}
	if minor > 8 {
		minor = 8
	}
	if _, err = fmt.Fprintf(c, "RFB 003.%03d\n", minor); err != nil {
		return nil, nil, "", false, err
	}
	extra, ultraDone, viaVeNCrypt := false, false, false
	for range 3 {
		var n [1]byte
		if _, err = io.ReadFull(c, n[:]); err != nil {
			return nil, nil, "", ultra, err
		}
		if n[0] == 0 {
			return nil, nil, "", ultra, Refused{"connexion refusée par le poste : " + readReason(c)}
		}
		types := make([]byte, n[0])
		if _, err = io.ReadFull(c, types); err != nil {
			return nil, nil, "", ultra, err
		}
		extra = extra || slices.Contains(types, secExtraInfo)
		ultra = ultra || slices.Contains(types, secUltra)
		var pick byte
		switch {
		case !ultraDone && slices.Contains(types, secUltra):
			pick, ultraDone = secUltra, true
		case o.TLS != nil && slices.Contains(types, secVeNCrypt):
			pick = secVeNCrypt
		default:
			if pick, method, err = choose(types, o); err != nil {
				return nil, nil, "", ultra, err
			}
		}
		if _, err = c.Write([]byte{pick}); err != nil {
			return nil, nil, "", ultra, err
		}
		if pick == secVeNCrypt {
			nc, ok := c.(net.Conn)
			if !ok {
				return nil, nil, "", ultra, errors.New("VeNCrypt exige une connexion réseau")
			}
			var interne byte
			if c, interne, err = negocierVeNCrypt(nc, o); err != nil {
				return nil, nil, "", ultra, err
			}
			// La suite (authentification puis ServerInit) passe par le canal TLS.
			viaVeNCrypt, pick = true, interne
			if interne == secVNC {
				method = "chiffré VeNCrypt, mot de passe VNC"
			} else {
				method = "chiffré VeNCrypt"
			}
		}
		switch pick {
		case secVNC:
			err = authVNC(c, o.Password)
		case secMsLogon3, secMsLogon4:
			err = authMsLogon(c, o.User, o.Password, pick == secMsLogon4)
		}
		if err != nil {
			return nil, nil, "", ultra, err
		}
		if pick == secNone && minor < 8 && !viaVeNCrypt { // RFB 3.7 n'envoie pas de résultat pour « None »
			serverInit, method, err = clientInit(c, extra, o.Info, method)
			return c, serverInit, method, ultra, err
		}
		var res uint32
		if err = binary.Read(c, binary.BigEndian, &res); err != nil {
			return nil, nil, "", ultra, err
		}
		switch {
		case res == 0 && pick != secUltra:
			serverInit, method, err = clientInit(c, extra, o.Info, method)
			return c, serverInit, method, ultra, err
		case res == resultMore && pick == secUltra:
			continue
		case minor < 8:
			return nil, nil, "", ultra, Refused{"authentification refusée par le poste"}
		}
		return nil, nil, "", ultra, Refused{"authentification refusée par le poste : " + readReason(c)}
	}
	return nil, nil, "", ultra, errors.New("négociation VNC trop longue")
}

func choose(types []byte, o Options) (byte, string, error) {
	has := func(t byte) bool { return slices.Contains(types, t) }
	switch o.Mode {
	case "mslogon":
		switch {
		case has(secMsLogon4):
			return secMsLogon4, "MS-Logon IV", nil
		case has(secMsLogon3) && o.AllowWeak:
			return secMsLogon3, "MS-Logon III", nil
		case has(secMsLogon3):
			return 0, "", Refused{"le poste ne propose que MS-Logon III, plus faible : mettez UltraVNC à jour ou autorisez-le sur la fiche"}
		case has(secMsLogon2):
			return 0, "", Refused{"le poste ne propose que MS-Logon II, vulnérable (CVE-2026-7830) : mettez UltraVNC à jour"}
		}
	case "vnc":
		if has(secVNC) {
			return secVNC, "mot de passe VNC", nil
		}
	case "none":
		if has(secNone) {
			return secNone, "sans authentification", nil
		}
	}
	return 0, "", Refused{"le poste n'accepte pas le mode de connexion indiqué sur sa fiche"}
}

func vncDES(key []byte) (cipher.Block, error) {
	k := make([]byte, 8)
	copy(k, key)
	for i := range k {
		k[i] = bits.Reverse8(k[i])
	}
	return des.NewCipher(k)
}

func authVNC(c io.ReadWriter, pw string) error {
	b := make([]byte, 16)
	if _, err := io.ReadFull(c, b); err != nil {
		return err
	}
	d, err := vncDES([]byte(pw))
	if err != nil {
		return err
	}
	d.Encrypt(b[:8], b[:8])
	d.Encrypt(b[8:], b[8:])
	_, err = c.Write(b)
	return err
}

func pad(s string, n int) ([]byte, error) {
	if len(s) >= n || strings.ContainsRune(s, 0) {
		return nil, Refused{"identifiant ou mot de passe trop long pour UltraVNC"}
	}
	b := make([]byte, n)
	copy(b, s)
	return b, nil
}

func authMsLogon(c io.ReadWriter, user, pw string, v4 bool) error {
	u, err := pad(user, 256)
	if err != nil {
		return err
	}
	p, err := pad(pw, 64)
	if err != nil {
		return err
	}
	var peer [32]byte
	if _, err := io.ReadFull(c, peer[:]); err != nil {
		return err
	}
	pk, err := ecdh.X25519().NewPublicKey(peer[:])
	if err != nil {
		return err
	}
	sk, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	shared, err := sk.ECDH(pk) // refuse aussi les points dégénérés
	if err != nil {
		return err
	}
	out := sk.PublicKey().Bytes()
	if v4 {
		a, err := chacha20poly1305.NewX(kdf(shared, "uvnc-mslogon4-key", 32))
		if err != nil {
			return err
		}
		out = a.Seal(out, kdf(shared, "uvnc-mslogon4-user", 24), u, nil)
		out = a.Seal(out, kdf(shared, "uvnc-mslogon4-passwd", 24), p, nil)
	} else {
		h := sha256.Sum256(shared)
		d, err := vncDES(h[:8])
		if err != nil {
			return err
		}
		for _, b := range [][]byte{u, p} {
			cipher.NewCBCEncrypter(d, h[:8]).CryptBlocks(b, b)
			out = append(out, b...)
		}
	}
	_, err = c.Write(out)
	return err
}

func kdf(key []byte, label string, n int) []byte {
	h, err := blake2b.New(n, key)
	if err != nil {
		panic(err)
	}
	h.Write([]byte(label))
	return h.Sum(nil)
}

func clientInit(c io.ReadWriter, extra bool, info, method string) ([]byte, string, error) {
	msg := []byte{1}
	if extra {
		u := utf16.Encode([]rune(info))
		if len(u) > 127 {
			u = u[:127]
		}
		msg = []byte{1 | 2 | 4, byte(len(u) * 2)} //#nosec G115 -- longueur bornee a 127 caracteres UTF-16 juste au-dessus
		for _, x := range u {
			msg = binary.LittleEndian.AppendUint16(msg, x)
		}
	}
	if _, err := c.Write(msg); err != nil {
		return nil, "", err
	}
	h := make([]byte, 24)
	if _, err := io.ReadFull(c, h); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, "", Refused{"le poste a fermé la connexion : accord refusé ou sans réponse"}
		}
		return nil, "", err
	}
	n := binary.BigEndian.Uint32(h[20:])
	if n > 4096 {
		return nil, "", errors.New("nom de bureau trop long")
	}
	name := make([]byte, n)
	if _, err := io.ReadFull(c, name); err != nil {
		return nil, "", err
	}
	return append(h, name...), method, nil
}

// Accept joue le serveur VNC face au navigateur. Aucun mot de passe : le navigateur est déjà
// authentifié par sa session et son ticket.
func Accept(c io.ReadWriter, serverInit []byte) error {
	if _, err := io.WriteString(c, "RFB 003.008\n"); err != nil {
		return err
	}
	var v [12]byte
	if _, err := io.ReadFull(c, v[:]); err != nil {
		return err
	}
	if string(v[:]) != "RFB 003.008\n" {
		return errors.New("version de client inattendue")
	}
	if _, err := c.Write([]byte{1, secNone}); err != nil {
		return err
	}
	var b [1]byte
	if _, err := io.ReadFull(c, b[:]); err != nil {
		return err
	}
	if b[0] != secNone {
		return errors.New("sécurité inattendue")
	}
	if _, err := c.Write([]byte{0, 0, 0, 0}); err != nil {
		return err
	}
	if _, err := io.ReadFull(c, b[:]); err != nil {
		return err
	}
	_, err := c.Write(serverInit)
	return err
}
