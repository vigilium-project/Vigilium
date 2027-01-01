package rfb

import (
	"bytes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"testing"

	"golang.org/x/crypto/chacha20poly1305"

	"github.com/vigilium-project/vigilium/internal/access"
)

// ultra simule la négociation d'un serveur UltraVNC, écrite à partir de son format d'échange.
func ultra(t *testing.T, c net.Conn, types []byte, user, pw string) {
	defer c.Close()
	rd := func(n int) []byte { b := make([]byte, n); io.ReadFull(c, b); return b }
	c.Write([]byte("RFB 003.008\n"))
	rd(12)
	c.Write([]byte{2, secUltra, secExtraInfo})
	if rd(1)[0] != secUltra {
		return
	}
	c.Write([]byte{0xFF, 0xFF, 0xFF, 0xFF})
	c.Write(append([]byte{byte(len(types))}, types...))
	pick := rd(1)[0]
	ok := false
	switch pick {
	case secMsLogon3, secMsLogon4:
		sk, _ := ecdh.X25519().GenerateKey(rand.Reader)
		c.Write(sk.PublicKey().Bytes())
		pk, _ := ecdh.X25519().NewPublicKey(rd(32))
		if pk == nil {
			return
		}
		sh, _ := sk.ECDH(pk)
		var u, p []byte
		if pick == secMsLogon4 {
			a, _ := chacha20poly1305.NewX(kdf(sh, "uvnc-mslogon4-key", 32))
			u, _ = a.Open(nil, kdf(sh, "uvnc-mslogon4-user", 24), rd(272), nil)
			p, _ = a.Open(nil, kdf(sh, "uvnc-mslogon4-passwd", 24), rd(80), nil)
		} else {
			h := sha256.Sum256(sh)
			d, _ := vncDES(h[:8])
			u, p = rd(256), rd(64)
			cipher.NewCBCDecrypter(d, h[:8]).CryptBlocks(u, u)
			cipher.NewCBCDecrypter(d, h[:8]).CryptBlocks(p, p)
		}
		ok = string(bytes.TrimRight(u, "\x00")) == user && string(bytes.TrimRight(p, "\x00")) == pw
	}
	if !ok {
		c.Write([]byte{0, 0, 0, 1, 0, 0, 0, 3, 'n', 'o', 'n'})
		return
	}
	c.Write([]byte{0, 0, 0, 0})
	if f := rd(1)[0]; f != 7 {
		t.Errorf("drapeaux ClientInit %d", f)
	}
	info := rd(int(rd(1)[0]))
	if string(info) != "A\x00\xe9\x00" {
		t.Errorf("identité transmise %q", info)
	}
	c.Write(append(make([]byte, 20), 0, 0, 0, 2, 'p', 'c'))
}

// plainVNC simule un serveur VNC simple (TigerVNC/x11vnc) : VncAuth seul, aucune extension
// UltraVNC. Il ne propose jamais le type de sécurité 17.
func plainVNC(c net.Conn) {
	defer c.Close()
	rd := func(n int) []byte { b := make([]byte, n); io.ReadFull(c, b); return b }
	c.Write([]byte("RFB 003.008\n"))
	rd(12)
	c.Write([]byte{1, secVNC})
	if rd(1)[0] != secVNC {
		return
	}
	c.Write(make([]byte, 16)) // défi
	rd(16)                    // réponse (ignorée pour ce test)
	c.Write([]byte{0, 0, 0, 0})
	rd(1) // ClientInit
	c.Write(append(make([]byte, 20), 0, 0, 0, 2, 'p', 'c'))
}

func connect(t *testing.T, types []byte, o Options) (string, error) {
	a, b := net.Pipe()
	defer a.Close()
	go ultra(t, b, types, `DOM\svc`, "Motdepasse")
	o.Info = "Aé"
	_, init, m, _, err := Connect(a, o)
	if err == nil && string(init[24:]) != "pc" {
		t.Errorf("ServerInit %q", init)
	}
	return m, err
}

func TestMsLogon(t *testing.T) {
	good := Options{Mode: "mslogon", User: `DOM\svc`, Password: "Motdepasse"}
	if m, err := connect(t, []byte{secMsLogon4, secMsLogon3}, good); err != nil || m != "MS-Logon IV" {
		t.Fatal(m, err)
	}
	bad := good
	bad.Password = "autre"
	if _, err := connect(t, []byte{secMsLogon4}, bad); !errors.As(err, &Refused{}) {
		t.Fatal(err)
	}
	if _, err := connect(t, []byte{secMsLogon3}, good); err == nil {
		t.Fatal("MS-Logon III accepté sans exception")
	}
	weak := good
	weak.AllowWeak = true
	if m, err := connect(t, []byte{secMsLogon3}, weak); err != nil || m != "MS-Logon III" {
		t.Fatal(m, err)
	}
	if _, err := connect(t, []byte{secMsLogon2}, weak); err == nil || !strings.Contains(err.Error(), "CVE") {
		t.Fatal(err)
	}
	// Pas de repli silencieux vers un mode sans mot de passe.
	if _, err := connect(t, []byte{secNone, secVNC}, good); err == nil {
		t.Fatal("repli accepté")
	}
}

func TestDetecteUltra(t *testing.T) {
	// Cible UltraVNC : propose le type de sécurité 17 → fonctions avancées disponibles.
	a, b := net.Pipe()
	defer a.Close()
	go ultra(t, b, []byte{secMsLogon4}, `DOM\svc`, "Motdepasse")
	if _, _, _, u, err := Connect(a, Options{Mode: "mslogon", User: `DOM\svc`, Password: "Motdepasse", Info: "Aé"}); err != nil || !u {
		t.Fatalf("UltraVNC non détecté : ultra=%v err=%v", u, err)
	}
	// Cible VNC simple (TigerVNC/x11vnc) : VncAuth seul → fonctions masquées.
	c, d := net.Pipe()
	defer c.Close()
	go plainVNC(d)
	if _, _, _, u, err := Connect(c, Options{Mode: "vnc", Password: "Motdepasse"}); err != nil || u {
		t.Fatalf("VNC simple pris pour UltraVNC : ultra=%v err=%v", u, err)
	}
}

func key(down byte, sym uint32) []byte {
	return binary.BigEndian.AppendUint32([]byte{4, down, 0, 0}, sym)
}

func run(f access.Features, in ...[]byte) ([]byte, error) {
	var out bytes.Buffer
	err := Filter(bytes.NewReader(bytes.Join(in, nil)), &out, f, func() {}, nil)
	if errors.Is(err, io.EOF) {
		err = nil
	}
	return out.Bytes(), err
}

func TestFilterViewOnly(t *testing.T) {
	fbur := []byte{3, 1, 0, 0, 0, 0, 0, 9, 0, 9}
	qemu := []byte{255, 0, 0, 1, 0, 0, 0, 97, 0, 0, 0, 30}
	clip := []byte{6, 0, 0, 0, 0, 0, 0, 2, 'o', 'k'}
	out, err := run(0, key(1, 97), []byte{5, 1, 0, 1, 0, 1}, qemu, clip, fbur)
	if err != nil || !bytes.Equal(out, fbur) {
		t.Fatalf("lecture seule contournée: %v %v", out, err)
	}
	out, _ = run(access.Input, key(1, 97), clip)
	if !bytes.Equal(out, key(1, 97)) {
		t.Fatalf("presse-papiers transmis sans droit: %v", out)
	}
}

// TestFilterDemandeComplete : une demande d'image COMPLÈTE (non incrémentale, type 3 à 0) et les
// mises à jour continues (type 150) passent même en lecture seule : sans elles, le poste ne renvoie pas
// les carreaux manquants (image en mosaïque). Elles ne modifient rien sur le poste.
func TestFilterDemandeComplete(t *testing.T) {
	complete := []byte{3, 0, 0, 0, 0, 0, 0x05, 0x00, 0x04, 0x00}
	continues := []byte{150, 1, 0, 0, 0, 0, 0x05, 0x00, 0x04, 0x00}
	out, err := run(0, complete, continues)
	if err != nil || !bytes.Equal(out, append(append([]byte{}, complete...), continues...)) {
		t.Fatalf("demande complète bloquée en lecture seule: %v %v", out, err)
	}
}

func TestFilterCtrlAltDel(t *testing.T) {
	seq := [][]byte{key(1, 0xFFE3), key(1, 0xFFE9), key(1, 0xFFFF)}
	out, _ := run(access.Input, seq...)
	if len(out) != 16 {
		t.Fatalf("Ctrl+Alt+Suppr transmis sans droit: %d octets", len(out))
	}
	out, _ = run(access.Input|access.CtrlAltDel, seq...)
	if len(out) != 24 {
		t.Fatalf("Ctrl+Alt+Suppr bloqué à tort: %d octets", len(out))
	}
	// Même touche, déguisée derrière un autre symbole.
	q := []byte{255, 0, 0, 1, 0, 0, 0, 97, 0, 0, 0, 0xD3}
	out, _ = run(access.Input, seq[0], seq[1], q)
	if len(out) != 16 {
		t.Fatal("Suppr déguisé transmis")
	}
}

func TestFilterRejects(t *testing.T) {
	for _, m := range [][]byte{{10}, {250, 0, 1, 2}, {251}, {255, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
		{6, 0, 0, 0, 0x7F, 0xFF, 0xFF, 0xFF}, {6, 0, 0, 0, 0x80, 0, 0, 0}, {2, 0, 0xFF, 0xFF},
		{11, 0, 0, 0, 0, 0, 0x10, 0x01},                    // TextChat de 4097 octets : au-delà du maximum
		{7, 5, 0, 0, 0, 0, 0, 0, 0x00, 0x20, 0x00, 0x00}} { // FileTransfer annonçant 2 Mo : au-delà du maximum par message
		if out, err := run(^access.Features(0), m); err == nil || len(out) > 0 {
			t.Errorf("message %v accepté", m)
		}
	}
}

func TestFilterUltra(t *testing.T) {
	ssi := []byte{9, 1, 0, 0}  // SetServerInput : bloque le clavier local du poste (4 octets)
	sm := []byte{254, 1, 0, 0} // SetMonitor : choix de l'écran (4 octets)
	// Transmis uniquement avec le droit correspondant.
	if out, err := run(access.BlockInput, ssi); err != nil || !bytes.Equal(out, ssi) {
		t.Fatalf("SetServerInput non transmis avec BlockInput : %v %v", out, err)
	}
	if out, err := run(access.Screen, sm); err != nil || !bytes.Equal(out, sm) {
		t.Fatalf("SetMonitor non transmis avec Screen : %v %v", out, err)
	}
	// Sans le droit précis (tous les autres accordés) : écarté en silence, sans couper la session.
	if out, err := run(^access.Features(0)&^access.BlockInput, ssi); err != nil || len(out) != 0 {
		t.Fatalf("SetServerInput transmis sans BlockInput : %v %v", out, err)
	}
	if out, err := run(^access.Features(0)&^access.Screen, sm); err != nil || len(out) != 0 {
		t.Fatalf("SetMonitor transmis sans Screen : %v %v", out, err)
	}
	// TextChat : message texte transmis avec le droit Chat, écarté sans lui.
	chat := []byte{11, 0, 0, 0, 0, 0, 0, 2, 'h', 'i'}
	if out, err := run(access.Chat, chat); err != nil || !bytes.Equal(out, chat) {
		t.Fatalf("TextChat non transmis avec Chat : %v %v", out, err)
	}
	if out, err := run(^access.Features(0)&^access.Chat, chat); err != nil || len(out) != 0 {
		t.Fatalf("TextChat transmis sans Chat : %v %v", out, err)
	}
	// Valeur de contrôle (CHAT_OPEN) : en-tête seul, sans texte, transmis avec Chat.
	open := []byte{11, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF}
	if out, err := run(access.Chat, open); err != nil || !bytes.Equal(out, open) {
		t.Fatalf("CHAT_OPEN non transmis avec Chat : %v %v", out, err)
	}
}

func TestFilterChatJournal(t *testing.T) {
	runChat := func(f access.Features, msg []byte) ([]string, []byte) {
		t.Helper()
		var got []string
		var out bytes.Buffer
		err := Filter(bytes.NewReader(msg), &out, f, func() {}, func(s string) { got = append(got, s) })
		if err != nil && !errors.Is(err, io.EOF) {
			t.Fatal(err)
		}
		return got, out.Bytes()
	}
	// Message texte « été » avec le droit Chat : transmis et journalisé en clair.
	// Octets Latin-1 (é = 0xE9) : vérifie aussi le décodage des accents.
	txt := []byte{11, 0, 0, 0, 0, 0, 0, 3, 0xE9, 0x74, 0xE9}
	if got, out := runChat(access.Chat, txt); len(got) != 1 || got[0] != "été" || len(out) == 0 {
		t.Fatalf("chat non journalisé correctement : %v", got)
	}
	// Sans le droit Chat : ni transmis ni journalisé.
	if got, out := runChat(0, txt); len(got) != 0 || len(out) != 0 {
		t.Fatalf("chat journalisé ou transmis sans le droit : %v", got)
	}
	// Message de contrôle (CHAT_OPEN) : transmis mais non journalisé.
	open := []byte{11, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF}
	if got, out := runChat(access.Chat, open); len(got) != 0 || len(out) == 0 {
		t.Fatalf("message de contrôle journalisé ou non transmis : %v", got)
	}
}

func TestFilterFichier(t *testing.T) {
	// ft construit un message FileTransfer : en-tête de 12 octets puis les données.
	ft := func(ct byte, data ...byte) []byte {
		m := binary.BigEndian.AppendUint32([]byte{7, ct, 0, 0, 0, 0, 0, 0}, uint32(len(data)))
		return append(m, data...)
	}
	all := ^access.Features(0)
	// Modèle courtier : le navigateur ne pilote pas le transfert. Tout type 7 venant du navigateur
	// est écarté, quels que soient les droits (y compris FileSend/FileRecv), sans couper la session.
	for _, m := range [][]byte{
		ft(8, 'f'),  // offre d'envoi
		ft(5, 1, 2), // bloc de fichier
		ft(3, 'f'),  // demande de téléchargement
		ft(1),       // parcours de dossier
		ft(10),      // commande (suppression/création)
	} {
		if out, err := run(all, m); err != nil || len(out) != 0 {
			t.Fatalf("message de transfert %v transmis ou coupant la session : %v %v", m, out, err)
		}
	}
	// Les octets du message sont bien consommés : un message de transfert suivi d'une demande
	// d'image ne désynchronise pas le flux, l'image passe.
	fbur := []byte{3, 1, 0, 0, 0, 0, 0, 9, 0, 9}
	if out, err := run(all, ft(5, 9, 9, 9), fbur); err != nil || !bytes.Equal(out, fbur) {
		t.Fatalf("flux désynchronisé après un message de transfert : %v %v", out, err)
	}
}

func TestFilterEncodings(t *testing.T) {
	enc := func(l ...int32) []byte {
		b := binary.BigEndian.AppendUint16([]byte{2, 0}, uint16(len(l)))
		for _, e := range l {
			b = binary.BigEndian.AppendUint32(b, uint32(e))
		}
		return b
	}
	out, err := run(0, enc(7, -309, -316, extClipboard, -23))
	if err != nil || !bytes.Equal(out, enc(7, -23)) {
		t.Fatal(out, err)
	}
}

func FuzzFilter(f *testing.F) {
	f.Add([]byte{3, 1, 0, 0, 0, 0, 0, 9, 0, 9, 4, 1, 0, 0, 0, 0, 0, 97})
	f.Add([]byte{6, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xF0})
	f.Fuzz(func(t *testing.T, b []byte) {
		out, _ := run(0, b)
		// En lecture seule, aucun message de saisie ne doit sortir : on relit la sortie avec le même analyseur.
		again, err := run(0, out)
		if err != nil || !bytes.Equal(out, again) {
			t.Fatalf("sortie non stable: %v → %v (%v)", out, again, err)
		}
	})
}

func FuzzConnect(f *testing.F) {
	f.Add([]byte("RFB 003.008\n\x01\x77"))
	f.Add([]byte("RFB 003.008\n\x01\x01\x00\x00\x00\x00"))
	f.Fuzz(func(t *testing.T, b []byte) {
		for _, m := range []string{"mslogon", "vnc", "none"} {
			Connect(struct {
				io.Reader
				io.Writer
			}{bytes.NewReader(b), io.Discard}, Options{Mode: m, AllowWeak: true, User: "u", Password: "p"})
		}
	})
}
