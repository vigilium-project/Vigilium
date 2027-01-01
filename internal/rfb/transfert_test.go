package rfb_test

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vigilium-project/vigilium/internal/rfb"
	"github.com/vigilium-project/vigilium/internal/rfb/rfbtest"
)

func ouvrir(t *testing.T, p rfbtest.Poste) *rfb.Transfert {
	t.Helper()
	cli, srv := net.Pipe()
	cli.SetDeadline(time.Now().Add(10 * time.Second))
	t.Cleanup(func() { cli.Close(); srv.Close() })
	go p.Servir(srv)
	tr, err := rfb.OuvrirTransfert(cli)
	if err != nil {
		t.Fatal(err)
	}
	return tr
}

func TestTransfertInterdit(t *testing.T) {
	cli, srv := net.Pipe()
	defer cli.Close()
	go rfbtest.Poste{Interdit: true}.Servir(srv)
	if _, err := rfb.OuvrirTransfert(cli); !errors.Is(err, rfb.ErrTransfertInterdit) {
		t.Fatalf("obtenu %v", err)
	}
}

// parcours joue, sur une même séance, tout ce que la passerelle demande à un poste.
func parcours(t *testing.T, tr *rfb.Transfert, base, reel string, refus bool) {
	t.Helper()
	contenu := bytes.Repeat([]byte("abcdefgh"), 20000)
	if err := tr.CreerDossier(base + `\nouveau`); err != nil {
		t.Fatalf("création : %v", err)
	}
	if err := tr.Envoyer(base+`\nouveau\rapport, final.txt`, uint64(len(contenu)), time.Now(), bytes.NewReader(contenu)); err != nil {
		t.Fatalf("envoi : %v", err)
	}
	l, err := tr.Lister(base+`\nouveau`, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(l) != 1 || l[0].Nom != "rapport, final.txt" || l[0].Dossier || l[0].Taille != int64(len(contenu)) {
		t.Fatalf("dossier : %+v", l)
	}
	if d := time.Since(l[0].Modifie); d > 48*time.Hour || d < -48*time.Hour {
		t.Errorf("date : %v", l[0].Modifie)
	}
	if b, err := os.ReadFile(filepath.Join(reel, "nouveau", "rapport, final.txt")); err != nil || !bytes.Equal(b, contenu) {
		t.Fatalf("fichier reçu par le poste : %d octets, %v", len(b), err)
	}
	var recu bytes.Buffer
	if n, err := tr.Recevoir(base+`\nouveau\rapport, final.txt`, &recu, 1<<20); err != nil || n != int64(len(contenu)) || !bytes.Equal(recu.Bytes(), contenu) {
		t.Fatalf("réception : %d octets, %v", n, err)
	}
	if !refus {
		return
	}
	if _, err := tr.Recevoir(base+`\absent.txt`, io.Discard, 1<<20); !errors.Is(err, rfb.ErrTransfertRefuse) {
		t.Fatalf("absent : %v", err)
	}
	if _, err := tr.Recevoir(base+`\nouveau\rapport, final.txt`, io.Discard, 10); !errors.Is(err, rfb.ErrPlafond) {
		t.Fatalf("plafond : %v", err)
	}
	if _, err := tr.Lister(base+`\absent`, 100); !errors.Is(err, rfb.ErrDossierIllisible) {
		t.Fatalf("dossier absent : %v", err)
	}
	if err := tr.CreerDossier(base + `\nouveau`); !errors.Is(err, rfb.ErrTransfertRefuse) {
		t.Fatalf("dossier déjà là : %v", err)
	}
	// Après chaque refus, la séance reste synchronisée.
	if l, err := tr.Lister(base, 100); err != nil || len(l) == 0 {
		t.Fatalf("après les refus : %v %v", l, err)
	}
	if lec, err := tr.Lecteurs(); err != nil || len(lec) != 1 || lec[0] != "C:" {
		t.Fatalf("lecteurs : %v %v", lec, err)
	}
}

func TestTransfertComplet(t *testing.T) {
	d := t.TempDir()
	if err := os.Mkdir(filepath.Join(d, "echange"), 0o755); err != nil {
		t.Fatal(err)
	}
	parcours(t, ouvrir(t, rfbtest.Poste{Racine: d}), `C:\echange`, filepath.Join(d, "echange"), true)
}

func TestListerNoms(t *testing.T) {
	d := t.TempDir()
	for _, n := range []string{"été.txt", "日本.txt", "simple"} {
		if err := os.WriteFile(filepath.Join(d, n), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	os.Symlink("/etc", filepath.Join(d, "jonction"))
	l, err := ouvrir(t, rfbtest.Poste{Racine: d}).Lister(`C:\`, 100)
	if err != nil {
		t.Fatal(err)
	}
	vus := map[string]rfb.Entree{}
	for _, e := range l {
		vus[e.Nom] = e
	}
	if len(vus) != 4 || vus["été.txt"].Taille != 1 || vus["日本.txt"].Taille != 1 || !vus["jonction"].Lien || vus["simple"].Lien {
		t.Fatalf("%+v", l)
	}
	if _, err := ouvrir(t, rfbtest.Poste{Racine: d}).Lister(`C:\`, 2); !errors.Is(err, rfb.ErrDossierTropGrand) {
		t.Fatalf("dossier trop grand : %v", err)
	}
}

// TestTransfertX11vnc rejoue le parcours contre x11vnc, un serveur écrit par d'autres (LibVNCServer).
// Sauté si x11vnc ou Xvfb manquent ; jamais sur un vrai poste UltraVNC.
func TestTransfertX11vnc(t *testing.T) {
	for _, p := range []string{"x11vnc", "Xvfb"} {
		if _, err := exec.LookPath(p); err != nil {
			t.Skip(p + " absent")
		}
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	ecran := fmt.Sprintf(":%d", 90+port%800)
	d := t.TempDir()
	lancer := func(nom string, args ...string) {
		c := exec.Command(nom, args...)
		c.Env = append(os.Environ(), "HOME="+d, "DISPLAY="+ecran)
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Process.Kill(); c.Wait() })
	}
	lancer("Xvfb", ecran, "-screen", "0", "320x240x24")
	time.Sleep(time.Second)
	lancer("x11vnc", "-display", ecran, "-rfbport", fmt.Sprint(port), "-localhost", "-ultrafilexfer", "-nopw", "-forever", "-quiet")
	var c net.Conn
	for range 50 {
		if c, err = net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port)); err == nil {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(20 * time.Second))
	// x11vnc annonce « 003.006 » pour signaler le transfert ; il accepte pourtant un client 3.8.
	if _, err := io.ReadFull(c, make([]byte, 12)); err != nil {
		t.Fatal(err)
	}
	flux := struct {
		io.Reader
		io.Writer
	}{io.MultiReader(strings.NewReader("RFB 003.008\n"), c), c}
	if _, _, _, _, err := rfb.Connect(flux, rfb.Options{Mode: "none", AllowWeak: true}); err != nil {
		t.Fatalf("connexion : %v", err)
	}
	tr, err := rfb.OuvrirTransfert(c)
	if err != nil {
		t.Fatal(err)
	}
	// Sans les refus : LibVNCServer y omet la taille haute que le client UltraVNC attend.
	parcours(t, tr, "C:"+strings.ReplaceAll(d, "/", `\`), d, false)
}
