package gateway

import (
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/pkg/sftp"

	"github.com/vigilium-project/vigilium/internal/access"
)

// hostile est un serveur SFTP en mémoire, réglé pour mal se conduire.
type hostile struct {
	sftp.Handlers
	infini  bool // le dossier « infini » ne finit jamais
	negatif bool // le fichier « negatif » annonce une taille négative
	refuse  func(r *sftp.Request) bool
}

type infinis struct{}

func (infinis) ListAt(l []os.FileInfo, off int64) (int, error) {
	for i := range l {
		l[i] = faux{nom: "x"}
	}
	return len(l), nil
}

type faux struct {
	nom    string
	taille int64
}

func (f faux) Name() string       { return f.nom }
func (f faux) Size() int64        { return f.taille }
func (f faux) Mode() os.FileMode  { return 0o644 }
func (f faux) ModTime() time.Time { return time.Unix(0, 0) }
func (f faux) IsDir() bool        { return false }
func (f faux) Sys() any           { return nil }

type liste []os.FileInfo

func (l liste) ListAt(b []os.FileInfo, off int64) (int, error) {
	if off >= int64(len(l)) {
		return 0, io.EOF
	}
	return copy(b, l[off:]), nil
}

func (h hostile) Filelist(r *sftp.Request) (sftp.ListerAt, error) {
	if r.Method == "List" && r.Filepath == "/infini" {
		return infinis{}, nil
	}
	if r.Method == "List" && h.negatif {
		return liste{faux{"negatif", -5}}, nil
	}
	return h.Handlers.FileList.Filelist(r)
}

func (h hostile) Filecmd(r *sftp.Request) error {
	if h.refuse != nil && h.refuse(r) {
		return os.ErrPermission
	}
	return h.Handlers.FileCmd.Filecmd(r)
}

// exploHostile ouvre un explorateur sur ce serveur, dont le dossier personnel est la racine.
func exploHostile(t *testing.T, h hostile) *explo {
	h.Handlers = sftp.InMemHandler()
	e := setup(t)
	e.cibleSSH(sshServeur(t, "svc", "motdepasse", func(c io.ReadWriteCloser) {
		sftp.NewRequestServer(c, sftp.Handlers{FileGet: h.FileGet, FilePut: h.FilePut, FileCmd: h, FileList: h}).Serve()
	}), "svc", "motdepasse", "127.0.0.0/8", access.SSHShell)
	e.transferts(envoiEtReception)
	x := &explo{env: e, genre: "ssh", ws: e.sessionSSH()}
	t.Cleanup(func() { x.ws.Close() })
	code, out := e.ouvrirExplo()
	if code != 200 {
		t.Fatalf("ouverture : %d %v", code, out)
	}
	x.s = out["s"].(string)
	return x
}

// Un dossier sans fin est abandonné vite, et l'explorateur sert encore.
func TestTransfertDossierSansFin(t *testing.T) {
	x := exploHostile(t, hostile{})
	if code, _ := x.json("/fichier/dossier", map[string]any{"S": x.s, "Chemin": "infini"}); code != 200 {
		t.Fatalf("création : %d", code)
	}
	debut := time.Now()
	if code, _ := x.lister("infini"); code != errTropEntrees.code {
		t.Fatalf("dossier sans fin : %d, attendu %d", code, errTropEntrees.code)
	}
	if d := time.Since(debut); d > 20*time.Second {
		t.Fatalf("abandonné en %s", d)
	}
	if code, l := x.lister(""); code != 200 || l["infini"] == nil {
		t.Fatalf("explorateur perdu : %d %v", code, l)
	}
}

// Une taille négative ne fausse ni le quota, ni l'affichage.
func TestTransfertTailleNegative(t *testing.T) {
	x := exploHostile(t, hostile{negatif: true})
	_, l := x.lister("")
	if l["negatif"] == nil || l["negatif"]["bloque"] == nil {
		t.Fatalf("taille négative acceptée : %v", l)
	}
	if err := x.g.depot.reserver(-1); err == nil {
		t.Error("réservation négative acceptée")
	}
	x.g.depot.mu.Lock()
	defer x.g.depot.mu.Unlock()
	if x.g.depot.occ != 0 {
		t.Errorf("quota faussé : %d", x.g.depot.occ)
	}
}

// Sans remplacement en une fois (posix-rename), un échec garde l'ancien fichier.
func TestTransfertRemplacementInterrompu(t *testing.T) {
	if err := sftp.SetSFTPExtensions("hardlink@openssh.com"); err != nil {
		t.Fatal(err)
	}
	defer sftp.SetSFTPExtensions("hardlink@openssh.com", "posix-rename@openssh.com", "statvfs@openssh.com")
	echec := false
	x := exploHostile(t, hostile{refuse: func(r *sftp.Request) bool {
		return echec && r.Method == "Rename" && strings.HasSuffix(r.Filepath, ".partiel")
	}})
	if code, c := x.envoyer("", "a.txt", []byte("ancien"), false); code != 200 {
		t.Fatalf("premier envoi : %d %s", code, c)
	}
	echec = true
	if code, _ := x.envoyer("", "a.txt", []byte("nouveau"), true); code == 200 {
		t.Fatal("échec du renommage passé sous silence")
	}
	if _, b, _ := x.recevoir("a.txt", false); string(b) != "ancien" {
		t.Fatalf("ancien fichier perdu : %q", b)
	}
	echec = false
	if code, c := x.envoyer("", "a.txt", []byte("nouveau"), true); code != 200 {
		t.Fatalf("remplacement : %d %s", code, c)
	}
	_, b, _ := x.recevoir("a.txt", false)
	if _, l := x.lister(""); string(b) != "nouveau" || len(l) != 1 {
		t.Fatalf("après remplacement : %q, dossier %v", b, l)
	}
}
