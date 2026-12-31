package gateway

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/pkg/sftp"

	"github.com/vigilium-project/vigilium/internal/access"
	"github.com/vigilium-project/vigilium/internal/auth"
	"github.com/vigilium-project/vigilium/internal/rfb/rfbtest"
)

const envoiEtReception = access.FileSend | access.FileRecv

// explo est un explorateur essayé de bout en bout : une session ouverte, puis les points /fichier/*.
type explo struct {
	*env
	genre string
	local string // dossier réel qui tient lieu de dossier autorisé
	ws    net.Conn
	s     string
}

// transferts prépare la passerelle, sans rien ouvrir.
func (e *env) transferts(feats access.Features) {
	e.t.Helper()
	e.exec(`UPDATE grants SET features=? WHERE id=1`, feats)
	e.g.FichierDir, e.g.FichierCap, e.g.FichierQuota = e.t.TempDir(), 1<<20, 8<<20
	if err := e.g.PreparerFichiers(); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) sessionVNC() net.Conn {
	e.t.Helper()
	ws, _, err := e.dial(e.ticket(1, nil), "")
	if err != nil {
		e.t.Fatal(err)
	}
	c := websocket.NetConn(context.Background(), ws, websocket.MessageBinary)
	b := make([]byte, 64)
	for _, x := range []struct {
		n    int
		send string
	}{{12, "RFB 003.008\n"}, {2, "\x01"}, {4, "\x01"}, {25, ""}} {
		if _, err := io.ReadFull(c, b[:x.n]); err != nil {
			e.t.Fatal(err)
		}
		io.WriteString(c, x.send)
	}
	return c
}

func (e *env) sessionSSH() net.Conn {
	e.t.Helper()
	ws, _, err := e.dialSSH(e.ticket(1, nil))
	if err != nil {
		e.t.Fatal(err)
	}
	return websocket.NetConn(context.Background(), ws, websocket.MessageBinary)
}

// ouvrirExplo attend que la session soit établie : le navigateur a fini sa poignée un peu avant la passerelle.
func (e *env) ouvrirExplo() (int, map[string]any) {
	for i := 0; ; i++ {
		code, out := e.json("/fichier/ouvrir", map[string]any{"Grant": 1, "Machine": 1})
		if code != 409 || i > 300 {
			return code, out
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// serveurSFTP sert dir comme dossier personnel : par le serveur d'OpenSSH s'il est installé et demandé, sinon par
// celui de la bibliothèque.
func serveurSFTP(dir string, openssh bool) func(io.ReadWriteCloser) {
	return func(c io.ReadWriteCloser) {
		if openssh {
			cmd := exec.Command(cheminSFTP, "-d", dir)
			cmd.Stdin, cmd.Stdout = c, c
			cmd.Run()
			return
		}
		if srv, err := sftp.NewServer(c, sftp.WithServerWorkingDirectory(dir)); err == nil {
			srv.Serve()
		}
	}
}

const cheminSFTP = "/usr/lib/openssh/sftp-server"

// partout joue le même essai sur un poste UltraVNC simulé et sur une cible SSH.
func partout(t *testing.T, feats access.Features, essai func(t *testing.T, x *explo)) {
	for _, genre := range []string{"vnc", "ssh", "openssh"} {
		t.Run(genre, func(t *testing.T) {
			e := setup(t)
			x := &explo{env: e, genre: genre}
			if genre == "vnc" {
				racine := t.TempDir()
				x.local = filepath.Join(racine, "Users")
				if err := os.Mkdir(x.local, 0o755); err != nil {
					t.Fatal(err)
				}
				e.exec(`UPDATE machines SET port=? WHERE id=1`, e.cibleFTServie(func(c net.Conn) { rfbtest.Poste{Racine: racine}.Servir(c) }))
				e.transferts(feats)
				x.ws = e.sessionVNC()
			} else {
				if _, err := os.Stat(cheminSFTP); genre == "openssh" && err != nil {
					t.Skip("serveur SFTP d'OpenSSH absent")
				}
				var err error
				if x.local, err = filepath.EvalSymlinks(t.TempDir()); err != nil {
					t.Fatal(err)
				}
				e.cibleSSH(sshServeur(t, "svc", "motdepasse", serveurSFTP(x.local, genre == "openssh")), "svc", "motdepasse", "127.0.0.0/8", access.SSHShell)
				e.transferts(feats)
				x.ws = e.sessionSSH()
			}
			t.Cleanup(func() { x.ws.Close() })
			code, out := e.ouvrirExplo()
			if code != 200 {
				t.Fatalf("ouverture : %d %v", code, out)
			}
			x.s = out["s"].(string)
			essai(t, x)
			// Quoi qu'il arrive, le dépôt est vide à la fin.
			for i := 0; compterFichiers(t, e.g.FichierDir) > 0; i++ {
				if i > 300 {
					t.Fatal("fichier laissé dans le dépôt")
				}
				time.Sleep(10 * time.Millisecond)
			}
		})
	}
}

func (e *env) requete(methode, chemin string, corps io.Reader) (int, []byte, http.Header) {
	r, err := http.NewRequest(methode, e.srv.URL+chemin, corps)
	if err != nil {
		e.t.Fatal(err)
	}
	r.Header.Set("Cookie", Cookie+"="+e.tok)
	r.Header.Set("X-Bastion-Client", "10.0.0.1")
	rep, err := http.DefaultClient.Do(r)
	if err != nil {
		e.t.Fatal(err)
	}
	defer rep.Body.Close()
	b, _ := io.ReadAll(rep.Body)
	return rep.StatusCode, b, rep.Header
}

func (e *env) json(chemin string, in any) (int, map[string]any) {
	b, _ := json.Marshal(in)
	code, out, _ := e.requete("POST", chemin, bytes.NewReader(b))
	m := map[string]any{}
	json.Unmarshal(out, &m)
	return code, m
}

func (x *explo) lister(chemin string) (int, map[string]map[string]any) {
	code, out := x.json("/fichier/liste", map[string]any{"S": x.s, "Chemin": chemin})
	l := map[string]map[string]any{}
	if es, ok := out["entrees"].([]any); ok {
		for _, e := range es {
			m := e.(map[string]any)
			l[m["nom"].(string)] = m
		}
	}
	return code, l
}

func (x *explo) envoyer(dossier, nom string, corps []byte, ecraser bool) (int, string) {
	q := url.Values{"s": {x.s}, "dossier": {dossier}, "nom": {nom}}
	if ecraser {
		q.Set("ecraser", "1")
	}
	code, b, _ := x.requete("POST", "/fichier/envoi?"+q.Encode(), bytes.NewReader(corps))
	return code, string(b)
}

func (x *explo) recevoir(chemin string, dossier bool) (int, []byte, http.Header) {
	q := url.Values{"s": {x.s}, "chemin": {chemin}}
	if dossier {
		q.Set("dossier", "1")
	}
	return x.requete("GET", "/fichier/reception?"+q.Encode(), nil)
}

func (e *env) journal(event, contient string) int {
	var n int
	e.d.QueryRow(`SELECT count(*) FROM audit WHERE event=? AND instr(detail,?)>0`, event, contient).Scan(&n)
	return n
}

func (x *explo) ecrire(chemin, contenu string) {
	x.t.Helper()
	p := filepath.Join(x.local, chemin)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		x.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(contenu), 0o640); err != nil {
		x.t.Fatal(err)
	}
}

func (x *explo) lire(chemin string) string {
	b, err := os.ReadFile(filepath.Join(x.local, chemin))
	if err != nil {
		return "ERREUR " + err.Error()
	}
	return string(b)
}

func TestTransfertAllerRetour(t *testing.T) {
	partout(t, envoiEtReception, func(t *testing.T, x *explo) {
		gros := bytes.Repeat([]byte("0123456789abcdef"), 40000) // 640 000 o, plusieurs blocs
		if code, out := x.json("/fichier/dossier", map[string]any{"S": x.s, "Chemin": "Notes, été"}); code != 200 || out["cree"] != true {
			t.Fatalf("création : %d %v", code, out)
		}
		if code, out := x.json("/fichier/dossier", map[string]any{"S": x.s, "Chemin": "Notes, été"}); code != 200 || out["cree"] != false {
			t.Errorf("dossier existant : %d %v", code, out)
		}
		if code, corps := x.envoyer("Notes, été", "rapport, final.bin", gros, false); code != 200 {
			t.Fatalf("envoi : %d %s", code, corps)
		}
		if x.lire("Notes, été/rapport, final.bin") != string(gros) {
			t.Fatal("contenu envoyé différent")
		}
		if code, _ := x.envoyer("", "vide.txt", nil, false); code != 200 || x.lire("vide.txt") != "" {
			t.Errorf("fichier vide : %d", code)
		}
		code, l := x.lister("Notes, été")
		if e := l["rapport, final.bin"]; code != 200 || len(l) != 1 || e["taille"] != float64(len(gros)) || e["dossier"] != false {
			t.Errorf("liste : %d %v", code, l)
		}
		if _, l = x.lister(""); l["Notes, été"]["dossier"] != true {
			t.Errorf("liste de la racine : %v", l)
		}
		code, b, h := x.recevoir("Notes, été/rapport, final.bin", false)
		if code != 200 || !bytes.Equal(b, gros) || !strings.HasPrefix(h.Get("Content-Disposition"), "attachment") {
			t.Errorf("réception : %d, %d octets, %v", code, len(b), h)
		}
		sha := h.Get("X-Fichier-Sha256")
		if len(sha) != 64 || x.journal("session.fichier", sha) != 2 {
			t.Errorf("empreinte %q absente du journal à l'aller ou au retour", sha)
		}
		if x.journal("session.fichier", fmt.Sprintf("(%d o", len(gros))) != 2 || x.journal("session.fichier_dossier", "Notes, été") != 1 {
			t.Error("journal incomplet")
		}
	})
}

func TestTransfertEcrasement(t *testing.T) {
	partout(t, envoiEtReception, func(t *testing.T, x *explo) {
		x.ecrire("a.txt", "ancien")
		x.ecrire("d/x", "")
		if code, corps := x.envoyer("", "a.txt", []byte("nouveau"), false); code != 409 || x.lire("a.txt") != "ancien" {
			t.Errorf("sans accord : %d %s, contenu %q", code, corps, x.lire("a.txt"))
		}
		if code, corps := x.envoyer("", "a.txt", []byte("nouveau !"), true); code != 200 || x.lire("a.txt") != "nouveau !" {
			t.Errorf("avec accord : %d %s, contenu %q", code, corps, x.lire("a.txt"))
		}
		if code, _ := x.envoyer("", "d", []byte("x"), true); code != 409 {
			t.Errorf("un dossier ne se remplace pas : %d", code)
		}
		if x.genre != "vnc" {
			if fi, err := os.Stat(filepath.Join(x.local, "a.txt")); err != nil || fi.Mode().Perm() != 0o640 {
				t.Errorf("droits du fichier remplacé non gardés : %v %v", fi, err)
			}
		}
		if l, _ := filepath.Glob(filepath.Join(x.local, ".vigilium-*")); len(l) != 0 {
			t.Errorf("fichier provisoire laissé : %v", l)
		}
	})
}

// TestTransfertConfine : rien ne sort du dossier autorisé, ni par le nom, ni par un lien.
func TestTransfertConfine(t *testing.T) {
	partout(t, envoiEtReception, func(t *testing.T, x *explo) {
		dehors := t.TempDir()
		secret := filepath.Join(dehors, "secret.txt")
		os.WriteFile(secret, []byte("secret"), 0o644)
		x.ecrire("ok.txt", "ok")
		for nom, vers := range map[string]string{"lien-dossier": dehors, "lien-fichier": secret, "lien-interne": x.local} {
			if err := os.Symlink(vers, filepath.Join(x.local, nom)); err != nil {
				t.Fatal(err)
			}
		}
		for _, c := range []string{"..", "../x", "/etc", "ok/../..", `..\..\x`, "a//b", "./ok.txt", "lien-dossier", "lien-interne", "lien-dossier/x"} {
			if code, l := x.lister(c); code == 200 {
				t.Errorf("liste de %q acceptée : %v", c, l)
			}
			if code, _, _ := x.recevoir(c, true); code == 200 {
				t.Errorf("archive de %q acceptée", c)
			}
			if code, _ := x.envoyer(c, "intrus.txt", []byte("x"), true); code == 200 {
				t.Errorf("envoi dans %q accepté", c)
			}
			if code, _ := x.json("/fichier/dossier", map[string]any{"S": x.s, "Chemin": c + "/intrus"}); code == 200 {
				t.Errorf("dossier créé dans %q", c)
			}
		}
		for _, c := range []string{"", "..", "../secret.txt", "/etc/passwd", "lien-fichier", "lien-dossier/secret.txt", "lien-interne/ok.txt"} {
			if code, b, _ := x.recevoir(c, false); code == 200 {
				t.Errorf("réception de %q acceptée : %q", c, b)
			}
		}
		for _, n := range []string{"", "..", "../x", "a/b", `a\b`, "lien-fichier", " x"} {
			if code, _ := x.envoyer("", n, []byte("pirate"), true); code == 200 {
				t.Errorf("envoi sous le nom %q accepté", n)
			}
		}
		if b, _ := os.ReadFile(secret); string(b) != "secret" || compterFichiers(t, dehors) != 1 {
			t.Errorf("le dossier voisin a changé : %q", b)
		}
		_, l := x.lister("")
		if l["lien-dossier"]["bloque"] != "raccourci" || l["ok.txt"]["bloque"] != nil {
			t.Errorf("les liens doivent être signalés : %v", l)
		}
		// L'archive d'un dossier ne suit pas les liens non plus, et le dit.
		x.ecrire("d/bon.txt", "bon")
		os.Symlink(secret, filepath.Join(x.local, "d", "piege"))
		code, b, _ := x.recevoir("d", true)
		if code != 200 || bytes.Contains(b, []byte("secret.txt")) || !bytes.Contains(b, []byte("piege : raccourci")) {
			t.Errorf("archive avec un lien : %d", code)
		}
	})
}

func TestTransfertDossier(t *testing.T) {
	partout(t, access.FileRecv, func(t *testing.T, x *explo) {
		contenus := map[string]string{"d/a.txt": "un", "d/sous/é b.txt": "deux", "d/sous/encore/c": "trois"}
		for c, v := range contenus {
			x.ecrire(c, v)
		}
		x.ecrire("d/gros.bin", strings.Repeat("x", 1<<20+1))
		code, b, h := x.recevoir("d", true)
		if code != 200 || !strings.Contains(h.Get("Content-Disposition"), "d.zip") {
			t.Fatalf("archive : %d %s", code, b)
		}
		z, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
		if err != nil {
			t.Fatal(err)
		}
		lu := map[string]string{}
		for _, f := range z.File {
			r, err := f.Open()
			if err != nil {
				t.Fatal(err)
			}
			c, err := io.ReadAll(r)
			if err != nil {
				t.Fatal(err)
			}
			lu[f.Name] = string(c)
		}
		for c, v := range contenus {
			if lu[c] != v {
				t.Errorf("%s : %q, attendu %q", c, lu[c], v)
			}
			if x.journal("session.fichier", filepath.Base(c)+" »") != 1 {
				t.Errorf("%s absent du journal", c)
			}
		}
		if !strings.Contains(lu["_NON_RECUPERES.txt"], "d/gros.bin : fichier trop grand") {
			t.Errorf("fichier écarté non signalé : %v", lu["_NON_RECUPERES.txt"])
		}
	})
}

// TestTransfertDroits : le droit est exigé à chaque opération, dans chaque sens, et suit la session.
func TestTransfertDroits(t *testing.T) {
	partout(t, access.FileRecv, func(t *testing.T, x *explo) {
		x.ecrire("a.txt", "a")
		if code, corps := x.envoyer("", "b.txt", []byte("b"), false); code != 403 || !strings.Contains(corps, "droit d'envoi") {
			t.Errorf("envoi sans le droit : %d %s", code, corps)
		}
		if code, _ := x.json("/fichier/dossier", map[string]any{"S": x.s, "Chemin": "n"}); code != 403 {
			t.Errorf("dossier sans le droit : %d", code)
		}
		if x.journal("session.fichier_refuse", "droit d'envoi") != 2 {
			t.Error("refus absent du journal")
		}
		// Une autre session du portail, même de la même personne, ne peut pas se servir du jeton.
		mien := x.tok
		x.tok, _ = auth.NewSession(context.Background(), x.d, 1, auth.StageFull, "10.0.0.1")
		if code, _, _ := x.recevoir("a.txt", false); code != 410 {
			t.Errorf("jeton d'une autre session : %d", code)
		}
		if code, _ := x.json("/fichier/ouvrir", map[string]any{"Grant": 1, "Machine": 1}); code != 409 {
			t.Errorf("ouverture sans session vers la cible : %d", code)
		}
		x.json("/fichier/fermer", map[string]any{"S": x.s})
		x.tok = "faux"
		if code, _, _ := x.recevoir("a.txt", false); code != 401 {
			t.Errorf("sans session : %d", code)
		}
		x.tok = mien
		if code, b, _ := x.recevoir("a.txt", false); code != 200 {
			t.Fatalf("réception permise : %d %s", code, b)
		}
		// Droit retiré : refus immédiat, même si la session n'est pas encore coupée.
		x.exec(`UPDATE grants SET enabled=0 WHERE id=1`)
		if code, _, _ := x.recevoir("a.txt", false); code != 403 && code != 410 {
			t.Errorf("autorisation désactivée : %d", code)
		}
	})
}

// TestTransfertFinDeSession : l'explorateur meurt avec la session, quelle qu'en soit la fin.
func TestTransfertFinDeSession(t *testing.T) {
	partout(t, envoiEtReception, func(t *testing.T, x *explo) {
		x.exec(`UPDATE vnc_sessions SET kill=1`)
		for i := 0; ; i++ {
			if code, _ := x.lister(""); code == 410 {
				break
			} else if i > 300 {
				t.Fatalf("explorateur encore ouvert après la coupure : %d", code)
			}
			time.Sleep(10 * time.Millisecond)
		}
		x.g.ftMu.Lock()
		defer x.g.ftMu.Unlock()
		if len(x.g.seances) != 0 {
			t.Errorf("%d explorateurs restants", len(x.g.seances))
		}
	})
}

func TestTransfertPlafond(t *testing.T) {
	partout(t, envoiEtReception, func(t *testing.T, x *explo) {
		gros := bytes.Repeat([]byte("x"), 1<<20+1)
		if code, corps := x.envoyer("", "gros.bin", gros, false); code != 413 || !strings.Contains(corps, "plafond 1 Mio") {
			t.Errorf("envoi au-delà du plafond : %d %s", code, corps)
		}
		x.ecrire("gros.bin", string(gros))
		if code, b, _ := x.recevoir("gros.bin", false); code != 413 {
			t.Errorf("réception au-delà du plafond : %d %s", code, b)
		}
		if code, _, _ := x.recevoir("absent", false); code != 404 {
			t.Errorf("fichier absent : %d", code)
		}
		if code, _ := x.lister(""); code != 200 {
			t.Errorf("l'explorateur doit survivre à un refus : %d", code)
		}
		if x.journal("session.fichier_refuse", "plafond") != 2 {
			t.Error("refus absents du journal")
		}
	})
}

// TestTransfertAnnule : le navigateur s'en va pendant l'envoi. Rien ne reste, ni au dépôt ni sur la cible.
func TestTransfertAnnule(t *testing.T) {
	partout(t, envoiEtReception, func(t *testing.T, x *explo) {
		ctx, cancel := context.WithCancel(context.Background())
		pr, pw := io.Pipe()
		r, _ := http.NewRequestWithContext(ctx, "POST", x.srv.URL+"/fichier/envoi?s="+x.s+"&nom=a.bin", pr)
		r.Header.Set("Cookie", Cookie+"="+x.tok)
		fini := make(chan struct{})
		go func() {
			if rep, err := http.DefaultClient.Do(r); err == nil {
				rep.Body.Close()
			}
			close(fini)
		}()
		pw.Write(make([]byte, 5000))
		cancel()
		pw.CloseWithError(io.ErrUnexpectedEOF)
		<-fini
		for i := 0; x.journal("session.fichier_echec", "a.bin") == 0; i++ {
			if i > 300 {
				t.Fatal("annulation absente du journal")
			}
			time.Sleep(10 * time.Millisecond)
		}
		if n := compterFichiers(t, x.local); n != 0 {
			t.Errorf("%d fichier(s) sur la cible après annulation", n)
		}
		if code, _ := x.envoyer("", "b.txt", []byte("suite"), false); code != 200 {
			t.Errorf("l'explorateur doit rester utilisable : %d", code)
		}
	})
}

func TestTransfertDossierAutorise(t *testing.T) {
	e := setup(t)
	racine := t.TempDir()
	os.MkdirAll(filepath.Join(racine, "Echange"), 0o755)
	os.WriteFile(filepath.Join(racine, "Echange", "a.txt"), []byte("a"), 0o644)
	e.exec(`UPDATE machines SET port=?,dossier='C:\Echange' WHERE id=1`, e.cibleFTServie(func(c net.Conn) { rfbtest.Poste{Racine: racine}.Servir(c) }))
	e.transferts(envoiEtReception)
	defer e.sessionVNC().Close()
	code, out := e.ouvrirExplo()
	if code != 200 || out["racine"] != `C:\Echange` || out["plafond"] != float64(1<<20) {
		t.Fatalf("%d %v", code, out)
	}
	x := &explo{env: e, s: out["s"].(string)}
	if _, l := x.lister(""); len(l) != 1 || l["a.txt"] == nil {
		t.Errorf("contenu : %v", l)
	}
}

// TestTransfertRefusOuverture : chaque condition manquante a son propre message.
func TestTransfertRefusOuverture(t *testing.T) {
	racine := t.TempDir()
	for _, c := range []struct {
		nom, veut string
		code      int
		poste     func(e *env) int
		feats     access.Features
		cap       int64
	}{
		{"hors UltraVNC", "hors UltraVNC", 502, func(e *env) int { return e.cibleSimple() }, envoiEtReception, 1 << 20},
		{"transfert interdit sur le poste", "interdit", 502, func(e *env) int {
			return e.cibleFTServie(func(c net.Conn) { rfbtest.Poste{Racine: racine, Interdit: true}.Servir(c) })
		}, envoiEtReception, 1 << 20},
		{"sans aucun droit", "droit de réception", 403, func(e *env) int { return e.cibleSimple() }, access.Input, 1 << 20},
		{"coupé sur le serveur", "BASTION_FT_CAP", 403, func(e *env) int { return e.cibleSimple() }, envoiEtReception, 0},
	} {
		t.Run(c.nom, func(t *testing.T) {
			e := setup(t)
			e.exec(`UPDATE machines SET port=? WHERE id=1`, c.poste(e))
			e.transferts(c.feats)
			if c.cap == 0 {
				e.g.depot = nil
			}
			defer e.sessionVNC().Close()
			code, out := e.ouvrirExplo()
			if msg, _ := out["error"].(string); code != c.code || !strings.Contains(msg, c.veut) {
				t.Errorf("%d %q", code, msg)
			}
		})
	}
}
