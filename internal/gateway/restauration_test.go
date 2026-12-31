package gateway

import (
	"bytes"
	"context"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/vigilium-project/vigilium/internal/access"
	"github.com/vigilium-project/vigilium/internal/auth"
	"github.com/vigilium-project/vigilium/internal/db"
	"github.com/vigilium-project/vigilium/internal/vault"
)

// Restauration réelle : l'ancien serveur n'existe plus, il ne reste que la sauvegarde de la base, les
// enregistrements et la clé gardée hors ligne. Sur un serveur neuf, la personne passe son code, se connecte à
// la cible avec le mot de passe du coffre, et l'enregistrement d'avant la perte se relit.
func TestRestaurationAvecCleHorsLigne(t *testing.T) {
	ctx, horsLigne := context.Background(), t.TempDir()
	cle, sauvegarde := filepath.Join(horsLigne, "vault-key"), filepath.Join(horsLigne, "bastion.db")
	if err := os.WriteFile(cle, []byte(vault.NewKey()+"\n"), 0o400); err != nil {
		t.Fatal(err)
	}
	terminal := func(e *env, code string) string {
		e.t.Helper()
		n, out := e.g.demander(e.t, e.tok, "/acces/ouvrir", map[string]any{"Machine": 1, "Grant": 1, "Code": code})
		if n != 200 {
			e.t.Fatalf("accès : %d %v", n, out)
		}
		ws, _, err := e.dialSSH(out["jeton"].(string))
		if err != nil {
			e.t.Fatal(err)
		}
		c := websocket.NetConn(ctx, ws, websocket.MessageBinary)
		defer c.Close()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		c.Write([]byte("avant la perte\n"))
		var vu strings.Builder
		for b := make([]byte, 256); !strings.HasSuffix(vu.String(), "avant la perte\n"); {
			n, err := c.Read(b)
			if err != nil {
				e.t.Fatalf("terminal : %v (affiché : %q)", err, vu.String())
			}
			vu.Write(b[:n])
		}
		return vu.String()
	}

	// L'ancien serveur.
	avant := setup(t)
	var err error
	if avant.g.Vault, err = vault.Load(cle); err != nil {
		t.Fatal(err)
	}
	port := sshEchoServeur(t, "svc", "mot-de-passe-cible")
	avant.cibleSSH(port, "svc", "mot-de-passe-cible", "127.0.0.0/8", access.SSHShell|access.Input)
	avant.exec(`UPDATE grants SET need_mfa=1`)
	code := avant.g.totpEssai(t)
	terminal(avant, code(-30*time.Second))
	avant.attendre(t, `SELECT count(*) FROM vnc_sessions WHERE ended IS NOT NULL`, 1)
	var hote []byte
	if err := avant.d.QueryRow(`SELECT key FROM ssh_host_keys`).Scan(&hote); err != nil {
		t.Fatal(err)
	}
	avant.exec(`UPDATE ssh_host_keys SET valide_par='alex',valide_le=7,sceau=?`, avant.g.sceller(vault.CleSSHContext(1, hote, "alex", 7)))
	avant.exec(`UPDATE smtp SET password_enc=?`, avant.g.Vault.Seal(vault.SMTPContext("", 587, "starttls", ""), []byte("mdp-smtp")))
	avant.exec(`UPDATE plage_equipements SET reseaux='127.0.0.0/8',sceau=?`, avant.g.Vault.Seal(vault.PlageContext(), []byte("127.0.0.0/8")))
	avant.exec(`UPDATE coffre SET url='https://t',login='b',secret_enc=?`, avant.g.Vault.Seal(vault.CoffreContext(false, "https://t", "", "", "b"), []byte("{}")))
	avant.exec(`INSERT INTO accounts(id,name,username,networks,coffre_fiche,coffre_sceau) VALUES(2,'relié','svc','192.0.2.0/24',12,?)`,
		avant.g.sceller(vault.LienCoffreContext("https://t", 2, "svc", "192.0.2.0/24", 12)))
	if err := db.Backup(ctx, avant.chemin(), sauvegarde); err != nil {
		t.Fatal(err)
	}
	if err := os.CopyFS(filepath.Join(horsLigne, "recordings"), os.DirFS(avant.g.RecDir)); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(horsLigne, "recordings"), 0o700); err != nil {
		t.Fatal(err)
	}
	avant.srv.Close()
	avant.g.Wait(5 * time.Second)
	avant.d.Close()

	// Le serveur neuf : rien d'autre que les trois éléments sauvegardés.
	neuf := filepath.Join(t.TempDir(), "bastion.db")
	b, err := os.ReadFile(sauvegarde)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(neuf, b, 0o600); err != nil {
		t.Fatal(err)
	}
	d, err := db.Open(neuf)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	v, err := vault.Load(cle)
	if err != nil {
		t.Fatal(err)
	}
	apres := &env{t: t, d: d, g: &Gateway{DB: d, Vault: v, RecDir: filepath.Join(horsLigne, "recordings"), AllowLoopback: true, Poll: 30 * time.Millisecond}}
	apres.srv = httptest.NewServer(apres.g.Handler())
	t.Cleanup(apres.srv.Close)
	if apres.tok, err = auth.NewSession(ctx, d, 1, auth.StageFull, "10.0.0.1"); err != nil {
		t.Fatal(err)
	}
	bilan, err := ControlerCoffre(ctx, d, v)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range bilan {
		if veut := map[bool]int{true: 0, false: 1}[s.Nom == "mots de passe en cours de changement"]; s.Lisibles != veut {
			t.Errorf("%s : %d lisible(s), attendu %d", s.Nom, s.Lisibles, veut)
		}
	}
	if vu := terminal(apres, code(0)); strings.Contains(vu, "Attention") {
		t.Errorf("la clé SSH validée avant la perte ne l'est plus : %q", vu)
	}
	if reseaux, _, err := apres.g.plageEquipements(ctx); err != nil || reseaux != "127.0.0.0/8" {
		t.Errorf("plage restaurée : %q %v", reseaux, err)
	}
	var nom string
	if err := d.QueryRow(`SELECT recording FROM vnc_sessions ORDER BY id`).Scan(&nom); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(apres.g.RecDir, nom))
	if err != nil {
		t.Fatal(err)
	}
	var film []byte
	if err := v.Replay(nom, bytes.NewReader(raw), func(b []byte) error { film = append(film, b...); return nil }); err != nil || !bytes.Contains(film, []byte("avant la perte")) {
		t.Errorf("enregistrement d'avant la perte : %v", err)
	}

	// Une autre clé, une fiche modifiée ou une base sans secret ne passent pas pour une bonne sauvegarde.
	autre, _ := vault.FromKey(vault.NewKey())
	if _, err := ControlerCoffre(ctx, d, autre); err == nil || !strings.Contains(err.Error(), "pas la bonne clé") {
		t.Errorf("autre clé : %v", err)
	}
	apres.exec(`UPDATE accounts SET networks='0.0.0.0/0' WHERE id=1`)
	if _, err := ControlerCoffre(ctx, d, v); err == nil || !strings.Contains(err.Error(), "1 secret(s) illisible(s)") {
		t.Errorf("fiche modifiée : %v", err)
	}
	if _, err := ControlerCoffre(ctx, setup(t).d, v); !errors.Is(err, ErrCoffreVide) {
		t.Errorf("base sans secret : %v", err)
	}
}

// chemin rend le fichier de la base de l'essai.
func (e *env) chemin() (f string) {
	e.t.Helper()
	if err := e.d.QueryRow(`SELECT file FROM pragma_database_list WHERE name='main'`).Scan(&f); err != nil {
		e.t.Fatal(err)
	}
	return f
}
