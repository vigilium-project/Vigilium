package gateway

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vigilium-project/vigilium/internal/db"
	"github.com/vigilium-project/vigilium/internal/vault"
)

// TestRoterCle : la rotation rescelle TOUS les secrets persistants sous la nouvelle clé. Ensuite la nouvelle
// clé ouvre tout et l'ancienne n'ouvre plus rien ; le contenu en clair est conservé ; le fichier des repères
// est effacé (re-ancrage au démarrage, comme après une restauration).
func TestRoterCle(t *testing.T) {
	ctx := context.Background()
	d, err := db.Open(filepath.Join(t.TempDir(), "b.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	exec := func(q string, a ...any) {
		t.Helper()
		if _, err := d.ExecContext(ctx, q, a...); err != nil {
			t.Fatalf("%s : %v", q, err)
		}
	}
	ancien, _ := vault.FromKey(vault.NewKey())

	secretCompte := []byte("mot-de-passe-cible")
	acctx := vault.AccountContext(1, "admin", "10.0.0.0/8")
	exec(`INSERT INTO accounts(id,name,username,networks,secret_enc,secret_pending_enc,coffre_fiche,coffre_sceau) VALUES(1,'c','admin','10.0.0.0/8',?,?,42,?)`,
		ancien.Seal(acctx, secretCompte),
		ancien.Seal(acctx, []byte("nouveau-en-cours")),
		ancien.Seal(vault.LienCoffreContext("https://tp", 1, "admin", "10.0.0.0/8", 42), []byte(preuveValeur)))
	exec(`UPDATE coffre SET actif=1,url='https://tp',empreinte='e',reseaux='10.0.0.0/8',login='bastion',secret_enc=? WHERE id=1`,
		ancien.Seal(vault.CoffreContext(true, "https://tp", "e", "10.0.0.0/8", "bastion"), []byte("cle-api")))
	exec(`INSERT INTO users(id,name,display,pw_hash,totp_enc,created) VALUES(1,'u','U','x',?,0)`,
		ancien.Seal(vault.TOTPContext(1), []byte("JBSWY3DP")))
	exec(`UPDATE smtp SET host='smtp.ex',port=587,security='starttls',username='u',password_enc=? WHERE id=1`,
		ancien.Seal(vault.SMTPContext("smtp.ex", 587, "starttls", "u"), []byte("mdp-smtp")))
	exec(`UPDATE plage_equipements SET reseaux='10.0.0.0/8',sceau=? WHERE id=1`,
		ancien.Seal(vault.PlageContext(), []byte("10.0.0.0/8")))
	cle := []byte("ssh-ed25519 AAAA")
	exec(`INSERT INTO machines(id,name,host,port,auth,allow_weak,kind,scheme) VALUES(1,'m','127.0.0.1',443,'none',0,'web','https')`)
	exec(`INSERT INTO ssh_host_keys(machine_id,algo,key,fingerprint,first_seen,valide_par,valide_le,sceau) VALUES(1,'ed25519',?,'fp',0,'alex',100,?)`,
		cle, ancien.Seal(vault.CleSSHContext(1, cle, "alex", 100), []byte(preuveValeur)))

	if _, err := ControlerCoffre(ctx, d, ancien); err != nil {
		t.Fatalf("l'ancienne clé devrait tout ouvrir avant rotation : %v", err)
	}

	rec := t.TempDir()
	if err := os.WriteFile(filepath.Join(rec, fichierReperes), []byte("repères"), 0o600); err != nil {
		t.Fatal(err)
	}

	nouveau, _ := vault.FromKey(vault.NewKey())
	n, err := RoterCle(ctx, d, ancien, nouveau, rec)
	if err != nil {
		t.Fatalf("RoterCle : %v", err)
	}
	if n != 8 { // 2 secrets de compte + lien TeamPass + coffre + TOTP + SMTP + plage + clé SSH
		t.Errorf("secrets re-scellés : %d, attendu 8", n)
	}
	if _, err := ControlerCoffre(ctx, d, nouveau); err != nil {
		t.Errorf("la nouvelle clé devrait tout ouvrir après rotation : %v", err)
	}
	if _, err := ControlerCoffre(ctx, d, ancien); err == nil || !strings.Contains(err.Error(), "aucun secret") {
		t.Errorf("l'ancienne clé ne devrait plus rien ouvrir : %v", err)
	}
	var box []byte
	if err := d.QueryRow(`SELECT secret_enc FROM accounts WHERE id=1`).Scan(&box); err != nil {
		t.Fatal(err)
	}
	if clair, err := nouveau.Open(acctx, box); err != nil || string(clair) != string(secretCompte) {
		t.Errorf("le secret de compte n'est pas conservé : %q %v", clair, err)
	}
	if _, err := os.Stat(filepath.Join(rec, fichierReperes)); !os.IsNotExist(err) {
		t.Errorf("repères non effacés après rotation : %v", err)
	}
}

// TestRoterCleMauvaiseAncienne : si l'ancienne clé donnée n'ouvre pas un secret, rien n'est changé.
func TestRoterCleMauvaiseAncienne(t *testing.T) {
	ctx := context.Background()
	d, err := db.Open(filepath.Join(t.TempDir(), "b.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	ancien, _ := vault.FromKey(vault.NewKey())
	avant := ancien.Seal(vault.TOTPContext(1), []byte("JBSWY3DP"))
	if _, err := d.ExecContext(ctx, `INSERT INTO users(id,name,display,pw_hash,totp_enc,created) VALUES(1,'u','U','x',?,0)`, avant); err != nil {
		t.Fatal(err)
	}
	autre, _ := vault.FromKey(vault.NewKey()) // PAS la clé qui a scellé
	nouveau, _ := vault.FromKey(vault.NewKey())
	if _, err := RoterCle(ctx, d, autre, nouveau, ""); err == nil {
		t.Fatal("rotation avec une mauvaise ancienne clé devrait échouer")
	}
	// La valeur en base est inchangée : l'ancienne (vraie) clé l'ouvre encore.
	var box []byte
	if err := d.QueryRow(`SELECT totp_enc FROM users WHERE id=1`).Scan(&box); err != nil {
		t.Fatal(err)
	}
	if clair, err := ancien.Open(vault.TOTPContext(1), box); err != nil || string(clair) != "JBSWY3DP" {
		t.Errorf("le secret a été modifié malgré l'échec : %q %v", clair, err)
	}
}
