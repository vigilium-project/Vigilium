package db

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"testing"
)

// Une base fraîche est créée à la version courante, avec la colonne de gel.
func TestMigrationFraiche(t *testing.T) {
	d, err := Open(filepath.Join(t.TempDir(), "b.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	var v int
	if err := d.QueryRow(`PRAGMA user_version`).Scan(&v); err != nil {
		t.Fatal(err)
	}
	if v != latestVersion {
		t.Fatalf("user_version %d, attendu %d", v, latestVersion)
	}
	if _, err := d.Exec(`INSERT INTO vnc_sessions(id,user_name,machine_name,account_name,grant_name,ip,features,reason,started) VALUES(1,'u','m','a','g','10.0.0.1',0,'',0)`); err != nil {
		t.Fatal(err)
	}
	var hold int
	if err := d.QueryRow(`SELECT hold FROM vnc_sessions WHERE id=1`).Scan(&hold); err != nil {
		t.Fatal(err)
	}
	if hold != 0 {
		t.Fatalf("hold par défaut %d, attendu 0", hold)
	}
}

// Une base déjà en version 1 (sans la colonne de gel) est migrée en place vers la version
// courante : ajout de la colonne de gel, de la table des clés d'hôte SSH, puis des tables
// par protocole (web, ssh, empreintes de certificat).
func TestMigrationV1VersV2(t *testing.T) {
	path := filepath.Join(t.TempDir(), "v1.db")
	raw, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	raw.SetMaxOpenConns(1)
	for _, q := range []string{
		`CREATE TABLE vnc_sessions(id INTEGER PRIMARY KEY, started INTEGER NOT NULL DEFAULT 0, ended INTEGER,
			recording TEXT NOT NULL DEFAULT '', kill INTEGER NOT NULL DEFAULT 0) STRICT`,
		`INSERT INTO vnc_sessions(id,ended,recording) VALUES(1,100,'r1.rec')`,
		// Table users en forme « ancienne » (sans auth_source) : les migrations récentes la
		// touchent, elle doit donc exister dans une base pré-migration réaliste.
		`CREATE TABLE users(
			id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE, display TEXT NOT NULL,
			pw_hash TEXT NOT NULL, must_change INTEGER NOT NULL DEFAULT 1,
			totp_enc BLOB, totp_ok INTEGER NOT NULL DEFAULT 0, totp_step INTEGER NOT NULL DEFAULT 0,
			pw_expires INTEGER NOT NULL DEFAULT 0,
			disabled INTEGER NOT NULL DEFAULT 0, created INTEGER NOT NULL) STRICT`,
		`INSERT INTO users(id,name,display,pw_hash,created) VALUES(1,'u1','U','x',0)`,
		// Table machines en forme « ancienne » (sans kind ni scheme) : la migration vers la version
		// 10 l'altère, elle doit donc exister dans une base pré-migration réaliste.
		`CREATE TABLE machines(
			id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE, host TEXT NOT NULL, port INTEGER NOT NULL,
			auth TEXT NOT NULL CHECK(auth IN('mslogon','vnc','none')), allow_weak INTEGER NOT NULL DEFAULT 0) STRICT`,
		`INSERT INTO machines(id,name,host,port,auth) VALUES(1,'m1','10.0.0.1',5900,'vnc')`,
		// Tables du socle (comptes, groupes, autorisations) : présentes depuis l'origine, non créées
		// par une migration. La reprise de la version 13 les interroge, elles doivent donc exister
		// dans une base pré-migration réaliste. Formes minimales suffisantes pour cette reprise.
		`CREATE TABLE accounts(id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, networks TEXT NOT NULL, secret_enc BLOB) STRICT`,
		`INSERT INTO accounts(id,name,networks,secret_enc) VALUES(1,'compte-mig','10.0.0.0/24',x'abcd')`,
		`CREATE TABLE mgroup_members(group_id INTEGER NOT NULL, machine_id INTEGER NOT NULL, PRIMARY KEY(group_id,machine_id)) STRICT`,
		`CREATE TABLE grants(id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, mgroup_id INTEGER NOT NULL, account_id INTEGER, timeframe_id INTEGER NOT NULL DEFAULT 1) STRICT`,
		`CREATE TABLE mgroups(id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE) STRICT`,
		`CREATE TABLE audit(id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, actor TEXT NOT NULL, ip TEXT NOT NULL,
			event TEXT NOT NULL, detail TEXT NOT NULL, prev TEXT NOT NULL, hash TEXT NOT NULL) STRICT`,
		`CREATE TABLE tickets(hash TEXT PRIMARY KEY, machine_id INTEGER NOT NULL, expires INTEGER NOT NULL) STRICT`,
		`PRAGMA user_version=1`,
	} {
		if _, err := raw.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	raw.Close()

	d, err := Open(path)
	if err != nil {
		t.Fatalf("migration : %v", err)
	}
	defer d.Close()
	var v int
	if err := d.QueryRow(`PRAGMA user_version`).Scan(&v); err != nil {
		t.Fatal(err)
	}
	if v != latestVersion {
		t.Fatalf("user_version après migration %d, attendu %d", v, latestVersion)
	}
	var hold int
	if err := d.QueryRow(`SELECT hold FROM vnc_sessions WHERE id=1`).Scan(&hold); err != nil {
		t.Fatalf("colonne hold absente après migration : %v", err)
	}
	if hold != 0 {
		t.Fatalf("hold de la ligne existante %d, attendu 0", hold)
	}
	// La migration suivante a créé la table des clés d'hôte SSH.
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM ssh_host_keys`).Scan(&n); err != nil {
		t.Fatalf("table ssh_host_keys absente après migration : %v", err)
	}
	// La migration suivante a créé les tables par protocole (web, ssh, empreintes), puis la table
	// des jetons de session web.
	for _, tbl := range []string{"machine_web", "machine_ssh", "machine_certs", "web_tokens", "web_handoff"} {
		if err := d.QueryRow(`SELECT count(*) FROM ` + tbl).Scan(&n); err != nil {
			t.Fatalf("table %s absente après migration : %v", tbl, err)
		}
	}
	// La migration vers la version 8 a ajouté la source d'authentification, par défaut 'local'
	// sur une ligne existante.
	var src string
	if err := d.QueryRow(`SELECT auth_source FROM users WHERE id=1`).Scan(&src); err != nil {
		t.Fatalf("colonne auth_source absente après migration : %v", err)
	}
	if src != "local" {
		t.Fatalf("auth_source par défaut %q, attendu \"local\"", src)
	}
	// La migration vers la version 9 a créé la table des clés FIDO2/WebAuthn.
	if err := d.QueryRow(`SELECT count(*) FROM webauthn_creds`).Scan(&n); err != nil {
		t.Fatalf("table webauthn_creds absente après migration : %v", err)
	}
	// La migration vers la version 10 a ajouté le type de cible et le protocole web ; une ligne
	// existante devient une cible VNC (kind='vnc', scheme='').
	var kind, scheme string
	var ultravnc int
	if err := d.QueryRow(`SELECT kind,scheme,ultravnc FROM machines WHERE id=1`).Scan(&kind, &scheme, &ultravnc); err != nil {
		t.Fatalf("colonnes kind/scheme/ultravnc absentes après migration : %v", err)
	}
	if kind != "vnc" || scheme != "" || ultravnc != 0 {
		t.Fatalf("type/scheme/ultravnc par défaut %q/%q/%d, attendu \"vnc\"/\"\"/0", kind, scheme, ultravnc)
	}
	// La migration vers la version 12 a créé la table des favoris (marque-page purement visuel).
	if err := d.QueryRow(`SELECT count(*) FROM favorites`).Scan(&n); err != nil {
		t.Fatalf("table favorites absente après migration : %v", err)
	}
	// La migration vers la version 13 a ajouté le lien cible -> compte (colonne account_id,
	// NULL tant que la cible n'est reliée à aucun compte).
	var acc sql.NullInt64
	if err := d.QueryRow(`SELECT account_id FROM machines WHERE id=1`).Scan(&acc); err != nil {
		t.Fatalf("colonne account_id absente après migration : %v", err)
	}
	if acc.Valid {
		t.Fatalf("cible sans autorisation reliée à un compte : %d", acc.Int64)
	}
	// La migration vers la version 14 a créé la table du déblocage exceptionnel hors plage horaire.
	if err := d.QueryRow(`SELECT count(*) FROM breakglass`).Scan(&n); err != nil {
		t.Fatalf("table breakglass absente après migration : %v", err)
	}
	// La migration vers la version 15 soumet les consoles web aux conditions de l'autorisation. Une
	// session déjà en base n'est pas une console web.
	for _, q := range []string{
		`SELECT count(reason)+count(mfa) FROM web_handoff`,
		`SELECT count(reason)+count(mfa)+count(last_seen)+count(session_id) FROM web_tokens`,
	} {
		if err := d.QueryRow(q).Scan(&n); err != nil {
			t.Fatalf("colonnes des consoles web absentes après migration : %v", err)
		}
	}
	if err := d.QueryRow(`SELECT web FROM vnc_sessions WHERE id=1`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("colonne web de la ligne existante : %d (%v), attendu 0", n, err)
	}
	// La migration vers la version 16 a ajouté la colonne d'attente de rotation (secret_pending_enc),
	// NULL par défaut, SANS toucher au secret courant d'une ligne existante.
	var cur, pend []byte
	if err := d.QueryRow(`SELECT secret_enc,secret_pending_enc FROM accounts WHERE id=1`).Scan(&cur, &pend); err != nil {
		t.Fatalf("colonne secret_pending_enc absente après migration : %v", err)
	}
	if pend != nil {
		t.Fatalf("secret_pending_enc d'une ligne existante non NULL après migration : %x", pend)
	}
	if string(cur) != "\xab\xcd" {
		t.Fatalf("secret_enc existant altéré par la migration : %x", cur)
	}
	// La migration vers la version 17 a ajouté l'adresse e-mail (vide par défaut sur une ligne
	// existante), les réglages SMTP (ligne unique, désactivée par défaut) et la table du code e-mail.
	var email string
	if err := d.QueryRow(`SELECT email FROM users WHERE id=1`).Scan(&email); err != nil {
		t.Fatalf("colonne email absente après migration : %v", err)
	}
	if email != "" {
		t.Fatalf("email par défaut %q d'une ligne existante, attendu vide", email)
	}
	// Le facteur de 2e authentification est 'totp' par défaut, et le sensible par e-mail interdit (0),
	// sur une ligne existante : la migration ne change le comportement d'aucun compte.
	var kindMFA string
	var sensible int
	if err := d.QueryRow(`SELECT mfa_kind,email_sensible FROM users WHERE id=1`).Scan(&kindMFA, &sensible); err != nil {
		t.Fatalf("colonnes mfa_kind/email_sensible absentes après migration : %v", err)
	}
	if kindMFA != "totp" || sensible != 0 {
		t.Fatalf("facteur par défaut %q/%d d'une ligne existante, attendu \"totp\"/0", kindMFA, sensible)
	}
	var en, port int
	if err := d.QueryRow(`SELECT enabled,port FROM smtp WHERE id=1`).Scan(&en, &port); err != nil {
		t.Fatalf("table smtp absente ou sans ligne unique après migration : %v", err)
	}
	if en != 0 || port != 587 {
		t.Fatalf("réglages SMTP par défaut enabled=%d port=%d, attendu 0 et 587", en, port)
	}
	if err := d.QueryRow(`SELECT count(*) FROM email_codes`).Scan(&n); err != nil {
		t.Fatalf("table email_codes absente après migration : %v", err)
	}
	// La migration vers la version 18 a créé la plage des équipements, jamais réglée (sceau NULL), et le
	// fond de la page de connexion, sans image : une mise à jour ne change rien à ce qui marchait.
	var plage string
	var sceau []byte
	if err := d.QueryRow(`SELECT reseaux,sceau FROM plage_equipements WHERE id=1`).Scan(&plage, &sceau); err != nil {
		t.Fatalf("table plage_equipements absente ou sans ligne unique après migration : %v", err)
	}
	if plage != "" || sceau != nil {
		t.Fatalf("plage des équipements par défaut %q/%x, attendue vide et non scellée", plage, sceau)
	}
	if err := d.QueryRow(`SELECT count(*) FROM fond_connexion`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("fond_connexion après migration : %d ligne(s) (%v), attendu 0", n, err)
	}
	// La migration vers la version 27 a ajouté le chiffrement VNC en option, désactivé par défaut
	// sur une ligne existante : le flux reste en clair tant que l'administrateur ne l'active pas.
	var chiffre int
	if err := d.QueryRow(`SELECT vnc_chiffre FROM machines WHERE id=1`).Scan(&chiffre); err != nil {
		t.Fatalf("colonne vnc_chiffre absente après migration : %v", err)
	}
	if chiffre != 0 {
		t.Fatalf("vnc_chiffre par défaut %d d'une ligne existante, attendu 0", chiffre)
	}
}

// La reprise de la version 13 relie une cible à son compte quand une seule valeur la dessert, et
// laisse à NULL une cible desservie par plusieurs comptes ou par aucune autorisation.
func TestLienCompteCible(t *testing.T) {
	d, err := Open(filepath.Join(t.TempDir(), "b.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	for _, q := range []string{
		`INSERT INTO accounts(id,name,networks) VALUES(1,'a1','10.0.0.0/16'),(2,'a2','10.1.0.0/16')`,
		`INSERT INTO ugroups(id,name) VALUES(1,'ug')`,
		`INSERT INTO mgroups(id,name) VALUES(1,'g1'),(2,'g2'),(3,'g3')`,
		`INSERT INTO machines(id,name,host,port,auth) VALUES(1,'m1','10.0.0.1',22,'none'),(2,'m2','10.0.0.2',22,'none'),(3,'m3','10.0.0.3',22,'none')`,
		// m1 dans g1 ; m2 dans g2 ET g3 ; m3 dans aucun groupe.
		`INSERT INTO mgroup_members(group_id,machine_id) VALUES(1,1),(2,2),(3,2)`,
		// g1 -> compte 1 (m1 : un seul compte). g2 -> compte 1, g3 -> compte 2 (m2 : deux comptes).
		`INSERT INTO grants(name,ugroup_id,mgroup_id,account_id,timeframe_id) VALUES('x1',1,1,1,1),('x2',1,2,1,1),('x3',1,3,2,1)`,
	} {
		if _, err := d.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := d.Exec(backfillLienCompte); err != nil {
		t.Fatalf("reprise : %v", err)
	}
	var a1 sql.NullInt64
	d.QueryRow(`SELECT account_id FROM machines WHERE id=1`).Scan(&a1)
	if !a1.Valid || a1.Int64 != 1 {
		t.Fatalf("m1 : attendu compte 1 relié, obtenu %v", a1)
	}
	var a2, a3 sql.NullInt64
	d.QueryRow(`SELECT account_id FROM machines WHERE id=2`).Scan(&a2)
	d.QueryRow(`SELECT account_id FROM machines WHERE id=3`).Scan(&a3)
	if a2.Valid {
		t.Fatalf("m2 desservie par deux comptes : devrait rester NULL, obtenu %d", a2.Int64)
	}
	if a3.Valid {
		t.Fatalf("m3 sans autorisation : devrait rester NULL, obtenu %d", a3.Int64)
	}
}

// Une copie est complète (journal WAL compris), privée, garde la version de schéma, et n'écrase
// jamais un fichier existant. Une source absente est une erreur, pas une base vide.
func TestBackup(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	src, dest := filepath.Join(dir, "b.db"), filepath.Join(dir, "sauv.db")
	d, err := Open(src)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close() // la base reste ouverte pendant la copie : la ligne n'est que dans le WAL
	if _, err := d.Exec(`INSERT INTO users(id,name,display,pw_hash,created) VALUES(1,'u1','U','x',0)`); err != nil {
		t.Fatal(err)
	}
	if err := Backup(ctx, src, dest); err != nil {
		t.Fatalf("sauvegarde : %v", err)
	}
	if st, err := os.Stat(dest); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("droits de la copie : %v %v, attendu 0600", st.Mode(), err)
	}
	c, err := sql.Open("sqlite", "file:"+dest+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	var n, v int
	if err := c.QueryRow(`SELECT count(*) FROM users`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("la copie contient %d utilisateurs (%v), attendu 1", n, err)
	}
	if err := c.QueryRow(`PRAGMA user_version`).Scan(&v); err != nil || v != latestVersion {
		t.Fatalf("version de schéma de la copie : %d (%v), attendu %d", v, err, latestVersion)
	}
	if err := Backup(ctx, src, dest); err == nil {
		t.Fatal("une destination existante devrait être refusée")
	}
	// Une base abîmée ne doit pas donner une sauvegarde d'apparence saine.
	abimee, copie := filepath.Join(dir, "abimee.db"), filepath.Join(dir, "copie.db")
	b, err := os.ReadFile(dest)
	if err != nil {
		t.Fatal(err)
	}
	for i := len(b) / 2; i < len(b)/2+8192 && i < len(b); i++ {
		b[i] ^= 0xff
	}
	if err := os.WriteFile(abimee, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Backup(ctx, abimee, copie); err == nil {
		t.Error("une base abîmée devrait être refusée")
	}
	if _, err := os.Stat(copie); !os.IsNotExist(err) {
		t.Error("une sauvegarde ratée ne doit laisser aucun fichier")
	}
	absente, vide := filepath.Join(dir, "absente.db"), filepath.Join(dir, "vide.db")
	if err := Backup(ctx, absente, vide); err == nil {
		t.Fatal("une source absente devrait être refusée")
	}
	for _, f := range []string{absente, vide} {
		if _, err := os.Stat(f); !os.IsNotExist(err) {
			t.Errorf("%s ne devrait pas avoir été créé", filepath.Base(f))
		}
	}
}
