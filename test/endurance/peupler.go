package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"strings"

	"github.com/vigilium-project/vigilium/internal/auth"
	"github.com/vigilium-project/vigilium/internal/db"
	"github.com/vigilium-project/vigilium/internal/vault"
)

// populate prépare un bastion d'essai réaliste. Les identifiants sont tirés au hasard à chaque fois.
func populate(ctx context.Context) {
	d := must(db.Open(filepath.Join(*dir, "data", "bastion.db")))
	key := must(vault.Load(filepath.Join(*dir, "key")))
	run := func(q string, a ...any) {
		if _, err := d.Exec(q, a...); err != nil {
			log.Fatal(q, err)
		}
	}
	type account struct{ Login, Password, TOTP, Role string }
	var out []account
	for i, u := range []struct {
		login, role string
		id          int
	}{{"technicien1", "Utilisateur", 5}, {"technicien2", "Utilisateur", 5}, {"technicien3", "Utilisateur", 5}, {"auditeur", "Auditeur", 4},
		{"gestionnaire", "Administrateur des accès", 1}, {"securite", "Responsable sécurité", 2}, {"patron", "Administrateur complet", 6}} {
		a := account{u.login, rand.Text(), rand.Text() + "ABCDEF", u.role} // 32 caractères base32 pour TOTP
		a.TOTP = a.TOTP[:32]
		run(`INSERT INTO users(id,name,display,pw_hash,totp_enc,totp_ok,must_change,created) VALUES(?,?,?,?,?,1,0,unixepoch())`,
			i+1, a.Login, strings.ToUpper(a.Login[:1])+a.Login[1:], must(auth.HashPassword(ctx, a.Password)), key.Seal(vault.TOTPContext(int64(i+1)), []byte(a.TOTP)))
		run(`INSERT INTO user_roles VALUES(?,?)`, i+1, u.id)
		out = append(out, a)
	}
	run(`INSERT INTO ugroups VALUES(1,'Techniciens'),(2,'Approbateurs'),(3,'Direction')`)
	run(`INSERT INTO ugroup_members VALUES(1,1),(1,2),(2,3),(2,6),(3,7)`)
	run(`INSERT INTO machines(id,name,host,port,auth,allow_weak) VALUES(1,'PC-ACCUEIL','127.0.0.1',?1,'vnc',0),(2,'PC-COMPTA','127.0.0.1',?1,'vnc',0),(3,'SRV-DIRECTION','127.0.0.1',?1,'vnc',0)`, *target)
	run(`INSERT INTO mgroups(id,name) VALUES(1,'Accueil'),(2,'Comptabilité'),(3,'Direction')`)
	run(`INSERT INTO mgroup_members VALUES(1,1),(2,2),(3,3)`)
	run(`INSERT INTO accounts(id,name,username,networks,secret_enc,secret_pending_enc) VALUES(1,'support-vnc','','127.0.0.0/16',?,NULL)`, key.Seal(vault.AccountContext(1, "", "127.0.0.0/16"),
		[]byte(strings.TrimSpace(string(must(os.ReadFile(filepath.Join(*dir, "vncpass"))))))))
	run(`INSERT INTO timeframes VALUES(3,'Fermée','0,0,0,0,0,0,0')`)
	run(`INSERT INTO grants(id,name,ugroup_id,mgroup_id,account_id,timeframe_id,features,need_reason,need_mfa) VALUES
 (1,'Accueil, contrôle',1,1,1,1,67,1,0),(2,'Accueil, lecture',1,1,1,1,0,0,0),
 (3,'Comptabilité',1,2,1,1,1,1,1),(4,'Accueil, hors horaire',1,1,1,3,1,0,0),(5,'Direction',3,3,1,1,67,1,0)`)
	b, _ := json.MarshalIndent(out, "", " ")
	if err := os.WriteFile(filepath.Join(*dir, "comptes.json"), b, 0o600); err != nil {
		log.Fatal(err)
	}
}
