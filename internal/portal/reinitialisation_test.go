package portal

import (
	"context"
	"testing"

	"github.com/vigilium-project/vigilium/internal/auth"
)

// TestReinitialisationEfaceFIDO2 : remettre un compte à l'état initial (ResetUser, aussi appelé par la
// commande user-reset) efface TOUS ses facteurs : TOTP, clés FIDO2 et sessions ouvertes. Une clé FIDO2
// restée après la réinitialisation permettrait à l'ancien détenteur de se reconnecter.
func TestReinitialisationEfaceFIDO2(t *testing.T) {
	s := setup(t)
	s.user(1, 1, auth.StageFull) // compte et session ouverte
	if _, err := s.d.Exec(`INSERT INTO webauthn_creds(user_id,cred_id,cred_json,name,created) VALUES(1,?,?,'clé test',0)`, []byte{1, 2, 3}, []byte("{}")); err != nil {
		t.Fatal(err)
	}
	tx, err := s.d.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := ResetUser(context.Background(), tx, 1, "hash-provisoire"); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	var fido, sessions int
	s.d.QueryRow(`SELECT count(*) FROM webauthn_creds WHERE user_id=1`).Scan(&fido)
	s.d.QueryRow(`SELECT count(*) FROM web_sessions WHERE user_id=1`).Scan(&sessions)
	if fido != 0 {
		t.Errorf("clés FIDO2 encore présentes après réinitialisation : %d", fido)
	}
	if sessions != 0 {
		t.Errorf("sessions encore ouvertes après réinitialisation : %d", sessions)
	}
}
