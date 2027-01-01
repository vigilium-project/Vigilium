package gateway

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"

	"github.com/vigilium-project/vigilium/internal/vault"
)

// prepRehome : cible SSH (compte relié, secret « ancien », réseaux 127.0.0.0/8), droit d'édition des
// cibles, TOTP inscrit pour alex.
func prepRehome(t *testing.T) (*env, string) {
	e := setup(t)
	e.exec(`INSERT INTO role_perms VALUES(5,'targets',2),(5,'accounts',2)`)
	e.cibleRotation(1, "svc", "ancien", "127.0.0.0/8")
	return e, e.enrolTOTP(1)
}

// rehome envoie une demande d'adresse avec un code TOTP frais (remise à zéro du pas pour ne pas être
// refusé en rejeu d'un code déjà utilisé dans la même fenêtre).
func (e *env) rehome(secret string, champs map[string]string) (int, map[string]any) {
	e.t.Helper()
	e.g.oublierCodes(e.t)
	code, _ := totp.GenerateCode(secret, time.Now())
	in := map[string]any{"Machine": 1, "Code": code, "Motif": "changement d'adresse"}
	for k, v := range champs {
		in[k] = v
	}
	js, _ := json.Marshal(in)
	req, err := http.NewRequest("POST", e.srv.URL+"/target/rehome", strings.NewReader(string(js)))
	if err != nil {
		e.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Cookie", Cookie+"="+e.tok)
	req.Header.Set("X-Bastion-Client", "10.0.0.1")
	r, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer r.Body.Close()
	var out map[string]any
	json.NewDecoder(r.Body).Decode(&out)
	return r.StatusCode, out
}

// etatCible relit l'adresse de la cible, les réseaux du compte et le secret scellé.
func (e *env) etatCible(t *testing.T) (host, networks string, secretLisible string) {
	t.Helper()
	var box []byte
	e.d.QueryRow(`SELECT host FROM machines WHERE id=1`).Scan(&host)
	e.d.QueryRow(`SELECT networks,secret_enc FROM accounts WHERE id=1`).Scan(&networks, &box)
	if box != nil {
		if plain, err := e.g.Vault.Open(vault.AccountContext(1, "svc", networks), box); err == nil {
			secretLisible = string(plain)
		}
	}
	return
}

func TestRehome(t *testing.T) {
	t.Run("sans facteur frais : aucun changement, ni adresse ni réseaux ni secret", func(t *testing.T) {
		e, _ := prepRehome(t)
		st, _ := e.rehome("ABCDEFGHIJKLMNOP", map[string]string{"Host": "10.0.0.5", "Nets": "10.0.0.0/24"})
		if st == 200 {
			t.Fatalf("changement accepté sans facteur frais : %d", st)
		}
		h, n, sec := e.etatCible(t)
		if h != "127.0.0.1" || n != "127.0.0.0/8" || sec != "ancien" {
			t.Errorf("état modifié malgré le refus : hôte %q, réseaux %q, secret lisible %q", h, n, sec)
		}
	})

	t.Run("succès : adresse, réseaux et secret re-scellés pour la nouvelle adresse, journalisé", func(t *testing.T) {
		e, secret := prepRehome(t)
		st, out := e.rehome(secret, map[string]string{"Host": "10.0.0.5", "Nets": "10.0.0.0/24", "Secret": "ancien"})
		if st != 200 {
			t.Fatalf("attendu 200, reçu %d %v", st, out)
		}
		h, n, sec := e.etatCible(t)
		if h != "10.0.0.5" || n != "10.0.0.0/24" {
			t.Errorf("adresse ou réseaux non mis à jour : hôte %q, réseaux %q", h, n)
		}
		if sec != "ancien" {
			t.Errorf("secret non re-scellé pour les nouveaux réseaux : lisible %q", sec)
		}
		var nb int
		e.d.QueryRow(`SELECT count(*) FROM audit WHERE event='cible.adresse_changee' AND detail LIKE '%motif : changement d''adresse'`).Scan(&nb)
		if nb != 1 {
			t.Errorf("journal cible.adresse_changee = %d, attendu 1", nb)
		}
	})

	t.Run("adresse IP sans réseau : son propre /32 ; boucle locale toujours refusée", func(t *testing.T) {
		e, secret := prepRehome(t)
		if st, out := e.rehome(secret, map[string]string{"Host": "10.0.0.7", "Secret": "ancien"}); st != 200 || out["nets"] != "10.0.0.7/32" {
			t.Errorf("sans réseau : %d %v, attendu 200 et 10.0.0.7/32", st, out)
		}
		e2, secret2 := prepRehome(t)
		if st, _ := e2.rehome(secret2, map[string]string{"Host": "127.0.0.2", "Nets": "127.0.0.0/8"}); st != 400 {
			t.Errorf("boucle locale acceptée : %d", st)
		}
	})

	cas := []struct {
		nom    string
		champs map[string]string
	}{
		{"nom DNS sans réseau explicite", map[string]string{"Host": "poste.exemple.lan"}},
		{"adresse hors des réseaux indiqués", map[string]string{"Host": "10.0.1.5", "Nets": "10.0.0.0/24"}},
		{"réseau trop large", map[string]string{"Host": "10.0.0.5", "Nets": "10.0.0.0/8"}},
		{"adresse inchangée", map[string]string{"Host": "127.0.0.1"}},
	}
	for _, c := range cas {
		t.Run("refusé : "+c.nom, func(t *testing.T) {
			e, secret := prepRehome(t)
			if st, out := e.rehome(secret, c.champs); st != 400 {
				t.Errorf("attendu 400, reçu %d %v", st, out)
			}
			if h, n, sec := e.etatCible(t); h != "127.0.0.1" || n != "127.0.0.0/8" || sec != "ancien" {
				t.Errorf("état modifié : %q %q %q", h, n, sec)
			}
		})
	}

	t.Run("refusé : rotation de mot de passe en attente", func(t *testing.T) {
		e, secret := prepRehome(t)
		e.exec(`UPDATE accounts SET secret_pending_enc=? WHERE id=1`, e.g.Vault.Seal(vault.AccountContext(1, "svc", "127.0.0.0/8"), []byte("nouveau")))
		if st, _ := e.rehome(secret, map[string]string{"Host": "10.0.0.5", "Nets": "10.0.0.0/24", "Secret": "ancien"}); st != 409 {
			t.Errorf("attendu 409, reçu %d", st)
		}
		if h, _, _ := e.etatCible(t); h != "127.0.0.1" {
			t.Errorf("hôte modifié pendant une rotation : %q", h)
		}
	})

	t.Run("refusé : compte partagé avec une autre cible", func(t *testing.T) {
		e, secret := prepRehome(t)
		e.exec(`INSERT INTO machines(id,name,host,port,auth,allow_weak,kind,account_id) VALUES(3,'AUTRE-SSH','127.0.0.9',22,'none',0,'ssh',1)`)
		if st, _ := e.rehome(secret, map[string]string{"Host": "10.0.0.5", "Nets": "10.0.0.0/24", "Secret": "ancien"}); st != 409 {
			t.Errorf("attendu 409 (compte partagé), reçu %d", st)
		}
	})

	for _, perm := range []string{"targets", "accounts"} {
		t.Run("droit d'édition exigé : "+perm, func(t *testing.T) {
			e, secret := prepRehome(t)
			e.exec(`DELETE FROM role_perms WHERE role_id=5 AND perm=?`, perm)
			if st, _ := e.rehome(secret, map[string]string{"Host": "10.0.0.5", "Nets": "10.0.0.0/24"}); st != 403 {
				t.Errorf("attendu 403 sans droit, reçu %d", st)
			}
			if h, _, _ := e.etatCible(t); h != "127.0.0.1" {
				t.Errorf("adresse modifiée sans droit : %q", h)
			}
		})
	}
}
