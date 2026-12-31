package gateway

import (
	"bytes"
	"encoding/json"
	"image"
	"image/png"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
)

func pngPetit(t *testing.T) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := png.Encode(&b, image.NewRGBA(image.Rect(0, 0, 32, 20))); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// postFond envoie une demande de fond avec un code TOTP frais (pas remis à zéro ici : le code est
// celui de l'instant, et chaque test a son propre environnement).
func (e *env) postFond(secret string, champs map[string]any) (int, map[string]any) {
	e.t.Helper()
	e.exec(`UPDATE users SET totp_step=0 WHERE id=1`)
	in := map[string]any{"Motif": "fond de test"}
	if secret != "" {
		code, _ := totp.GenerateCode(secret, time.Now())
		in["Code"] = code
	}
	for k, v := range champs {
		in[k] = v
	}
	js, _ := json.Marshal(in)
	req, err := http.NewRequest("POST", e.srv.URL+"/fond/definir", strings.NewReader(string(js)))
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

func (e *env) fondEnPlace() (typ string, n int) {
	e.d.QueryRow(`SELECT count(*) FROM fond_connexion`).Scan(&n)
	e.d.QueryRow(`SELECT coalesce(type,'') FROM fond_connexion WHERE id=1`).Scan(&typ)
	return
}

func TestFondDefinir(t *testing.T) {
	t.Run("réservé à l'administrateur complet", func(t *testing.T) {
		e := setup(t)
		secret := e.enrolTOTP(1)
		if st, _ := e.postFond(secret, map[string]any{"Image": pngPetit(t)}); st != 403 {
			t.Fatalf("sans droit complet : %d, attendu 403", st)
		}
		if _, n := e.fondEnPlace(); n != 0 {
			t.Error("fond écrit sans droit complet")
		}
	})

	t.Run("sans code frais : refus, rien écrit", func(t *testing.T) {
		e := setup(t)
		e.exec(`INSERT INTO role_perms VALUES(5,'full',2)`)
		e.enrolTOTP(1)
		if st, _ := e.postFond("", map[string]any{"Image": pngPetit(t)}); st == 200 {
			t.Fatalf("fond accepté sans code frais : %d", st)
		}
		if _, n := e.fondEnPlace(); n != 0 {
			t.Error("fond écrit sans code frais")
		}
	})

	t.Run("faux déguisé en PNG : refus, rien écrit", func(t *testing.T) {
		e := setup(t)
		e.exec(`INSERT INTO role_perms VALUES(5,'full',2)`)
		secret := e.enrolTOTP(1)
		svg := []byte(`<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`)
		if st, _ := e.postFond(secret, map[string]any{"Image": svg}); st != 400 {
			t.Fatalf("SVG accepté : %d", st)
		}
		if _, n := e.fondEnPlace(); n != 0 {
			t.Error("SVG enregistré")
		}
	})

	t.Run("succès, journalisé, puis remise par défaut", func(t *testing.T) {
		e := setup(t)
		e.exec(`INSERT INTO role_perms VALUES(5,'full',2)`)
		secret := e.enrolTOTP(1)
		if st, out := e.postFond(secret, map[string]any{"Image": pngPetit(t)}); st != 200 || out["type"] != "image/png" {
			t.Fatalf("fond valide refusé : %d %v", st, out)
		}
		if typ, n := e.fondEnPlace(); n != 1 || typ != "image/png" {
			t.Fatalf("fond non enregistré : %d, type %q", n, typ)
		}
		var nb int
		e.d.QueryRow(`SELECT count(*) FROM audit WHERE event='fond.connexion.regle'`).Scan(&nb)
		if nb != 1 {
			t.Errorf("journal fond.connexion.regle = %d, attendu 1", nb)
		}
		if st, _ := e.postFond(secret, map[string]any{"Reset": true}); st != 200 {
			t.Fatalf("remise par défaut refusée : %d", st)
		}
		if _, n := e.fondEnPlace(); n != 0 {
			t.Error("fond toujours présent après remise par défaut")
		}
	})
}
