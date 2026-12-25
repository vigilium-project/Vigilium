package gateway

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
)

// prepMaj prépare un env pour la mise à jour depuis le web : fonction activée, utilisateur
// administrateur complet, TOTP inscrit, et un dépôt temporaire avec (ou non) disponible.json. Rend
// l'env, le dossier de MAJ et le secret TOTP.
func prepMaj(t *testing.T, version string) (*env, string, string) {
	e := setup(t)
	e.g.MajWeb = true
	e.exec(`INSERT INTO role_perms VALUES(5,'full',2)`) // administrateur complet
	dir := t.TempDir()
	depot := filepath.Join(dir, "depot")
	if err := os.MkdirAll(depot, 0o755); err != nil {
		t.Fatal(err)
	}
	e.g.MajDisponible = filepath.Join(depot, "disponible.json")
	e.g.MajDemande = filepath.Join(dir, "demande.json")
	e.g.MajResultat = filepath.Join(dir, "resultat.json")
	if version != "" {
		ecrireJSON(t, e.g.MajDisponible, map[string]any{"version": version, "publiee": 1, "controle": 2})
	}
	return e, dir, e.enrolTOTP(1)
}

func ecrireJSON(t *testing.T, path string, v any) {
	t.Helper()
	b, _ := json.Marshal(v)
	if err := os.WriteFile(path, b, 0o644); err != nil {
		t.Fatal(err)
	}
}

func (e *env) postMaj(js string) (int, map[string]any) {
	e.t.Helper()
	req, err := http.NewRequest("POST", e.srv.URL+"/maj/demander", strings.NewReader(js))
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

func TestMajDemander(t *testing.T) {
	t.Run("succès : demande écrite (0640), journalisée", func(t *testing.T) {
		e, _, secret := prepMaj(t, "v1.1.0")
		code, _ := totp.GenerateCode(secret, time.Now())
		st, out := e.postMaj(`{"Version":"v1.1.0","Code":"` + code + `"}`)
		if st != 200 || out["ok"] != true || out["version"] != "v1.1.0" {
			t.Fatalf("attendu 200 ok v1.1.0, reçu %d %v", st, out)
		}
		b, err := os.ReadFile(e.g.MajDemande)
		if err != nil {
			t.Fatalf("demande.json absent : %v", err)
		}
		var dem struct {
			Version, Demandeur string
			Date               int64
		}
		if json.Unmarshal(b, &dem) != nil || dem.Version != "v1.1.0" || dem.Demandeur != "alex" || dem.Date == 0 {
			t.Fatalf("demande.json inattendu : %s", b)
		}
		if fi, _ := os.Stat(e.g.MajDemande); fi != nil && fi.Mode().Perm() != 0o640 {
			t.Errorf("demande.json en %v, attendu 0640", fi.Mode().Perm())
		}
		if e.compte("maj.demande") != 1 {
			t.Error("événement maj.demande absent")
		}
	})

	t.Run("fonction désactivée -> 403", func(t *testing.T) {
		e, _, secret := prepMaj(t, "v1.1.0")
		e.g.MajWeb = false
		code, _ := totp.GenerateCode(secret, time.Now())
		st, out := e.postMaj(`{"Version":"v1.1.0","Code":"` + code + `"}`)
		if st != 403 || out["error"] != "mise à jour depuis le web désactivée" {
			t.Fatalf("attendu 403 désactivée, reçu %d %v", st, out)
		}
	})

	t.Run("admin complet requis -> 403, aucune demande", func(t *testing.T) {
		e, _, secret := prepMaj(t, "v1.1.0")
		e.exec(`DELETE FROM role_perms WHERE perm='full'`)
		code, _ := totp.GenerateCode(secret, time.Now())
		st, out := e.postMaj(`{"Version":"v1.1.0","Code":"` + code + `"}`)
		if st != 403 {
			t.Fatalf("attendu 403 sans admin complet, reçu %d %v", st, out)
		}
		if _, err := os.Stat(e.g.MajDemande); err == nil {
			t.Error("demande écrite malgré l'absence de droit")
		}
	})

	t.Run("TOTP faux -> 401, aucune demande", func(t *testing.T) {
		e, _, _ := prepMaj(t, "v1.1.0")
		st, _ := e.postMaj(`{"Version":"v1.1.0","Code":"000000"}`)
		if st != 401 {
			t.Fatalf("attendu 401, reçu %d", st)
		}
		if _, err := os.Stat(e.g.MajDemande); err == nil {
			t.Error("demande écrite malgré un TOTP refusé")
		}
	})

	t.Run("aucune version disponible -> 409", func(t *testing.T) {
		e, _, secret := prepMaj(t, "") // pas de disponible.json
		code, _ := totp.GenerateCode(secret, time.Now())
		st, out := e.postMaj(`{"Version":"v1.1.0","Code":"` + code + `"}`)
		if st != 409 {
			t.Fatalf("attendu 409 sans version, reçu %d %v", st, out)
		}
	})

	t.Run("déjà en cours : demande présente -> 409", func(t *testing.T) {
		e, _, secret := prepMaj(t, "v1.1.0")
		ecrireJSON(t, e.g.MajDemande, map[string]any{"version": "v1.0.9", "demandeur": "x", "date": 1})
		code, _ := totp.GenerateCode(secret, time.Now())
		st, out := e.postMaj(`{"Version":"v1.1.0","Code":"` + code + `"}`)
		if st != 409 {
			t.Fatalf("attendu 409 (déjà en cours), reçu %d %v", st, out)
		}
	})

	t.Run("déjà en cours : résultat en_cours -> 409", func(t *testing.T) {
		e, _, secret := prepMaj(t, "v1.1.0")
		ecrireJSON(t, e.g.MajResultat, map[string]any{"version": "v1.1.0", "etat": "en_cours", "debut": time.Now().Unix()})
		code, _ := totp.GenerateCode(secret, time.Now())
		st, out := e.postMaj(`{"Version":"v1.1.0","Code":"` + code + `"}`)
		if st != 409 {
			t.Fatalf("attendu 409 (résultat en cours), reçu %d %v", st, out)
		}
	})

	t.Run("résultat en_cours périmé : ne bloque plus", func(t *testing.T) {
		e, _, secret := prepMaj(t, "v1.1.0")
		ecrireJSON(t, e.g.MajResultat, map[string]any{"version": "v1.1.0", "etat": "en_cours", "debut": time.Now().Add(-2 * time.Hour).Unix()})
		code, _ := totp.GenerateCode(secret, time.Now())
		if st, out := e.postMaj(`{"Version":"v1.1.0","Code":"` + code + `"}`); st != 200 {
			t.Fatalf("attendu 200, reçu %d %v", st, out)
		}
	})

	t.Run("demande jamais prise : message utile", func(t *testing.T) {
		e, _, secret := prepMaj(t, "v1.1.0")
		ecrireJSON(t, e.g.MajDemande, map[string]any{"version": "v1.1.0"})
		vieux := time.Now().Add(-time.Hour)
		os.Chtimes(e.g.MajDemande, vieux, vieux)
		code, _ := totp.GenerateCode(secret, time.Now())
		st, out := e.postMaj(`{"Version":"v1.1.0","Code":"` + code + `"}`)
		if msg, _ := out["error"].(string); st != 409 || !strings.Contains(msg, "bastion-version-installer.path") {
			t.Fatalf("reçu %d %v", st, out)
		}
	})

	t.Run("version changée depuis l'affichage, installée ou malformée -> 409, code non consommé", func(t *testing.T) {
		for _, c := range []struct{ dispo, vue, installee string }{
			{"v1.2.0", "v1.1.0", "v1.0.0"}, {"v1.1.0", "v1.1.0", "v1.1.0"},
			{"v1.1.0; id", "v1.1.0; id", "v1.0.0"}, {"../v1.1.0", "../v1.1.0", "v1.0.0"},
		} {
			e, _, secret := prepMaj(t, c.dispo)
			e.g.Version = c.installee
			code, _ := totp.GenerateCode(secret, time.Now())
			if st, out := e.postMaj(`{"Version":"` + c.vue + `","Code":"` + code + `"}`); st != 409 {
				t.Errorf("%v : attendu 409, reçu %d %v", c, st, out)
			}
			var pas int
			e.d.QueryRow(`SELECT totp_step FROM users WHERE id=1`).Scan(&pas)
			if pas != 0 {
				t.Errorf("%v : code TOTP consommé pour rien", c)
			}
		}
	})

	t.Run("journal en panne : aucune demande", func(t *testing.T) {
		e, _, secret := prepMaj(t, "v1.1.0")
		e.exec(`CREATE TRIGGER panne BEFORE INSERT ON audit BEGIN SELECT RAISE(ABORT,'panne'); END`)
		code, _ := totp.GenerateCode(secret, time.Now())
		if st, _ := e.postMaj(`{"Version":"v1.1.0","Code":"` + code + `"}`); st != 500 {
			t.Errorf("attendu 500, reçu %d", st)
		}
		if _, err := os.Stat(e.g.MajDemande); err == nil {
			t.Fatal("demande écrite sans trace au journal")
		}
	})
}
