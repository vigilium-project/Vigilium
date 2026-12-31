package portal

import (
	"bytes"
	"image"
	"image/png"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/vigilium-project/vigilium/internal/auth"
	"github.com/vigilium-project/vigilium/internal/fond"
	"github.com/vigilium-project/vigilium/internal/gateway"
)

// TestFondConnexionPublic : l'image du fond se sert sans authentification, en lecture seule, avec un
// type fixe et nosniff ; la page de connexion ne la référence que si elle existe.
func TestFondConnexionPublic(t *testing.T) {
	s := setup(t)
	s.user(1, 6, auth.StageFull)
	if w := s.do("", "GET", "/fond-connexion", ""); w.Code != http.StatusNotFound {
		t.Fatalf("sans fond : %d, attendu 404", w.Code)
	}
	if strings.Contains(s.do("", "GET", "/login", "").Body.String(), "/fond-connexion") {
		t.Error("page de connexion référence un fond absent")
	}
	contenu := []byte("\x89PNG\r\n\x1a\nfaux-contenu")
	s.exec(`INSERT INTO fond_connexion(id,type,image,maj) VALUES(1,'image/png',?,0)`, contenu)

	w := s.do("", "GET", "/fond-connexion", "")
	if w.Code != http.StatusOK || !bytes.Equal(w.Body.Bytes(), contenu) {
		t.Fatalf("fond non servi : %d", w.Code)
	}
	if w.Header().Get("Content-Type") != "image/png" || w.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("en-têtes : type %q, nosniff %q", w.Header().Get("Content-Type"), w.Header().Get("X-Content-Type-Options"))
	}
	if w := s.do("", "POST", "/fond-connexion", "x=1"); w.Code == http.StatusOK {
		t.Error("écriture acceptée sur la route du fond")
	}
	if !strings.Contains(s.do("", "GET", "/login", "").Body.String(), `src="/fond-connexion"`) {
		t.Error("page de connexion sans l'image du fond")
	}
}

// envoyerFond poste le formulaire du fond : une image (nil = remise par défaut), un motif et un code.
func (s *site) envoyerFond(jeton string, img []byte, motif, code string) *httptest.ResponseRecorder {
	var corps bytes.Buffer
	mp := multipart.NewWriter(&corps)
	if img == nil {
		mp.WriteField("do", "defaut")
	} else {
		fw, _ := mp.CreateFormFile("fichier", "fond.png")
		fw.Write(img)
	}
	mp.WriteField("motif", motif)
	mp.WriteField("code", code)
	mp.WriteField("facteur", "totp")
	mp.Close()
	r := httptest.NewRequest("POST", "https://bastion.test/fond", &corps)
	r.Header.Set("Origin", "https://bastion.test")
	r.Header.Set("Content-Type", mp.FormDataContentType())
	r.AddCookie(&http.Cookie{Name: gateway.Cookie, Value: jeton})
	w := httptest.NewRecorder()
	s.h.ServeHTTP(w, r)
	return w
}

// TestFondConnexionReglage : réglage réservé à l'administrateur complet, avec motif et facteur frais
// tranché par la passerelle ; tout refus laisse le fond en place inchangé ; un succès est réencodé et
// journalisé.
func TestFondConnexionReglage(t *testing.T) {
	s, _ := siteWeb(t)
	s.p.gw = &http.Client{Transport: fausse(func(r *http.Request) (*http.Response, error) { // seul le code 123456 passe
		b, _ := io.ReadAll(r.Body)
		w := httptest.NewRecorder()
		if r.URL.Path != "/totp/verify" || !strings.Contains(string(b), `"123456"`) {
			w.Code = http.StatusForbidden
		}
		io.WriteString(w.Body, "{}")
		return w.Result(), nil
	})}
	full := s.user(2, 6, auth.StageFull)
	simple := s.user(3, 1, auth.StageFull)
	ancien := []byte("\x89PNG\r\n\x1a\nancien")
	s.exec(`INSERT INTO fond_connexion(id,type,image,maj) VALUES(1,'image/png',?,0)`, ancien)

	var b bytes.Buffer
	if err := png.Encode(&b, image.NewRGBA(image.Rect(0, 0, 32, 20))); err != nil {
		t.Fatal(err)
	}
	valide := b.Bytes()
	enPlace := func() []byte {
		var img []byte
		s.d.QueryRow(`SELECT image FROM fond_connexion WHERE id=1`).Scan(&img)
		return img
	}

	for _, c := range []struct {
		nom, jeton, motif, code string
		img                     []byte
	}{
		{"sans droit complet", simple, "essai", "123456", valide},
		{"remise par défaut sans droit complet", simple, "essai", "123456", nil},
		{"sans motif", full, "", "123456", valide},
		{"code refusé", full, "essai", "000000", valide},
		{"remise par défaut, code refusé", full, "essai", "000000", nil},
		{"SVG déguisé", full, "essai", "123456", []byte(`<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`)},
		{"image trop grosse", full, "essai", "123456", bytes.Repeat([]byte("x"), fond.MaxFichier+200<<10)},
	} {
		t.Run("refusé : "+c.nom, func(t *testing.T) {
			s.envoyerFond(c.jeton, c.img, c.motif, c.code)
			if !bytes.Equal(enPlace(), ancien) {
				t.Error("fond modifié malgré le refus")
			}
			if n := s.nombre(`SELECT count(*) FROM audit WHERE event LIKE 'fond.connexion.%'`); n != 0 {
				t.Errorf("%d changement(s) journalisé(s) pour un refus", n)
			}
		})
	}

	if w := s.envoyerFond(full, valide, "charte", "123456"); w.Code != http.StatusSeeOther {
		t.Fatalf("fond valide : %d", w.Code)
	}
	if img := enPlace(); bytes.Equal(img, ancien) || !bytes.HasPrefix(img, []byte("\x89PNG")) {
		t.Error("fond valide non enregistré")
	}
	if n := s.nombre(`SELECT count(*) FROM audit WHERE event='fond.connexion.regle' AND detail LIKE '%motif : charte'`); n != 1 {
		t.Errorf("journal fond.connexion.regle : %d, attendu 1", n)
	}
	s.envoyerFond(full, nil, "retour", "123456")
	if n := countFond(s); n != 0 {
		t.Error("fond toujours présent après remise par défaut")
	}
	if n := s.nombre(`SELECT count(*) FROM audit WHERE event='fond.connexion.remis'`); n != 1 {
		t.Errorf("journal fond.connexion.remis : %d, attendu 1", n)
	}
}

func countFond(s *site) int {
	var n int
	s.d.QueryRow(`SELECT count(*) FROM fond_connexion`).Scan(&n)
	return n
}
