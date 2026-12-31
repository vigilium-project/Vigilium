package portal

import (
	"bytes"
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
	png := []byte("\x89PNG\r\n\x1a\nfaux-contenu")
	s.exec(`INSERT INTO fond_connexion(id,type,image,maj) VALUES(1,'image/png',?,0)`, png)

	w := s.do("", "GET", "/fond-connexion", "")
	if w.Code != http.StatusOK || !bytes.Equal(w.Body.Bytes(), png) {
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

// TestFondConnexionReglage : réglage réservé à l'administrateur complet, rien n'est écrit sans lui, et
// un envoi trop gros est refusé avant tout traitement.
func TestFondConnexionReglage(t *testing.T) {
	s := setup(t)
	s.user(1, 1, auth.StageFull) // rôle sans droit complet
	s.user(2, 6, auth.StageFull) // administrateur complet
	s.exec(`INSERT INTO fond_connexion(id,type,image,maj) VALUES(1,'image/png',?,0)`, []byte("\x89PNG\r\n\x1a\n"))

	simple := s.user(3, 1, auth.StageFull)
	if w := s.do(simple, "POST", "/fond", "do=defaut&motif=x&code=123456"); w.Code == http.StatusOK || w.Code == http.StatusSeeOther {
		t.Errorf("réglage accepté sans droit complet : %d", w.Code)
	}
	if n := countFond(s); n != 1 {
		t.Errorf("fond modifié sans droit : %d", n)
	}

	// Envoi d'une image au-delà du plafond : refusé par la limite de corps de la seule route /fond.
	var corps bytes.Buffer
	mp := multipart.NewWriter(&corps)
	fw, _ := mp.CreateFormFile("fichier", "gros.png")
	fw.Write(bytes.Repeat([]byte("x"), fond.MaxFichier+200<<10))
	mp.WriteField("motif", "test")
	mp.WriteField("code", "123456")
	mp.Close()
	full := s.user(4, 6, auth.StageFull)
	r := httptest.NewRequest("POST", "https://bastion.test/fond", bytes.NewReader(corps.Bytes()))
	r.Header.Set("Content-Type", mp.FormDataContentType())
	r.AddCookie(&http.Cookie{Name: gateway.Cookie, Value: full})
	w := httptest.NewRecorder()
	s.h.ServeHTTP(w, r)
	if w.Code != http.StatusSeeOther {
		t.Errorf("envoi trop gros : %d, attendu 303 (message d'erreur)", w.Code)
	}
	if n := countFond(s); n != 1 {
		t.Errorf("fond modifié par un envoi trop gros : %d", n)
	}
}

func countFond(s *site) int {
	var n int
	s.d.QueryRow(`SELECT count(*) FROM fond_connexion`).Scan(&n)
	return n
}
