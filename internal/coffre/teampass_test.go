package coffre

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const secret = "s3cret-Très-long"

// faux imite les réponses décrites par la documentation officielle de l'API.
func faux(t *testing.T, regler func(w http.ResponseWriter, r *http.Request) bool) *Client {
	t.Helper()
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.String(), "motdepasse") || strings.Contains(r.URL.String(), "cle-api") {
			t.Errorf("identifiant dans l'adresse : %s", r.URL)
		}
		if regler != nil && regler(w, r) {
			return
		}
		switch r.URL.Path {
		case "/tp/api/index.php/authorize":
			var in map[string]string
			b, _ := io.ReadAll(r.Body)
			if json.Unmarshal(b, &in) != nil || r.Method != "POST" || in["login"] != "bastion" || in["password"] != "motdepasse" || in["apikey"] != "cle-api" {
				w.WriteHeader(401)
				io.WriteString(w, `{"error":"Login failed. (Invalid credentials)"}`)
				return
			}
			io.WriteString(w, `{"token":"jeton.court","teampass_version":"3.2.5.3","extension_pin_required":false}`)
		case "/tp/api/index.php/item/get":
			if r.Header.Get("Authorization") != "Bearer jeton.court" || r.Method != "GET" {
				w.WriteHeader(401)
				return
			}
			switch r.URL.Query().Get("id") {
			case "12":
				io.WriteString(w, `[{"id":12,"label":"SRV-1","pwd":"`+secret+`","login":"admin","url":"","folder_label":"Serveurs","perso":0}]`)
			case "13": // identifiant en texte, sans login
				io.WriteString(w, `[{"id":"13","label":"X","pwd":"`+secret+`","login":null}]`)
			case "14":
				io.WriteString(w, `[{"id":14,"label":"vide","pwd":"","login":"a"}]`)
			case "15":
				io.WriteString(w, `[{"id":99,"label":"autre","pwd":"`+secret+`","login":"a"}]`)
			case "16":
				w.WriteHeader(403)
			case "17":
				w.WriteHeader(404)
			default:
				io.WriteString(w, `[]`)
			}
		default:
			t.Errorf("route inattendue : %s %s", r.Method, r.URL.Path)
		}
	}))
	t.Cleanup(s.Close)
	return &Client{URL: s.URL + "/tp", Login: "bastion", MotDePasse: "motdepasse", Cle: "cle-api", Transport: s.Client().Transport}
}

func TestLire(t *testing.T) {
	c := faux(t, nil)
	f, err := c.Lire(context.Background(), 12)
	if err != nil || string(f.MotDePasse) != secret || f.Login != "admin" || f.Nom != "SRV-1" || f.Dossier != "Serveurs" {
		t.Fatalf("%+v %v", f, err)
	}
	if f, err := c.Lire(context.Background(), 13); err != nil || f.Login != "" {
		t.Fatalf("identifiant en texte : %+v %v", f, err)
	}
	for id, voulu := range map[int64]error{14: ErrSansSecret, 15: ErrReponse, 16: ErrInterdite, 17: ErrAbsente, 18: ErrAbsente} {
		if _, err := c.Lire(context.Background(), id); !errors.Is(err, voulu) {
			t.Errorf("fiche %d : %v, attendu %v", id, err, voulu)
		}
	}
	c.Cle = "autre"
	if _, err := c.Lire(context.Background(), 12); !errors.Is(err, ErrIdentifiants) {
		t.Errorf("mauvaise clé : %v", err)
	}
}

func TestReponsesHostiles(t *testing.T) {
	cas := map[string]struct {
		f     func(w http.ResponseWriter, r *http.Request)
		voulu error
	}{
		"redirection": {func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://ailleurs.exemple/", http.StatusTemporaryRedirect)
		}, ErrReponse},
		"désactivée": {func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(503) }, ErrDesactivee},
		"page HTML":  {func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "<html>"+secret) }, ErrReponse},
		"sans jeton": {func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, `{}`) }, ErrReponse},
		"trop long":  {func(w http.ResponseWriter, _ *http.Request) { w.Write(make([]byte, maxReponse+10)) }, ErrReponse},
	}
	for nom, k := range cas {
		c := faux(t, func(w http.ResponseWriter, r *http.Request) bool { k.f(w, r); return true })
		_, err := c.Lire(context.Background(), 12)
		if !errors.Is(err, k.voulu) {
			t.Errorf("%s : %v", nom, err)
		}
		if err != nil && (strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "motdepasse")) {
			t.Errorf("%s : secret dans l'erreur : %v", nom, err)
		}
	}
}

func TestAdresse(t *testing.T) {
	for s, voulu := range map[string]string{
		"https://coffre.exemple.lan/":                  "https://coffre.exemple.lan",
		" https://10.0.0.5:8443/teampass/index.php":    "https://10.0.0.5:8443/teampass",
		"https://coffre.exemple.lan/tp/api/index.php/": "https://coffre.exemple.lan/tp",
	} {
		if u, err := Adresse(s); err != nil || u.String() != voulu {
			t.Errorf("%q : %v %v", s, u, err)
		}
	}
	for _, s := range []string{"", "coffre.lan", "http://coffre.lan", "https://", "https://a:b@coffre.lan", "https://coffre.lan/?x=1", "https://coffre.lan:99999", "https://coffre.lan/../x"} {
		if u, err := Adresse(s); err == nil {
			t.Errorf("%q acceptée : %v", s, u)
		}
	}
}

func TestMemeLogin(t *testing.T) {
	for _, k := range []struct {
		a, b string
		ok   bool
	}{{"admin", "Admin", true}, {`DOM\svc`, "svc", true}, {"", "svc", true}, {"svc", "", true}, {"root", "svc", false}, {`A\svc`, `a\SVC`, true}, {`A\svc`, `B\svc`, false}} {
		if MemeLogin(k.a, k.b) != k.ok {
			t.Errorf("%q et %q", k.a, k.b)
		}
	}
}
