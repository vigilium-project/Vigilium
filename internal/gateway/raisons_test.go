package gateway

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/vigilium-project/vigilium/internal/confiance"
)

// Chaque panne d'un équipement donne sa vraie cause, dans la console comme à l'inspection.
func TestRaisonsWeb(t *testing.T) {
	cert, feuille := certAutoSigne(t)
	_, autre := certAutoSigne(t)
	portTLS := serveurTLSWeb(t, cert)
	clair := httptest.NewServer(http.HandlerFunc(page))
	defer clair.Close()
	portClair := clair.Listener.Addr().(*net.TCPAddr).Port
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	portFerme := l.Addr().(*net.TCPAddr).Port
	l.Close()

	for _, c := range []struct {
		nom, host, scheme string
		port              int
		empreinte         *confiance.Empreinte
		attendu           Raison
	}{
		{"port fermé", "127.0.0.1", "https", portFerme, ptr(confiance.Calculer(feuille)), RaisonRefusee},
		{"nom inconnu", "absent.invalid", "http", portClair, nil, RaisonNom},
		{"jamais épinglé", "127.0.0.1", "https", portTLS, nil, RaisonSansEpingle},
		{"certificat changé", "127.0.0.1", "https", portTLS, ptr(confiance.Calculer(autre)), RaisonAutreCert},
		{"HTTP déclaré HTTPS", "127.0.0.1", "https", portClair, ptr(confiance.Calculer(feuille)), RaisonPasTLS},
		{"HTTPS déclaré HTTP", "127.0.0.1", "http", portTLS, nil, RaisonIncomprise},
	} {
		t.Run(c.nom, func(t *testing.T) {
			g, jeton, _ := consoleEssai(t, page)
			g.exec(t, `UPDATE machines SET host=?,scheme=? WHERE id=1`, c.host, c.scheme)
			g.exec(t, `UPDATE machine_web SET port=?`, c.port)
			if c.empreinte != nil {
				g.pinCert(t, 1, *c.empreinte)
			}
			w := g.demande(jeton)
			if w.Code != 502 || !strings.Contains(w.Body.String(), c.attendu.Texte()) {
				// Un serveur TLS peut aussi raccrocher sur une requête en clair, selon le moment.
				if c.attendu != RaisonIncomprise || !strings.Contains(w.Body.String(), RaisonCoupee.Texte()) {
					t.Fatalf("%d %s, attendu : %s", w.Code, w.Body, c.attendu.Texte())
				}
			}
		})
	}
}

// Une erreur imprévue ne montre rien de technique.
func TestRaisonWebGenerique(t *testing.T) {
	if r := raisonWeb(fmt.Errorf("open /var/lib/secret: %w", errors.New("panne"))); r != RaisonIncomprise {
		t.Fatalf("raison %q", r)
	}
	if Raison("inconnue").Texte() != "" {
		t.Fatal("code inconnu affiché")
	}
}

func ptr[T any](v T) *T { return &v }
