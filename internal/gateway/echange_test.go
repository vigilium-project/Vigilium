package gateway

import (
	"context"
	"strings"
	"testing"

	"github.com/vigilium-project/vigilium/internal/confiance"
)

// L'échange obtenu avec un équipement est retenu, inscrit au journal quand il change, et signalé quand un
// équipement cesse d'offrir l'échange post-quantique.
func TestEchangeRetenu(t *testing.T) {
	g, p := gwWeb(t)
	cert, feuille := certAutoSigne(t)
	port := serveurTLSWeb(t, cert)
	g.pinCert(t, 1, confiance.Calculer(feuille))
	for range 3 {
		c, err := g.webDial(context.Background(), p, port)
		if err != nil {
			t.Fatal(err)
		}
		c.Close()
	}
	var e, detail string
	var n int
	if err := g.DB.QueryRow(`SELECT echange FROM machines WHERE id=1`).Scan(&e); err != nil || e != "TLS 1.3, X25519MLKEM768" {
		t.Fatalf("échange retenu : %q %v", e, err)
	}
	if g.DB.QueryRow(`SELECT count(*) FROM audit WHERE event='cible.echange'`).Scan(&n); n != 1 {
		t.Errorf("%d lignes pour trois connexions identiques", n)
	}
	g.noterEchange(context.Background(), 1, "BAIE", "alex", "", "TLS 1.2, CurveP256")
	if err := g.DB.QueryRow(`SELECT detail FROM audit WHERE event='cible.echange_affaibli'`).Scan(&detail); err != nil || !strings.Contains(detail, "avant : TLS 1.3, X25519MLKEM768") {
		t.Errorf("affaiblissement non signalé : %q %v", detail, err)
	}
}
