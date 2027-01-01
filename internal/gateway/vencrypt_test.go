package gateway

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/vigilium-project/vigilium/internal/confiance"
	"github.com/vigilium-project/vigilium/internal/db"
)

// TestTLSVNC vérifie la politique d'épinglage du chiffrement VeNCrypt côté passerelle : rien sans
// activation, refus tant qu'aucun certificat n'est épinglé, configuration d'épinglage une fois le
// certificat approuvé.
func TestTLSVNC(t *testing.T) {
	d, err := db.Open(filepath.Join(t.TempDir(), "b.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if _, err := d.Exec(`INSERT INTO machines(id,name,host,port,auth,kind,vnc_chiffre) VALUES
		(1,'clair','10.0.0.1',5900,'vnc','vnc',0),
		(2,'chiffre','10.0.0.2',5900,'vnc','vnc',1)`); err != nil {
		t.Fatal(err)
	}
	g := &Gateway{DB: d}
	ctx := context.Background()

	// Cible sans chiffrement : aucune configuration TLS, comportement en clair.
	if cfg, err := g.tlsVNC(ctx, &plan{machine: 1, kind: "vnc", host: "10.0.0.1", vncChiffre: false}); err != nil || cfg != nil {
		t.Fatalf("cible en clair : cfg=%v err=%v, voulu nil/nil", cfg, err)
	}

	// Cible chiffrée mais sans certificat épinglé : refus (rien n'est accepté par défaut).
	if _, err := g.tlsVNC(ctx, &plan{machine: 2, kind: "vnc", host: "10.0.0.2", vncChiffre: true}); !errors.Is(err, confiance.ErrVide) {
		t.Fatalf("cible chiffrée sans certificat : err=%v, voulu confiance.ErrVide", err)
	}

	// Après épinglage du certificat, la configuration TLS d'épinglage est construite.
	if _, err := d.Exec(`INSERT INTO machine_certs(machine_id,fingerprint,pinned_at) VALUES(2,?,0)`,
		"AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99"); err != nil {
		t.Fatal(err)
	}
	cfg, err := g.tlsVNC(ctx, &plan{machine: 2, kind: "vnc", host: "10.0.0.2", vncChiffre: true})
	if err != nil || cfg == nil {
		t.Fatalf("cible chiffrée avec certificat : cfg=%v err=%v, voulu une config non nil", cfg, err)
	}
	if cfg.VerifyConnection == nil || !cfg.InsecureSkipVerify {
		t.Fatal("la configuration TLS VNC doit épingler (VerifyConnection + InsecureSkipVerify)")
	}
}
