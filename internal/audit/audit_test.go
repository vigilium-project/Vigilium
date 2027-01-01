package audit

import (
	"bytes"
	"context"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vigilium-project/vigilium/internal/db"
)

// Une ligne que la base refuse n'est pas perdue en silence : elle part dans le journal du système.
func TestEchecEcritureSignale(t *testing.T) {
	d, err := db.Open(filepath.Join(t.TempDir(), "b.db"))
	if err != nil {
		t.Fatal(err)
	}
	d.Close()
	var b bytes.Buffer
	avant := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&b, nil)))
	defer slog.SetDefault(avant)
	if err := Log(context.Background(), d, "alex", "192.0.2.1", "session.refusee", "SRV : motif requis"); err == nil {
		t.Fatal("échec d'écriture non rendu")
	}
	for _, x := range []string{"level=ERROR", "session.refusee", "alex", "motif requis"} {
		if !strings.Contains(b.String(), x) {
			t.Errorf("absent du journal du système : %s (%s)", x, b.String())
		}
	}
}
