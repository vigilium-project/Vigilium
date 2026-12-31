package gateway

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"testing/iotest"
)

func compterFichiers(t *testing.T, dir string) int {
	t.Helper()
	e, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir : %v", err)
	}
	return len(e)
}

func TestDepotRecevoir(t *testing.T) {
	d := &depot{racine: t.TempDir(), capFichier: 100, quota: 1000}
	data := []byte("coucou")
	f, err := d.recevoir(-1, bytes.NewReader(data))
	if err != nil {
		t.Fatalf("recevoir a échoué : %v", err)
	}
	if somme := fmt.Sprintf("%x", sha256.Sum256(data)); f.sha != somme || f.taille != 6 {
		t.Errorf("sha %s taille %d, attendu %s", f.sha, f.taille, somme)
	}
	if b, err := os.ReadFile(f.chemin); err != nil || !bytes.Equal(b, data) {
		t.Errorf("fichier stocké : %q, %v", b, err)
	}
	if d.occ != 6 {
		t.Errorf("place occupée %d, attendu 6", d.occ)
	}
	// Aucun échec ne laisse de fichier ni de place occupée.
	for nom, essai := range map[string]func() error{
		"trop grand":              func() error { _, err := d.recevoir(-1, bytes.NewReader(make([]byte, 101))); return err },
		"trop grand, annoncé":     func() error { _, err := d.recevoir(101, bytes.NewReader(nil)); return err },
		"plus long qu'annoncé":    func() error { _, err := d.recevoir(3, bytes.NewReader(data)); return err },
		"plus court qu'annoncé":   func() error { _, err := d.recevoir(9, bytes.NewReader(data)); return err },
		"lecture coupée en route": func() error { _, err := d.recevoir(-1, iotest.TimeoutReader(bytes.NewReader(data))); return err },
		"l'écrivain ment": func() error {
			_, err := d.ecrire(3, func(w io.Writer) (int64, error) { n, err := w.Write(data); return int64(n), err })
			return err
		},
	} {
		if essai() == nil {
			t.Errorf("%s : accepté", nom)
		}
		if n := compterFichiers(t, d.racine); n != 1 || d.occ != 6 {
			t.Errorf("%s : %d fichiers, %d octets occupés", nom, n, d.occ)
		}
	}
	d.supprimer(f)
	d.supprimer(f) // sans effet la seconde fois
	if n := compterFichiers(t, d.racine); n != 0 || d.occ != 0 {
		t.Errorf("après suppression : %d fichiers, %d octets occupés", n, d.occ)
	}
}

func TestDepotQuota(t *testing.T) {
	d := &depot{racine: t.TempDir(), capFichier: 100, quota: 10}
	if _, err := d.recevoir(6, bytes.NewReader(make([]byte, 6))); err != nil {
		t.Fatalf("premier dépôt : %v", err)
	}
	if _, err := d.recevoir(6, bytes.NewReader(make([]byte, 6))); !errors.Is(err, errQuotaDepot) {
		t.Errorf("quota dépassé : %v", err)
	}
	if _, err := d.recevoir(4, bytes.NewReader(make([]byte, 4))); err != nil {
		t.Errorf("4 octets devraient passer : %v", err)
	}
	if _, err := d.recevoir(1, bytes.NewReader([]byte("x"))); !errors.Is(err, errQuotaDepot) {
		t.Errorf("quota atteint : %v", err)
	}
	plein := &depot{racine: t.TempDir(), capFichier: 100, quota: 1000, minLibre: 1 << 62}
	if _, err := plein.recevoir(1, bytes.NewReader([]byte("x"))); !errors.Is(err, errDisque) {
		t.Errorf("disque presque plein : %v", err)
	}
}

// TestDepotParallele : la place est réservée avant d'écrire, donc des dépôts simultanés ne dépassent jamais le
// quota, et tout est rendu à la fin.
func TestDepotParallele(t *testing.T) {
	d := &depot{racine: t.TempDir(), capFichier: 1000, quota: 5000}
	var wg sync.WaitGroup
	for range 40 {
		wg.Go(func() {
			f, err := d.recevoir(1000, bytes.NewReader(make([]byte, 1000)))
			if err != nil {
				if !errors.Is(err, errQuotaDepot) {
					t.Error(err)
				}
				return
			}
			d.mu.Lock()
			if d.occ > d.quota {
				t.Errorf("%d octets occupés", d.occ)
			}
			d.mu.Unlock()
			d.supprimer(f)
		})
	}
	wg.Wait()
	if n := compterFichiers(t, d.racine); n != 0 || d.occ != 0 {
		t.Errorf("reste %d fichiers, %d octets occupés", n, d.occ)
	}
}

func TestPreparerFichiersPurge(t *testing.T) {
	dir := t.TempDir()
	for _, n := range []string{"ft-reste", "autre"} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	g := &Gateway{FichierDir: dir, FichierCap: 1, FichierQuota: 1}
	if err := g.PreparerFichiers(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "ft-reste")); !os.IsNotExist(err) {
		t.Error("reste d'un arrêt brutal gardé")
	}
	if _, err := os.Stat(filepath.Join(dir, "autre")); err != nil {
		t.Error("fichier étranger au dépôt effacé")
	}
}
