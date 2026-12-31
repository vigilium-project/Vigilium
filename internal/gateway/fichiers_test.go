package gateway

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"os"
	"testing"
)

func TestNomSur(t *testing.T) {
	bons := map[string]string{
		"rapport.txt":      "rapport.txt",
		"  photo.png  ":    "photo.png", // espaces de bord retirés
		"journal 2026.log": "journal 2026.log",
		"v1..2.txt":        "v1..2.txt", // les points doubles au milieu ne sont pas une traversée
		".bashrc":          ".bashrc",
	}
	for entree, attendu := range bons {
		got, err := nomSur(entree)
		if err != nil {
			t.Errorf("nomSur(%q) a refusé un nom valide : %v", entree, err)
			continue
		}
		if got != attendu {
			t.Errorf("nomSur(%q) = %q, attendu %q", entree, got, attendu)
		}
	}

	mauvais := []string{
		"",                   // vide
		"   ",                // vide après nettoyage
		"../secret",          // traversée
		"a/b",                // séparateur
		"a\\b",               // séparateur Windows
		".",                  // dossier courant
		"..",                 // dossier parent
		"a\x00b",             // octet nul
		"a\tb",               // caractère de contrôle
		"x/../../etc/passwd", // traversée déguisée
	}
	for _, entree := range mauvais {
		if _, err := nomSur(entree); err == nil {
			t.Errorf("nomSur(%q) aurait dû refuser le nom", entree)
		}
	}

	// Un nom trop long est refusé.
	long := make([]byte, 256)
	for i := range long {
		long[i] = 'a'
	}
	if _, err := nomSur(string(long)); err == nil {
		t.Error("nomSur aurait dû refuser un nom de 256 octets")
	}
}

func TestDepotRecevoir(t *testing.T) {
	d := &depot{racine: t.TempDir(), capFichier: 100, quota: 1000}

	// Réception normale : taille et SHA-256 exacts, fichier présent.
	data := []byte("coucou")
	f, err := d.recevoir("a.txt", bytes.NewReader(data))
	if err != nil {
		t.Fatalf("recevoir a échoué : %v", err)
	}
	if f.nom != "a.txt" || f.taille != int64(len(data)) {
		t.Errorf("métadonnées : nom=%q taille=%d", f.nom, f.taille)
	}
	if somme := fmt.Sprintf("%x", sha256.Sum256(data)); f.sha != somme {
		t.Errorf("sha = %s, attendu %s", f.sha, somme)
	}
	if _, err := os.Stat(f.chemin); err != nil {
		t.Errorf("fichier stocké absent : %v", err)
	}

	// Nom invalide refusé.
	if _, err := d.recevoir("../evasion", bytes.NewReader([]byte("x"))); err == nil {
		t.Error("recevoir aurait dû refuser un nom invalide")
	}

	// Plafond par fichier : 101 octets dépassent capFichier=100, rien ne reste.
	avant := compterFichiers(t, d.racine)
	if _, err := d.recevoir("gros.bin", bytes.NewReader(make([]byte, 101))); err == nil {
		t.Error("recevoir aurait dû refuser un fichier au-delà du plafond")
	}
	if apres := compterFichiers(t, d.racine); apres != avant {
		t.Errorf("fichier résiduel après dépassement : %d -> %d", avant, apres)
	}

	// Suppression : le fichier disparaît, l'usage baisse.
	u1, _ := d.usage()
	d.supprimer(f)
	if _, err := os.Stat(f.chemin); !os.IsNotExist(err) {
		t.Error("le fichier devrait être supprimé")
	}
	u2, _ := d.usage()
	if u2 >= u1 {
		t.Errorf("usage non réduit après suppression : %d -> %d", u1, u2)
	}
}

func TestDepotQuota(t *testing.T) {
	d := &depot{racine: t.TempDir(), capFichier: 100, quota: 10}
	if _, err := d.recevoir("a", bytes.NewReader(make([]byte, 6))); err != nil {
		t.Fatalf("premier dépôt : %v", err)
	}
	// Reste 4 octets de quota ; 6 octets de plus doivent être refusés.
	if _, err := d.recevoir("b", bytes.NewReader(make([]byte, 6))); err == nil {
		t.Error("recevoir aurait dû refuser (quota dépassé)")
	}
	// 4 octets passent (quota atteint pile).
	if _, err := d.recevoir("c", bytes.NewReader(make([]byte, 4))); err != nil {
		t.Errorf("4 octets devraient passer : %v", err)
	}
	// Quota atteint : plus rien.
	if _, err := d.recevoir("d", bytes.NewReader([]byte("x"))); err == nil {
		t.Error("recevoir aurait dû refuser (quota atteint)")
	}
}

func compterFichiers(t *testing.T, dir string) int {
	t.Helper()
	e, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir : %v", err)
	}
	return len(e)
}

func TestNomPoste(t *testing.T) {
	for _, n := range []string{"a.txt:flux", "a?.txt", "fin.", "con", "NUL.txt", "com1.log", "../a", ""} {
		if _, err := nomPoste(n); err == nil {
			t.Errorf("%q accepté", n)
		}
	}
	for _, n := range []string{"rapport, final.txt", "été.pdf", "console.txt", "com10.log", ".profil"} {
		if _, err := nomPoste(n); err != nil {
			t.Errorf("%q refusé : %v", n, err)
		}
	}
}
