package chemin

import (
	"strings"
	"testing"
)

func TestNom(t *testing.T) {
	bons := map[string]string{
		"rapport.txt":      "rapport.txt",
		"  photo.png  ":    "photo.png", // espaces de bord retirés
		"journal 2026.log": "journal 2026.log",
		"v1..2.txt":        "v1..2.txt", // les points doubles au milieu ne sont pas une traversée
		".bashrc":          ".bashrc",
	}
	for entree, attendu := range bons {
		if got, err := Nom(entree); err != nil || got != attendu {
			t.Errorf("Nom(%q) = %q, %v, attendu %q", entree, got, err, attendu)
		}
	}
	for _, entree := range []string{"", "   ", "../secret", "a/b", `a\b`, ".", "..", "a\x00b", "a\tb",
		"x/../../etc/passwd", "a\xff", strings.Repeat("a", 256)} {
		if _, err := Nom(entree); err == nil {
			t.Errorf("Nom(%q) aurait dû refuser le nom", entree)
		}
	}
}

func TestNomWindows(t *testing.T) {
	for _, n := range []string{"a.txt:flux", "a?.txt", "fin.", "con", "NUL.txt", "com1.log", "../a", ""} {
		if _, err := NomWindows(n); err == nil {
			t.Errorf("%q accepté", n)
		}
	}
	for _, n := range []string{"rapport, final.txt", "été.pdf", "console.txt", "com10.log", ".profil"} {
		if _, err := NomWindows(n); err != nil {
			t.Errorf("%q refusé : %v", n, err)
		}
	}
}

func TestRelatif(t *testing.T) {
	for _, g := range []string{VNC, SSH} {
		for _, s := range []string{"..", "a/..", "../a", "a/../b", "/etc", "a//b", "a/", ".", `a\..\b`, " a", "a ",
			"a/ ../b", "a\x00", strings.Repeat("a/", 40) + "a", strings.Repeat("a", 2000)} {
			if l, err := Relatif(g, s); err == nil {
				t.Errorf("%s : %q accepté : %q", g, s, l)
			}
		}
		if l, err := Relatif(g, "Documents/mes notes/a.txt"); err != nil || len(l) != 3 {
			t.Errorf("%s : %q, %v", g, l, err)
		}
		if l, err := Relatif(g, ""); err != nil || len(l) != 0 {
			t.Errorf("%s : %q, %v", g, l, err)
		}
	}
	if _, err := Relatif(VNC, "a/b:flux"); err == nil {
		t.Error("flux caché accepté sur un poste Windows")
	}
	if _, err := Relatif(SSH, "a/10:30.log"); err != nil {
		t.Errorf("nom légitime sous Linux refusé : %v", err)
	}
}

func TestDossier(t *testing.T) {
	bons := []struct{ genre, s, veut string }{
		{VNC, "", ""}, {VNC, `c:\Echange\`, `C:\Echange`}, {VNC, `D:\`, `D:\`}, {VNC, `C:\Users\Public\Documents`, `C:\Users\Public\Documents`},
		{SSH, "", ""}, {SSH, "/srv/echange/", "/srv/echange"}, {SSH, "/", "/"}, {SSH, "/srv/../home/a", "/home/a"},
	}
	for _, b := range bons {
		if got, err := Dossier(b.genre, b.s); err != nil || got != b.veut {
			t.Errorf("%s %q : %q, %v, attendu %q", b.genre, b.s, got, err, b.veut)
		}
	}
	for _, m := range []struct{ genre, s string }{
		{VNC, `Echange`}, {VNC, `C:`}, {VNC, `C:Echange`}, {VNC, `\\serveur\partage`}, {VNC, `C:\a\..\b`}, {VNC, `C:\a\\b`},
		{VNC, `C:\a/b`}, {VNC, `/srv`}, {SSH, `srv`}, {SSH, `~/a`}, {SSH, `C:\a`}, {SSH, "/a\nb"},
	} {
		if got, err := Dossier(m.genre, m.s); err == nil {
			t.Errorf("%s %q accepté : %q", m.genre, m.s, got)
		}
	}
}

func TestJoindre(t *testing.T) {
	for veut, got := range map[string]string{
		`C:\a\b`:  Joindre(VNC, `C:\`, "a", "b"),
		`C:\Data`: Joindre(VNC, `C:\Data`),
		`C:\D\a`:  Joindre(VNC, `C:\D`, "a"),
		"/a":      Joindre(SSH, "/", "a"),
		"/srv/a":  Joindre(SSH, "/srv", "a"),
	} {
		if got != veut {
			t.Errorf("%q, attendu %q", got, veut)
		}
	}
}
