package portal

import (
	"math"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// luminance relative d'une couleur #rrggbb, définie par WCAG 2.
func luminance(t *testing.T, hex string) float64 {
	t.Helper()
	n, err := strconv.ParseUint(strings.TrimPrefix(hex, "#"), 16, 32)
	if err != nil || len(hex) != 7 {
		t.Fatalf("couleur illisible : %q", hex)
	}
	voie := func(v uint64) float64 {
		c := float64(v&255) / 255
		if c <= 0.04045 {
			return c / 12.92
		}
		return math.Pow((c+0.055)/1.055, 2.4)
	}
	return 0.2126*voie(n>>16) + 0.7152*voie(n>>8) + 0.0722*voie(n)
}

// Les couleurs restent lisibles (WCAG AA) : 4,5 pour un texte, 3 pour un bord de champ ou un graphique.
func TestContrastesDeLaPalette(t *testing.T) {
	css, err := os.ReadFile("ui/static/app.css")
	if err != nil {
		t.Fatal(err)
	}
	racine := regexp.MustCompile(`(?s):root\{.*?\}`).FindAllString(string(css), -1)
	if len(racine) != 1 {
		t.Fatalf("une seule palette attendue, %d trouvées", len(racine))
	}
	palette := map[string]string{"blanc": "#ffffff"}
	for _, m := range regexp.MustCompile(`--([\w-]+):(#[0-9a-f]{6})\b`).FindAllStringSubmatch(racine[0], -1) {
		palette[m[1]] = m[2]
	}
	for _, c := range []struct {
		mini          float64
		dessus, fonds string
	}{
		{4.5, "ink", "bg panel panel2 acc-bg ok-bg bad-bg neutre-bg"},
		{4.5, "soft", "bg panel panel2 acc-bg neutre-bg"},
		{4.5, "acc-ink", "bg panel panel2 acc-bg"},
		{4.5, "turq-ink", "panel turq-bg"},
		{4.5, "ok", "bg panel panel2 ok-bg"},
		{4.5, "warn", "bg panel panel2 warn-bg"},
		{4.5, "bad", "bg panel panel2 bad-bg"},
		{4.5, "neutre", "neutre-bg"},
		{4.5, "blanc", "acc acc-ink"},
		{3, "champ", "bg panel panel2"},
		{3, "acc", "bg panel"},
		{3, "turq", "panel"},
		{3, "gold", "panel"},
	} {
		for _, fond := range strings.Fields(c.fonds) {
			a, b := luminance(t, palette[c.dessus]), luminance(t, palette[fond])
			if r := (math.Max(a, b) + 0.05) / (math.Min(a, b) + 0.05); r < c.mini {
				t.Errorf("%s sur %s : contraste %.2f, minimum %.1f", c.dessus, fond, r, c.mini)
			}
		}
	}
}
