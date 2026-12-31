package portal

import (
	"fmt"
	"html/template"
	"io/fs"
	"path"
	"strings"
	"unicode"
)

// icones contient les dessins Lucide embarqués, prêts à écrire dans la page, par nom de fichier. Ils
// viennent du binaire, jamais d'une donnée saisie : c'est ce qui permet de les rendre sans échappement.
var icones = func() map[string]template.HTML {
	m := map[string]template.HTML{}
	l, _ := fs.Glob(ui, "ui/static/icones/*.svg")
	for _, f := range l {
		b, err := ui.ReadFile(f)
		if err != nil {
			continue
		}
		_, dessin, _ := strings.Cut(string(b), "<svg") // sans le commentaire de licence, jointe à côté
		dessin = strings.Join(strings.Fields(dessin), " ")
		m[strings.TrimSuffix(path.Base(f), ".svg")] = template.HTML(`<svg aria-hidden="true" focusable="false" ` + dessin)
	}
	return m
}()

// icone rend un dessin décoratif : le texte voisin, ou l'étiquette du bouton, porte le sens.
func icone(nom string) (template.HTML, error) {
	if d, ok := icones[nom]; ok {
		return d, nil
	}
	return "", fmt.Errorf("icône inconnue : %s", nom)
}

// initiales rend une ou deux lettres pour la pastille du profil.
func initiales(nom string) string {
	mots := strings.FieldsFunc(nom, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) })
	if len(mots) == 0 {
		return "?"
	}
	if len(mots) > 2 {
		mots = []string{mots[0], mots[len(mots)-1]}
	}
	s := ""
	for _, m := range mots {
		s += string([]rune(m)[0])
	}
	return strings.ToUpper(s)
}
