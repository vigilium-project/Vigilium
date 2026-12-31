package portal

import (
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net/http"

	"github.com/vigilium-project/vigilium/internal/fond"
)

// fondPresent dit si un fond personnalisé est en place. Lecture seule, sans effet sur la page si la
// base ne répond pas (le fond par défaut s'affiche alors).
func (p *Portal) fondPresent() bool {
	var n int
	if err := p.db.QueryRow(`SELECT count(*) FROM fond_connexion WHERE id=1`).Scan(&n); err != nil {
		return false
	}
	return n == 1
}

// fondPage affiche le réglage du fond de la page de connexion (administrateur complet).
func (p *Portal) fondPage(c *req) error {
	var typ string
	if err := c.p.db.QueryRowContext(c.ctx(), `SELECT type FROM fond_connexion WHERE id=1`).Scan(&typ); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	return c.render("fond", "fond", "Fond de connexion", "Image affichée derrière la page de connexion.",
		map[string]any{"Present": typ != "", "Type": typ})
}

// fondPost relaie un changement de fond à la passerelle, qui vérifie le droit complet, le facteur frais
// et traite l'image. Le portail borne la lecture à la taille de l'image et ne la décode jamais.
func (p *Portal) fondPost(c *req) error {
	if err := c.r.ParseMultipartForm(1 << 20); err != nil && !errors.Is(err, http.ErrNotMultipart) {
		return bad("Formulaire invalide ou image trop volumineuse.")
	}
	payload := map[string]any{"Motif": c.f("motif"), "Code": c.f("code"), "Facteur": "totp"}
	texte := "Fond de connexion enregistré."
	if c.f("do") == "defaut" {
		payload["Reset"] = true
		texte = "Fond de connexion remis par défaut."
	} else {
		fh, _, err := c.r.FormFile("fichier")
		if err != nil {
			return bad("Choisissez une image PNG, JPEG ou WebP.")
		}
		defer fh.Close()
		data, err := io.ReadAll(io.LimitReader(fh, fond.MaxFichier+1))
		if err != nil {
			return bad("Lecture de l'image impossible.")
		}
		if len(data) > fond.MaxFichier {
			return bad(fmt.Sprintf("Image trop grande : %d Mio au plus.", fond.MaxFichier>>20))
		}
		payload["Image"] = data
	}
	code, out, err := c.call("/fond/definir", payload)
	if err != nil {
		return err
	}
	if code != 200 {
		msg, _ := out["error"].(string)
		if msg == "" {
			msg = "Fond refusé."
		}
		return bad(msg)
	}
	return c.done(texte, "/fond")
}

// fondImage sert le fond de connexion : route fixe, sans authentification (la page de connexion en a
// besoin avant tout), lecture seule, type fixe, nosniff. Jamais de SVG ni de GIF : seul PNG ou JPEG,
// les deux seuls types que la base accepte.
func (p *Portal) fondImage(w http.ResponseWriter, r *http.Request) {
	var typ string
	var img []byte
	err := p.db.QueryRowContext(r.Context(), `SELECT type,image FROM fond_connexion WHERE id=1`).Scan(&typ, &img)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && typ != "image/png" && typ != "image/jpeg") {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, "erreur interne", http.StatusInternalServerError)
		return
	}
	h := w.Header()
	h.Set("Content-Type", typ)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	w.Write(img)
}
