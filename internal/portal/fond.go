package portal

import (
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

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
	fr, err := c.frais()
	if err != nil {
		return err
	}
	return c.render("fond", "fond", "Fond de connexion", "Image affichée derrière la page de connexion.",
		map[string]any{"Present": typ != "", "Max": fond.MaxFichier >> 20, "Frais": fr})
}

// fondPost règle ou remet par défaut le fond de la page de connexion. La route est réservée à
// l'administrateur complet ; la passerelle tranche le facteur frais, exigé avant de toucher à l'image.
// L'image est traitée ICI (contenu, dimensions, réencodage) et jamais dans la passerelle, qui détient la
// clé du coffre. Rien n'est écrit si l'image est refusée. Le changement est journalisé avant d'être fait.
func (p *Portal) fondPost(c *req) error {
	if err := c.r.ParseMultipartForm(fond.MaxFichier); err != nil && !errors.Is(err, http.ErrNotMultipart) {
		return bad(fmt.Sprintf("Formulaire invalide, ou image trop grande (%d Mio au plus).", fond.MaxFichier>>20))
	}
	motif := c.f("motif")
	if motif == "" || len(motif) > 600 {
		return bad("Un motif est requis (150 caractères au plus).")
	}
	defaut := c.f("do") == "defaut"
	var data []byte
	if !defaut {
		fh, _, err := c.r.FormFile("fichier")
		if err != nil {
			return bad("Choisissez une image PNG, JPEG ou WebP.")
		}
		defer fh.Close()
		if data, err = io.ReadAll(io.LimitReader(fh, fond.MaxFichier+1)); err != nil {
			return bad("Lecture de l'image impossible.")
		}
	}
	msg, err := c.totpFrais("Code refusé : le fond n'a pas été changé.")
	if err != nil {
		return err
	}
	if msg != "" {
		return bad(msg)
	}
	if defaut {
		if err := c.change("fond.connexion.remis", "fond par défaut ; motif : "+motif, c.sql(`DELETE FROM fond_connexion WHERE id=1`)); err != nil {
			return err
		}
		return c.done("Fond de connexion remis par défaut.", "/fond")
	}
	sur, typ, err := fond.Traiter(data)
	if err != nil {
		return bad("Image refusée : " + err.Error() + ".")
	}
	if err := c.change("fond.connexion.regle", fmt.Sprintf("%s, %d o ; motif : %s", typ, len(sur), motif), c.sql(
		`INSERT INTO fond_connexion(id,type,image,maj) VALUES(1,?,?,?)
ON CONFLICT(id) DO UPDATE SET type=excluded.type, image=excluded.image, maj=excluded.maj`, typ, sur, time.Now().Unix())); err != nil {
		return err
	}
	return c.done("Fond de connexion enregistré.", "/fond")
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
