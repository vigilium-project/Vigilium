package gateway

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"github.com/vigilium-project/vigilium/internal/access"
	"github.com/vigilium-project/vigilium/internal/audit"
	"github.com/vigilium-project/vigilium/internal/fond"
)

// fondDefinir règle ou remet par défaut le fond de la page de connexion. Réservé à l'administrateur
// COMPLET, avec un facteur frais à chaque changement : vérifié ici, avant tout traitement de l'image.
// L'image passe ensuite par internal/fond (contenu, dimensions, réencodage) ; rien n'est écrit si elle
// est refusée. Le changement est journalisé.
func (g *Gateway) fondDefinir(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	s, err := g.session(r)
	if err != nil {
		g.fail(w, err)
		return
	}
	if s == nil {
		reply(w, 403, map[string]string{"error": "accès refusé"})
		return
	}
	lvl, err := access.Level(ctx, g.DB, s.UserID, access.Full)
	if err != nil {
		g.fail(w, err)
		return
	}
	if lvl < access.Edit {
		reply(w, 403, map[string]string{"error": "réservé à l'administrateur complet"})
		return
	}
	// Plafond propre à cette route : l'image en base64 pèse un tiers de plus que l'original.
	var in struct {
		Reset   bool
		Image   []byte
		Motif   string
		Code    string
		Facteur string
	}
	r.Body = http.MaxBytesReader(w, r.Body, fond.MaxFichier*4/3+64<<10)
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		reply(w, 400, map[string]string{"error": "requête invalide"})
		return
	}
	if strings.TrimSpace(in.Motif) == "" {
		reply(w, 400, map[string]string{"error": "motif requis"})
		return
	}
	// Facteur frais exigé AVANT de lire ou de traiter l'image.
	if !g.facteurFrais(w, r, s.UserID, in.Code, in.Facteur) {
		return
	}
	ip := clientIP(r)
	if in.Reset {
		if _, err := g.DB.ExecContext(ctx, `DELETE FROM fond_connexion WHERE id=1`); err != nil {
			g.fail(w, err)
			return
		}
		if err := audit.Log(ctx, g.DB, s.Name, ip, "fond.connexion.remis", "fond par défaut : "+in.Motif); err != nil {
			g.fail(w, err)
			return
		}
		reply(w, 200, map[string]string{"ok": "remis"})
		return
	}
	sur, typ, err := fond.Traiter(in.Image)
	if err != nil {
		reply(w, 400, map[string]string{"error": err.Error()})
		return
	}
	if _, err := g.DB.ExecContext(ctx, `INSERT INTO fond_connexion(id,type,image,maj) VALUES(1,?,?,strftime('%s','now'))
ON CONFLICT(id) DO UPDATE SET type=excluded.type, image=excluded.image, maj=excluded.maj`, typ, sur); err != nil {
		g.fail(w, err)
		return
	}
	if err := audit.Log(ctx, g.DB, s.Name, ip, "fond.connexion.regle",
		"fond de connexion : "+typ+", "+strconv.Itoa(len(sur))+" o ; motif : "+in.Motif); err != nil {
		g.fail(w, err)
		return
	}
	reply(w, 200, map[string]any{"type": typ, "taille": len(sur)})
}
