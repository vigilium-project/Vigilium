package gateway

// Occupation des enregistrements. Le portail ne peut pas lire leur dossier (0700, propriété de la
// passerelle) : il demande ici des nombres, jamais un nom de fichier ni un chemin.

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/vigilium-project/vigilium/internal/access"
	"github.com/vigilium-project/vigilium/internal/echange"
)

const (
	releveVie    = 30 * time.Second // relire tout le dossier à chaque page coûterait trop
	maxManquants = 20               // sessions citées ; le compte, lui, est complet
	maxTailles   = 200              // sessions par demande : une page de la liste
)

// releveStockage est l'état du dossier des enregistrements à un instant.
type releveStockage struct {
	quand     time.Time
	octets    uint64
	nombre    int
	manquants int     // sessions terminées dont l'enregistrement annoncé n'est plus dans le dossier
	sessions  []int64 // les plus récentes d'entre elles
}

// relever rend l'état du dossier, vieux de releveVie au plus.
func (g *Gateway) relever(ctx context.Context) (*releveStockage, error) {
	g.recMu.Lock()
	defer g.recMu.Unlock()
	if g.releve != nil && time.Since(g.releve.quand) < releveVie {
		return g.releve, nil
	}
	// La base d'abord : le fichier d'une session déjà terminée existe alors forcément depuis longtemps.
	rows, err := g.DB.QueryContext(ctx, `SELECT id,recording FROM vnc_sessions WHERE ended IS NOT NULL AND recording<>'' ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	type attendu struct {
		id      int64
		fichier string
	}
	var attendus []attendu
	for rows.Next() {
		var a attendu
		if err := rows.Scan(&a.id, &a.fichier); err != nil {
			return nil, err
		}
		attendus = append(attendus, a)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	entrees, err := os.ReadDir(g.RecDir)
	if err != nil {
		return nil, err
	}
	l := &releveStockage{quand: time.Now(), sessions: []int64{}}
	presents := make(map[string]bool, len(entrees))
	for _, e := range entrees {
		if e.IsDir() || strings.HasPrefix(e.Name(), fichierReperes) {
			continue
		}
		if info, err := e.Info(); err == nil {
			l.octets += uint64(info.Size()) //#nosec G115 -- taille de fichier renvoyee par le systeme, positive
			l.nombre++
			presents[e.Name()] = true
		}
	}
	for _, a := range attendus {
		if presents[filepath.Base(a.fichier)] {
			continue
		}
		l.manquants++
		if len(l.sessions) < maxManquants {
			l.sessions = append(l.sessions, a.id)
		}
	}
	g.releve = l
	return l, nil
}

// tailles rend l'occupation, en octets, de l'enregistrement de chaque session demandée. Une session sans
// enregistrement, ou dont le fichier manque, n'y figure pas.
func (g *Gateway) tailles(ctx context.Context, ids []int64) (map[int64]int64, error) {
	t := map[int64]int64{}
	if len(ids) == 0 {
		return t, nil
	}
	liste, err := json.Marshal(ids)
	if err != nil {
		return nil, err
	}
	rows, err := g.DB.QueryContext(ctx, `SELECT id,recording FROM vnc_sessions WHERE recording<>'' AND id IN(SELECT value FROM json_each(?))`, string(liste))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var fichier string
		if err := rows.Scan(&id, &fichier); err != nil {
			return nil, err
		}
		if info, err := os.Lstat(filepath.Join(g.RecDir, filepath.Base(fichier))); err == nil && info.Mode().IsRegular() {
			t[id] = info.Size()
		}
	}
	return t, rows.Err()
}

// stockage renseigne le portail. Réservé aux droits « enregistrements » ou « sessions ». Le corps est
// facultatif ; Sessions demande en plus la taille de ces enregistrements.
func (g *Gateway) stockage(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	s, err := g.session(r)
	if err != nil {
		g.fail(w, err)
		return
	}
	if s == nil {
		reply(w, 401, map[string]string{"error": "session"})
		return
	}
	lvl, err := access.Level(ctx, g.DB, s.UserID, "recordings")
	if err == nil && lvl < 1 {
		lvl, err = access.Level(ctx, g.DB, s.UserID, "sessions")
	}
	if err != nil {
		g.fail(w, err)
		return
	}
	if lvl < 1 {
		reply(w, 403, map[string]string{"error": "interdit"})
		return
	}
	var in struct{ Sessions []int64 }
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
	d.DisallowUnknownFields()
	if err := d.Decode(&in); (err != nil && !errors.Is(err, io.EOF)) || len(in.Sessions) > maxTailles {
		reply(w, 400, map[string]string{"error": "requête invalide"})
		return
	}
	l, err := g.relever(ctx)
	if err != nil {
		g.fail(w, err)
		return
	}
	tailles, err := g.tailles(ctx, in.Sessions)
	if err != nil {
		g.fail(w, err)
		return
	}
	libres, total, err := espace(g.RecDir)
	if err != nil {
		g.fail(w, err)
		return
	}
	reply(w, 200, map[string]any{"octets": l.octets, "nombre": l.nombre, "manquants": l.manquants, "sessions_manquantes": l.sessions,
		"releve": l.quand.Unix(), "libres": libres, "total": total, "jours": g.KeepDays, "tailles": tailles, "affaibli": echange.Affaibli(os.Getenv("GODEBUG"))})
}

// espace rend l'espace libre et l'espace total utilisables, en octets, comme df : la part que le système
// se réserve n'est comptée dans aucun des deux.
func espace(dir string) (libres, total uint64, err error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return 0, 0, err
	}
	bloc := uint64(st.Bsize) //#nosec G115 -- taille de bloc renvoyee par statfs
	return st.Bavail * bloc, (st.Blocks - st.Bfree + st.Bavail) * bloc, nil
}
