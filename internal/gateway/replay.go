package gateway

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/coder/websocket"

	"github.com/vigilium-project/vigilium/internal/access"
	"github.com/vigilium-project/vigilium/internal/audit"
	"github.com/vigilium-project/vigilium/internal/rfb"
)

const maxPause = 2 * time.Second // les longues attentes sont raccourcies à la relecture

// serveReplay relit un enregistrement : le navigateur reçoit le flux d'origine, rien ne part vers un poste.
func (g *Gateway) serveReplay(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	s, err := g.session(r)
	lvl := 0
	if err == nil && s != nil {
		lvl, err = access.Level(ctx, g.DB, s.UserID, "recordings")
	}
	if err != nil || lvl < access.View {
		http.Error(w, "accès refusé", http.StatusForbidden)
		return
	}
	id, _ := strconv.ParseInt(r.URL.Query().Get("id"), 10, 64)
	speed, _ := strconv.Atoi(r.URL.Query().Get("speed"))
	speed = min(max(speed, 1), 16)
	var file, who, machine string
	if g.DB.QueryRowContext(ctx, `SELECT recording,user_name,machine_name FROM vnc_sessions WHERE id=? AND ended IS NOT NULL AND recording<>''`, id).
		Scan(&file, &who, &machine) != nil {
		http.Error(w, "enregistrement introuvable", http.StatusNotFound)
		return
	}
	f, err := os.Open(filepath.Join(g.RecDir, filepath.Base(file)))
	if err != nil {
		http.Error(w, "enregistrement introuvable", http.StatusNotFound)
		return
	}
	defer f.Close()
	ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{CompressionMode: websocket.CompressionDisabled})
	if err != nil {
		return
	}
	defer ws.CloseNow()
	if err := audit.Log(ctx, g.DB, s.Name, clientIP(r), "enregistrement.relu", fmt.Sprintf("session n° %d, %s sur %s", id, who, machine)); err != nil {
		closeWS(ws, 4000, "journal indisponible")
		return
	}
	down := websocket.NetConn(ctx, ws, websocket.MessageBinary)
	var last uint32
	// stream rejoue un bloc horodaté [horodatage 4 o][charge] en respectant la cadence d'origine
	// (les longues pauses sont bornées). Commun au flux VNC et au terminal SSH.
	stream := func(b []byte) error {
		if len(b) < 4 {
			return nil
		}
		at := binary.BigEndian.Uint32(b)
		wait := min(time.Duration(at-min(last, at))*time.Millisecond, maxPause) / time.Duration(speed)
		last = at
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
		_, err := down.Write(b[4:])
		return err
	}
	if strings.HasPrefix(filepath.Base(file), "ssh-") {
		// Relecture SSH : flux de terminal, sans préambule RFB (le premier bloc est déjà de la
		// sortie). Les frappes éventuelles du navigateur sont lues puis ignorées : la relecture
		// ne pilote aucune cible.
		go func() { io.Copy(io.Discard, down); cancel() }()
		err = g.Vault.Replay(file, f, stream)
	} else {
		// Relecture VNC : le premier bloc est le handshake RFB, rejoué tel quel au navigateur.
		first := true
		err = g.Vault.Replay(file, f, func(b []byte) error {
			if first {
				first = false
				if err := rfb.Accept(down, b); err != nil {
					return err
				}
				// Les demandes d'image du navigateur sont lues puis ignorées.
				go func() { io.Copy(io.Discard, down); cancel() }()
				return nil
			}
			return stream(b)
		})
	}
	switch {
	case ctx.Err() != nil || errors.Is(err, io.EOF):
		return
	case err != nil:
		closeWS(ws, 4000, "enregistrement incomplet ou modifié")
	default:
		closeWS(ws, 4000, "fin de l'enregistrement")
	}
}
