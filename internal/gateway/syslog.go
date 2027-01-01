package gateway

// Envoi du journal d'audit vers un collecteur distant.
//
// Chaque ligne validée est déjà émise vers journald ; cette copie-ci part EN PLUS, à l'initiative de la
// passerelle, vers un collecteur syslog distant en TCP + TLS (RFC 5424, encadrée par compte d'octets de la
// RFC 5425). Le journal local chaîné reste la référence : on n'y écrit jamais d'ici, on ne fait que relire
// les lignes déjà inscrites et les recopier. La reprise est sans trou ni doublon : « envoye » retient l'id
// de la dernière ligne transmise, y compris après un redémarrage.
//
// Le collecteur est vérifié par TLS : si un certificat (CA) est épinglé dans les réglages, la connexion
// n'est acceptée qu'avec lui ; sinon les racines du système valent. Un collecteur injoignable ne bloque
// jamais une session : l'envoi est réessayé au tour suivant, à partir de la dernière ligne confirmée.

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/vigilium-project/vigilium/internal/access"
	"github.com/vigilium-project/vigilium/internal/audit"
)

const (
	syslogIntervalle = 15 * time.Second
	syslogLot        = 500 // lignes par tour au plus, pour ne pas tout relire d'un coup
	syslogFacility   = 13  // « log audit » (RFC 5424)
	syslogEcriture   = 10 * time.Second
)

type syslogCfg struct {
	enabled bool
	host    string
	port    int
	ca      string
	envoye  int64
}

func (g *Gateway) lireSyslog(ctx context.Context) (syslogCfg, error) {
	var c syslogCfg
	err := g.DB.QueryRowContext(ctx, `SELECT enabled,host,port,ca_cert,envoye FROM syslog WHERE id=1`).
		Scan(&c.enabled, &c.host, &c.port, &c.ca, &c.envoye)
	return c, err
}

// SurveillerSyslog recopie en continu les nouvelles lignes du journal vers le collecteur distant, tant que
// l'envoi est activé. Lancée une fois au démarrage de la passerelle ; s'arrête avec le contexte.
func (g *Gateway) SurveillerSyslog(ctx context.Context) {
	t := time.NewTicker(syslogIntervalle)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := g.pousserSyslog(ctx); err != nil {
				slog.Warn("envoi du journal au collecteur distant", "err", err)
			}
		}
	}
}

// pousserSyslog envoie les lignes en attente (id > envoye) et n'avance « envoye » que pour celles
// réellement écrites sur la connexion. Les lignes sont lues d'abord, puis la connexion est ouverte : on ne
// tient pas de curseur de lecture ouvert pendant les écritures.
func (g *Gateway) pousserSyslog(ctx context.Context) error {
	cfg, err := g.lireSyslog(ctx)
	if err != nil {
		return err
	}
	if !cfg.enabled || cfg.host == "" {
		return nil
	}
	lignes, err := g.lignesSyslog(ctx, cfg.envoye)
	if err != nil || len(lignes) == 0 {
		return err
	}
	conn, err := g.dialSyslog(ctx, cfg)
	if err != nil {
		return err
	}
	defer conn.Close()
	host, _ := os.Hostname()
	if host == "" {
		host = "-"
	}
	var envoye int64
	var werr error
	for _, e := range lignes {
		if err := conn.SetWriteDeadline(time.Now().Add(syslogEcriture)); err != nil {
			werr = err
			break
		}
		if _, err := conn.Write(messageSyslog(host, e)); err != nil {
			werr = err
			break
		}
		envoye = e.ID
	}
	if envoye > cfg.envoye {
		// envoye<? : ne jamais reculer, même si deux tours se chevauchaient.
		if _, err := g.DB.ExecContext(ctx, `UPDATE syslog SET envoye=? WHERE id=1 AND envoye<?`, envoye, envoye); err != nil {
			return err
		}
	}
	return werr
}

func (g *Gateway) lignesSyslog(ctx context.Context, apres int64) ([]audit.Entry, error) {
	rows, err := g.DB.QueryContext(ctx, `SELECT id,ts,actor,ip,event,detail,prev,hash FROM audit WHERE id>? ORDER BY id LIMIT ?`, apres, syslogLot)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []audit.Entry
	for rows.Next() {
		var e audit.Entry
		if err := rows.Scan(&e.ID, &e.TS, &e.Actor, &e.IP, &e.Event, &e.Detail, &e.Prev, &e.Hash); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// dialSyslog ouvre la connexion TLS au collecteur. Un CA épinglé (PEM) est seul admis quand il est réglé ;
// sinon les racines du système valent. Le nom du serveur est toujours vérifié (jamais de TLS désactivé).
func (g *Gateway) dialSyslog(ctx context.Context, cfg syslogCfg) (net.Conn, error) {
	if cfg.port < 1 || cfg.port > 65535 {
		return nil, errors.New("port du collecteur invalide")
	}
	conf := &tls.Config{ServerName: cfg.host, MinVersion: tls.VersionTLS12}
	if strings.TrimSpace(cfg.ca) != "" {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(cfg.ca)) {
			return nil, errors.New("certificat du collecteur illisible : un PEM est attendu")
		}
		conf.RootCAs = pool
	}
	ctx, cancel := context.WithTimeout(ctx, connectTimeout)
	defer cancel()
	// Le collecteur est joint sur une adresse vérifiée, comme une cible : jamais la boucle locale (sauf
	// essais locaux) ni une adresse non routable (lien-local, multicast, non spécifiée). Les adresses
	// privées routables restent permises : un collecteur interne est légitime. Résolution unique puis
	// connexion à l'IP retenue, sans seconde résolution (pas de bascule d'adresse entre contrôle et
	// connexion). Le nom reste vérifié par TLS (ServerName).
	resoudre := g.resoudre
	if resoudre == nil {
		resoudre = net.DefaultResolver.LookupNetIP
	}
	ips, err := resoudre(ctx, "ip", cfg.host)
	if err != nil {
		return nil, fmt.Errorf("collecteur introuvable : %w", err)
	}
	var dernier error = errors.New("adresse du collecteur refusée (boucle locale ou adresse non routable)")
	for _, ip := range ips {
		ip = ip.Unmap()
		if !g.allowedEx(ip, &plan{}, false) {
			continue
		}
		d := &tls.Dialer{NetDialer: &net.Dialer{Timeout: connectTimeout}, Config: conf}
		c, e := d.DialContext(ctx, "tcp", netip.AddrPortFrom(ip, uint16(cfg.port)).String()) //#nosec G115 -- port borné à [1,65535] ci-dessus
		if e == nil {
			return c, nil
		}
		dernier = e
	}
	return nil, dernier
}

// messageSyslog met une ligne au format RFC 5424, encadrée par compte d'octets (RFC 5425, transport TLS).
// Le corps reprend le même JSON que la copie vers journald (numéro et empreinte compris) : un effacement se
// voit par un numéro manquant, une altération par l'empreinte.
func messageSyslog(host string, e audit.Entry) []byte {
	pri := syslogFacility*8 + severiteSyslog(e.Event)
	ts := time.Unix(e.TS, 0).UTC().Format(time.RFC3339)
	corps, _ := json.Marshal(map[string]any{
		"id": e.ID, "ts": e.TS, "event": e.Event, "actor": e.Actor,
		"ip": e.IP, "detail": e.Detail, "prev": e.Prev, "hash": e.Hash,
	})
	// MSG en UTF-8, précédé du BOM comme le veut la RFC 5424.
	msg := fmt.Sprintf("<%d>1 %s %s vigilium - %s - \ufeff%s", pri, ts, host, msgidSyslog(e.Event), corps)
	return []byte(strconv.Itoa(len(msg)) + " " + msg)
}

// severiteSyslog : un refus ou un échec est un avertissement (4), le reste une information notable (5).
func severiteSyslog(event string) int {
	for _, x := range []string{"refus", "refusee", "echec", "repere_different", "affaibli"} {
		if strings.Contains(event, x) {
			return 4
		}
	}
	return 5
}

// msgidSyslog borne le champ MSGID à de l'ASCII imprimable sans espace, 32 octets au plus (RFC 5424).
func msgidSyslog(event string) string {
	var b strings.Builder
	for _, r := range event {
		if r > 32 && r < 127 {
			b.WriteRune(r)
		}
		if b.Len() >= 32 {
			break
		}
	}
	if b.Len() == 0 {
		return "-"
	}
	return b.String()
}

// syslogSave enregistre les réglages du collecteur distant. Décidé ICI : administrateur complet et facteur
// frais (action sensible), comme pour le SMTP et la plage. Le portail ne fait que relayer.
func (g *Gateway) syslogSave(w http.ResponseWriter, r *http.Request) {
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
		reply(w, 403, map[string]string{"error": "accès refusé"})
		return
	}
	var in struct {
		Enabled       bool
		Host          string
		Port          int
		Ca            string
		Code, Facteur string
	}
	if !body(w, r, &in) {
		return
	}
	if in.Port < 1 || in.Port > 65535 {
		reply(w, 400, map[string]string{"error": "port invalide"})
		return
	}
	if in.Enabled && strings.TrimSpace(in.Host) == "" {
		reply(w, 400, map[string]string{"error": "serveur requis pour activer l'envoi"})
		return
	}
	if strings.TrimSpace(in.Ca) != "" && !x509.NewCertPool().AppendCertsFromPEM([]byte(in.Ca)) {
		reply(w, 400, map[string]string{"error": "certificat du collecteur illisible : un PEM est attendu"})
		return
	}
	if !g.facteurFrais(w, r, s.UserID, in.Code, in.Facteur) {
		return
	}
	var en int
	if in.Enabled {
		en = 1
	}
	if _, err := g.DB.ExecContext(ctx, `UPDATE syslog SET enabled=?,host=?,port=?,ca_cert=? WHERE id=1`,
		en, in.Host, in.Port, in.Ca); err != nil {
		g.fail(w, err)
		return
	}
	if err := audit.Log(ctx, g.DB, s.Name, clientIP(r), "syslog.modifie", fmt.Sprintf("actif=%t, collecteur=%s:%d", in.Enabled, in.Host, in.Port)); err != nil {
		g.fail(w, err)
		return
	}
	reply(w, 200, map[string]bool{"ok": true})
}

// syslogTester envoie une ligne d'essai au collecteur ENREGISTRÉ, même si l'envoi n'est pas encore activé,
// pour vérifier l'adresse et le certificat avant que le journal en dépende. Administrateur complet. La cause
// d'un échec est rendue telle quelle ; elle ne contient aucun secret.
func (g *Gateway) syslogTester(w http.ResponseWriter, r *http.Request) {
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
		reply(w, 403, map[string]string{"error": "accès refusé"})
		return
	}
	cfg, err := g.lireSyslog(ctx)
	if err != nil {
		g.fail(w, err)
		return
	}
	if strings.TrimSpace(cfg.host) == "" {
		reply(w, 400, map[string]string{"error": "aucun collecteur enregistré"})
		return
	}
	conn, err := g.dialSyslog(ctx, cfg)
	if err != nil {
		reply(w, 400, map[string]string{"error": "connexion au collecteur impossible : " + err.Error()})
		return
	}
	defer conn.Close()
	host, _ := os.Hostname()
	if host == "" {
		host = "-"
	}
	essai := audit.Entry{TS: time.Now().Unix(), Actor: "système", Event: "syslog.essai", Detail: "message d'essai depuis les réglages de Vigilium"}
	_ = conn.SetWriteDeadline(time.Now().Add(syslogEcriture))
	if _, err := conn.Write(messageSyslog(host, essai)); err != nil {
		reply(w, 400, map[string]string{"error": "envoi au collecteur impossible : " + err.Error()})
		return
	}
	reply(w, 200, map[string]bool{"ok": true})
}
