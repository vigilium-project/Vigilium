package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/vigilium-project/vigilium/internal/audit"
	"github.com/vigilium-project/vigilium/internal/db"
	"github.com/vigilium-project/vigilium/internal/fido"
	"github.com/vigilium-project/vigilium/internal/portal"
	"github.com/vigilium-project/vigilium/internal/sdnotify"
)

// certs relit le certificat quand le fichier change : un renouvellement ne coupe aucune session.
type certs struct {
	cert, key string
	mu        sync.Mutex
	at        time.Time
	cur       *tls.Certificate
	exp       time.Time
}

func (c *certs) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	st, err := os.Stat(c.cert)
	if err == nil && (c.cur == nil || !st.ModTime().Equal(c.at)) {
		var n tls.Certificate
		if n, err = tls.LoadX509KeyPair(c.cert, c.key); err == nil {
			if len(n.Certificate) > 0 {
				if leaf, e := x509.ParseCertificate(n.Certificate[0]); e == nil {
					n.Leaf = leaf
					c.exp = leaf.NotAfter
				}
			}
			c.cur, c.at = &n, st.ModTime()
		}
	}
	if err != nil {
		slog.Error("certificat", "err", err)
		if c.cur == nil {
			return nil, err
		}
	}
	return c.cur, nil // en cas d'erreur, l'ancien certificat reste servi
}

// expiry rend la date d'expiration du certificat servi, ou le temps zéro si inconnue.
func (c *certs) expiry() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.exp
}

// couvre dit si le certificat servi est valable pour ce nom DNS.
func (c *certs) couvre(nom string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cur != nil && c.cur.Leaf != nil && c.cur.Leaf.VerifyHostname(nom) == nil
}

func runPortal(ctx context.Context) error {
	host := os.Getenv("BASTION_HOST")
	if host == "" {
		return errors.New("BASTION_HOST est vide : indiquez le nom DNS du bastion")
	}
	creds := os.Getenv("CREDENTIALS_DIRECTORY")
	c := &certs{cert: env("BASTION_CERT", filepath.Join(creds, "tls-cert")), key: env("BASTION_CERT_KEY", filepath.Join(creds, "tls-key"))}
	if _, err := c.get(nil); err != nil {
		return err
	}
	d, err := db.Open(filepath.Join(dataDir(), "bastion.db"))
	if err != nil {
		return err
	}
	defer d.Close()
	p, err := portal.New(d, host, env("BASTION_SOCKET", "/run/bastion/gateway.sock"))
	if err != nil {
		return err
	}
	p.Version = version
	p.FichierCap = capFichier() // même plafond que la passerelle, pour la seule route /fichier/envoi
	// Le portail lit lui-même BASTION_ROTATION pour n'AFFICHER le formulaire de rotation que si la
	// fonction est activée ; la passerelle garde le verrou qui fait foi.
	p.Rotation = envBool("BASTION_ROTATION")
	p.EtatFichier = env("BASTION_ETAT", filepath.Join(dataDir(), "etat.json"))
	p.MajSysteme = env("BASTION_MAJ_SYSTEME", filepath.Join(dataDir(), "maj-systeme.json"))
	// Mise à jour depuis le web : affichage et relais seulement (la passerelle décide). Le portail lit
	// disponible.json et resultat.json en lecture seule ; il n'écrit jamais la demande.
	p.MajWeb = envBool("BASTION_MAJ_WEB")
	p.MajDisponible = env("BASTION_MAJ_DISPONIBLE", "/var/lib/vigilium-maj/depot/disponible.json")
	p.MajResultat = env("BASTION_MAJ_RESULTAT", "/var/lib/vigilium-maj/resultat.json")
	p.Verifs = env("BASTION_VERIFS", "/run/bastion-verifs/etat.json")
	p.CertCouvre = c.couvre
	p.CertExpiry = c.expiry // la supervision affiche l'expiration du certificat TLS servi
	// Annuaires AD/LDAP (facultatif) : aucun => tous les comptes s'authentifient localement.
	ann, err := chargerAnnuaires(env("BASTION_LDAP_CONFIG", ""))
	if err != nil {
		return err
	}
	p.Annuaires = ann
	// Second facteur fort par clé FIDO2/WebAuthn. RPID par défaut = nom DNS du portail ; origine
	// par défaut = https://<host> : le MFA par clé marche ainsi d'office. Les deux
	// se règlent par BASTION_WEBAUTHN_RPID et BASTION_WEBAUTHN_ORIGINS (origines séparées par des
	// virgules) pour un déploiement sur un autre port ou domaine. Le TOTP reste le MFA obligatoire.
	var origines []string
	for _, o := range strings.Split(env("BASTION_WEBAUTHN_ORIGINS", "https://"+host), ",") {
		if o = strings.TrimSpace(o); o != "" {
			origines = append(origines, o)
		}
	}
	fs, err := fidoService(env("BASTION_WEBAUTHN_RPID", host), "Vigilium", origines)
	if err != nil {
		return err
	}
	p.Fido = fs
	go p.Watch(ctx)
	alertDays := 21
	if v, e := strconv.Atoi(os.Getenv("BASTION_CERT_ALERT_DAYS")); e == nil && v > 0 {
		alertDays = v
	}
	go surveillerCertificat(ctx, d, c, time.Duration(alertDays)*24*time.Hour)
	ln, err := net.Listen("tcp", env("BASTION_LISTEN", ":443"))
	if err != nil {
		return err
	}
	// Les délais ne touchent pas les sessions VNC : ils sont levés quand la connexion passe en WebSocket.
	srv := &http.Server{Handler: p.Handler(),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 20 * time.Second, WriteTimeout: 60 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 16 << 10,
		TLSConfig:   &tls.Config{MinVersion: tls.VersionTLS13, GetCertificate: c.get},
		BaseContext: func(net.Listener) context.Context { return ctx }}
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		<-ctx.Done()
		s, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		srv.Shutdown(s)
	}()
	go sdnotify.Watchdog(ctx)
	slog.Info("portail prêt", "adresse", ln.Addr().String(), "nom", host)
	sdnotify.Ready()
	if err := srv.ServeTLS(ln, "", ""); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	<-stopped
	return nil
}

// fidoService construit le service FIDO2/WebAuthn, ou le désactive proprement (nil, nil) quand
// le RPID est une adresse IP. WebAuthn impose un nom de domaine comme RPID ; le navigateur refuse
// une IP. Sur une installation joignable seulement par IP, on démarre donc sans MFA par clé (le TOTP
// reste le second facteur, les routes de clé répondent « non configurée » : échec fermé) plutôt
// que de refuser de démarrer. Pour activer le FIDO2, donner un nom DNS via BASTION_HOST ou
// BASTION_WEBAUTHN_RPID.
func fidoService(rpid, nom string, origines []string) (*fido.Service, error) {
	if net.ParseIP(rpid) != nil {
		slog.Warn("FIDO2 désactivé : le RPID est une adresse IP, WebAuthn exige un nom de domaine", "rpid", rpid)
		return nil, nil
	}
	return fido.New(fido.Config{RPID: rpid, Nom: nom, Origines: origines})
}

// surveillerCertificat prévient dans le journal, donc aussi chez le collecteur distant,
// quand le certificat TLS approche de son expiration ou l'a dépassée. La fenêtre d'alerte
// se règle par BASTION_CERT_ALERT_DAYS (21 jours par défaut).
func surveillerCertificat(ctx context.Context, d *sql.DB, c *certs, fenetre time.Duration) {
	controle := func() {
		exp := c.expiry()
		if exp.IsZero() {
			return
		}
		reste := time.Until(exp)
		jours := int(reste.Hours() / 24)
		switch {
		case reste <= 0:
			slog.Error("certificat TLS expiré", "le", exp.Format("2006-01-02"))
			audit.Log(ctx, d, "système", "", "certificat.expire", fmt.Sprintf("certificat TLS expiré le %s", exp.Format("2006-01-02")))
		case reste <= fenetre:
			slog.Warn("certificat TLS bientôt expiré", "jours", jours, "le", exp.Format("2006-01-02"))
			audit.Log(ctx, d, "système", "", "certificat.expiration_proche", fmt.Sprintf("certificat TLS expire le %s, dans %d jours", exp.Format("2006-01-02"), jours))
		}
	}
	controle()
	t := time.NewTicker(12 * time.Hour)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			controle()
		}
	}
}
