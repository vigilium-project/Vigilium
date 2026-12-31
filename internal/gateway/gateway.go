// Package gateway ouvre les sessions vers les cibles. C'est le seul composant qui détient la clé du coffre.
//
// Il écoute sur une socket Unix et revérifie tout lui-même : session, ticket, autorisation,
// approbation. Le portail ne fait que relayer le navigateur.
package gateway

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/coder/websocket"
	"github.com/pquerna/otp/totp"

	"github.com/vigilium-project/vigilium/internal/access"
	"github.com/vigilium-project/vigilium/internal/audit"
	"github.com/vigilium-project/vigilium/internal/auth"
	"github.com/vigilium-project/vigilium/internal/courriel"
	"github.com/vigilium-project/vigilium/internal/rfb"
	"github.com/vigilium-project/vigilium/internal/ssh"
	"github.com/vigilium-project/vigilium/internal/vault"
)

const (
	Cookie         = "__Host-bastion"
	maxSessions    = 50
	maxPerUser     = 5
	connectTimeout = 10 * time.Second
	consentTimeout = 90 * time.Second // l'utilisateur du poste doit pouvoir répondre
)

type Gateway struct {
	DB            *sql.DB
	Vault         *vault.Vault
	RecDir        string
	AllowLoopback bool          // essais locaux seulement
	Rotation      bool          // rotation du mot de passe d'un compte cible SSH ; désactivée par défaut, verrou côté passerelle
	ReseauxGlobal string        // BASTION_RESEAUX : plage des équipements tant qu'elle n'est pas réglée dans l'interface (voir plage.go)
	Poll          time.Duration // fréquence de contrôle d'une session ouverte
	MinFree       uint64        // octets libres requis sous RecDir pour ouvrir un enregistrement (0 = sans contrôle)
	WarnFree      uint64        // octets libres sous lesquels une alarme disque est émise (0 = sans alarme)
	KeepDays      int           // jours de conservation des enregistrements (0 = tout garder)

	FichierDir               string // zone de dépôt du transfert de fichiers (vide = transfert désactivé)
	FichierCap, FichierQuota int64  // plafond par fichier et quota du dépôt, en octets
	depot                    *depot // construit par PreparerFichiers ; nil = transfert désactivé

	mu     sync.Mutex
	active map[int64]int
	total  int
	open   sync.WaitGroup

	// Mise à jour depuis le web, désactivée par défaut (voir maj.go). Version est celle du programme.
	MajWeb                                 bool
	Version                                string
	MajDisponible, MajDemande, MajResultat string
	majMu                                  sync.Mutex

	resoudre func(ctx context.Context, reseau, nom string) ([]netip.Addr, error) // résolution DNS, remplacée en test ; nil = celle du système

	plageMu sync.Mutex // un seul changement de la plage des équipements à la fois (voir plage.go)

	webMu sync.Mutex // une console web s'ouvre une seule fois (voir ouvrirWeb)

	bocauxMu sync.Mutex       // protège bocaux
	bocaux   map[int64]*bocal // cookies des équipements, par console ouverte (voir web_relais.go)

	rotMu   sync.Mutex            // protège rotVerr
	rotVerr map[int64]*sync.Mutex // un verrou par compte (rotation et saisie du secret sérialisées)

	// fabriqueEnvoyeur construit l'envoyeur du code e-mail à partir des réglages SMTP. nil = envoi
	// SMTP réel (courriel.SMTP). Remplacé en test par un envoyeur simulé.
	fabriqueEnvoyeur func(courriel.SMTP) courriel.Envoyeur
}

// Wait attend la fin propre des sessions (journal et enregistrement) lors d'un arrêt du service.
func (g *Gateway) Wait(limit time.Duration) {
	done := make(chan struct{})
	go func() { g.open.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(limit):
		slog.Warn("des sessions n'ont pas fini à temps")
	}
}

func (g *Gateway) Handler() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("GET /ws/vnc", g.serveVNC)
	m.HandleFunc("GET /ws/ssh", g.serveSSH)
	m.HandleFunc("GET /ws/replay", g.serveReplay)
	m.HandleFunc("POST /totp/begin", g.totpBegin)
	m.HandleFunc("POST /totp/verify", g.totpVerify)
	m.HandleFunc("POST /account/secret", g.accountSecret)
	m.HandleFunc("POST /account/rotate", g.accountRotate)
	m.HandleFunc("POST /target/rehome", g.targetRehome)
	m.HandleFunc("POST /maj/demander", g.majDemander)
	m.HandleFunc("POST /email-code/send", g.emailCodeSend)
	m.HandleFunc("POST /email-code/verify", g.emailCodeVerify)
	m.HandleFunc("POST /email-code/send-sensible", g.emailSensibleSend)
	m.HandleFunc("POST /email-notice", g.emailNotice)
	m.HandleFunc("POST /smtp/save", g.smtpSave)
	m.HandleFunc("POST /plage", g.plageLire)
	m.HandleFunc("POST /plage/save", g.plageSave)
	m.HandleFunc("POST /cible/empreinte", g.webEmpreinte) // inspection du cert d'une console web (première confiance)
	m.HandleFunc("POST /stockage", g.stockage)
	m.HandleFunc("POST /fichier/envoi", g.fichierEnvoi)
	m.HandleFunc("GET /fichier/reception", g.fichierReception)
	// Console web, toutes méthodes. Hors du ServeMux, qui « nettoie » les chemins : l'équipement doit
	// recevoir exactement celui que le navigateur a demandé.
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/web/") {
			g.serveWeb(w, r)
			return
		}
		m.ServeHTTP(w, r)
	})
}

func (g *Gateway) session(r *http.Request) (*auth.Session, error) {
	c, err := r.Cookie(Cookie)
	if err != nil {
		return nil, nil
	}
	s, err := auth.Lookup(r.Context(), g.DB, auth.Hash(c.Value))
	if err != nil || s == nil || s.Stage != auth.StageFull {
		return nil, err
	}
	return s, nil
}

func clientIP(r *http.Request) string {
	a, err := netip.ParseAddr(r.Header.Get("X-Bastion-Client"))
	if err != nil {
		return "inconnue"
	}
	return a.String()
}

func reply(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func body(w http.ResponseWriter, r *http.Request, v any) bool {
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
	d.DisallowUnknownFields()
	if d.Decode(v) != nil {
		reply(w, 400, map[string]string{"error": "requête invalide"})
		return false
	}
	return true
}

func (g *Gateway) fail(w http.ResponseWriter, err error) {
	slog.Error("passerelle", "err", err)
	reply(w, 500, map[string]string{"error": "erreur interne"})
}

// ---- TOTP : le secret ne quitte la passerelle qu'une fois, à l'inscription.

func (g *Gateway) totpBegin(w http.ResponseWriter, r *http.Request) {
	var in struct{ User int64 }
	if !body(w, r, &in) {
		return
	}
	// Anti-escalade exigée CÔTÉ PASSERELLE (invariant) : l'inscription d'un TOTP n'est ouverte qu'à un
	// compte dont les facteurs incluent le TOTP ('totp' ou 'both'). Un compte en e-mail seul ne peut pas
	// s'ajouter un TOTP de lui-même : l'administrateur seul décide des facteurs d'un compte.
	var name string
	if err := g.DB.QueryRowContext(r.Context(), `SELECT name FROM users WHERE id=? AND totp_ok=0 AND disabled=0 AND mfa_kind IN('totp','both')`, in.User).Scan(&name); err != nil {
		reply(w, 409, map[string]string{"error": "TOTP déjà configuré ou non prévu pour ce compte"})
		return
	}
	k, err := totp.Generate(totp.GenerateOpts{Issuer: "Bastion", AccountName: name, SecretSize: 20})
	if err != nil {
		g.fail(w, err)
		return
	}
	_, err = g.DB.ExecContext(r.Context(), `UPDATE users SET totp_enc=?,totp_step=0 WHERE id=? AND totp_ok=0`,
		g.Vault.Seal(vault.TOTPContext(in.User), []byte(k.Secret())), in.User)
	if err != nil {
		g.fail(w, err)
		return
	}
	reply(w, 200, map[string]string{"secret": k.Secret(), "uri": k.URL()})
}

func (g *Gateway) totpVerify(w http.ResponseWriter, r *http.Request) {
	var in struct {
		User    int64
		Code    string
		Facteur string
	}
	if !body(w, r, &in) {
		return
	}
	// facteurFrais choisit le facteur selon le compte (TOTP, ou code e-mail si l'administrateur l'a
	// configuré) : ce point d'appel sert aussi les actions sensibles relayées par le portail. Pour un
	// compte à deux facteurs, le portail indique lequel la personne a choisi (in.Facteur).
	if !g.facteurFrais(w, r, in.User, in.Code, in.Facteur) {
		return
	}
	reply(w, 200, map[string]bool{"ok": true})
}

// totpFrais vérifie et CONSOMME un code TOTP de l'utilisateur. Les essais sont limités et un code ne
// sert qu'une fois. En cas de refus, la réponse est déjà écrite et l'appelant s'arrête. 403 signifie que
// le compte n'a pas de TOTP : aucun autre facteur ne le remplace ici.
func (g *Gateway) totpFrais(w http.ResponseWriter, r *http.Request, user int64, code string) bool {
	ctx := r.Context()
	var sans bool
	if err := g.DB.QueryRowContext(ctx, `SELECT totp_enc IS NULL FROM users WHERE id=? AND disabled=0`, user).Scan(&sans); err != nil && !errors.Is(err, sql.ErrNoRows) {
		g.fail(w, err)
		return false
	}
	if sans {
		reply(w, 403, map[string]string{"error": "aucun code TOTP n'est configuré sur ce compte, et cette action en exige un"})
		return false
	}
	key := fmt.Sprintf("totp|%d", user)
	wait, err := auth.Reserve(ctx, g.DB, key, 5)
	if err != nil {
		g.fail(w, err)
		return false
	}
	if wait > 0 {
		reply(w, 429, map[string]any{"error": "trop d'essais", "wait": int(wait.Seconds())})
		return false
	}
	var box []byte
	if err := g.DB.QueryRowContext(ctx, `SELECT totp_enc FROM users WHERE id=? AND disabled=0`, user).Scan(&box); err != nil {
		reply(w, 401, map[string]string{"error": "code refusé"})
		return false
	}
	secret, err := g.Vault.Open(vault.TOTPContext(user), box)
	if err != nil {
		g.fail(w, err)
		return false
	}
	step, ok := matchTOTP(string(secret), code, time.Now())
	if ok {
		// Un code ne sert qu'une fois : le pas de temps doit toujours augmenter.
		res, err := g.DB.ExecContext(ctx, `UPDATE users SET totp_ok=1,totp_step=? WHERE id=? AND totp_step<?`, step, user, step)
		if err != nil {
			g.fail(w, err)
			return false
		}
		n, _ := res.RowsAffected()
		ok = n == 1
	}
	if !ok {
		reply(w, 401, map[string]string{"error": "code refusé"})
		return false
	}
	if err := auth.Clear(ctx, g.DB, key); err != nil {
		g.fail(w, err)
		return false
	}
	return true
}

func matchTOTP(secret, code string, now time.Time) (int64, bool) {
	for _, d := range []int64{0, -1, 1} {
		t := now.Add(time.Duration(d) * 30 * time.Second)
		want, err := totp.GenerateCode(secret, t)
		if err == nil && subtle.ConstantTimeCompare([]byte(want), []byte(code)) == 1 {
			return t.Unix() / 30, true
		}
	}
	return 0, false
}

func (g *Gateway) accountSecret(w http.ResponseWriter, r *http.Request) {
	s, err := g.session(r)
	if err != nil {
		g.fail(w, err)
		return
	}
	lvl := 0
	if s != nil {
		if lvl, err = access.Level(r.Context(), g.DB, s.UserID, "accounts"); err != nil {
			g.fail(w, err)
			return
		}
	}
	if lvl != access.Edit {
		reply(w, 403, map[string]string{"error": "accès refusé"})
		return
	}
	var in struct {
		Account int64
		Secret  string
	}
	if !body(w, r, &in) {
		return
	}
	// Verrou par compte : sérialise avec la rotation du même compte.
	verrou := g.compteVerrou(in.Account)
	verrou.Lock()
	defer verrou.Unlock()
	var name, user, nets string
	if err := g.DB.QueryRowContext(r.Context(), `SELECT name,username,networks FROM accounts WHERE id=?`, in.Account).Scan(&name, &user, &nets); err != nil {
		reply(w, 404, map[string]string{"error": "compte inconnu"})
		return
	}
	if err := audit.Log(r.Context(), g.DB, s.Name, clientIP(r), "secret.modifie", name); err != nil {
		g.fail(w, err)
		return
	}
	// La saisie manuelle pose le secret ET vide une éventuelle rotation en attente.
	if err := g.promouvoir(r.Context(), in.Account, user, nets, []byte(in.Secret)); err != nil {
		g.fail(w, err)
		return
	}
	reply(w, 200, map[string]bool{"ok": true})
}

// ---- Sessions VNC

type plan struct {
	sess              *auth.Session
	grant             *access.Grant
	machine           int64
	mName, host, mode string
	kind, scheme      string
	port              int
	weak              bool
	account, user     string
	networks, reason  string
	secret            []byte
	machineAccount    int64
	max               time.Duration
	web               jetonWeb // console web seulement
	sansCompte        bool     // networks vient de la plage des équipements, pas d'un compte
}

// compteCible donne l'id du compte à utiliser pour cette session : celui relié à la cible
// (1 pour 1), sinon celui de l'autorisation (compatibilité avec les cibles pas encore reliées).
// Rend 0 si aucun des deux n'est défini.
func (p *plan) compteCible() int64 {
	if p.machineAccount != 0 {
		return p.machineAccount
	}
	return p.grant.AccountID
}

// authorize consomme le ticket et refait toutes les vérifications pour OUVRIR une session.
func (g *Gateway) authorize(ctx context.Context, r *http.Request) (*plan, error) {
	return g.autoriser(ctx, r)
}

// autoriser consomme le ticket et refait toutes les vérifications : session, ticket et autorisation
// (droits, plage horaire, MFA, motif). La décision d'accès repose sur access.Check ; il n'y a pas
// d'étape d'approbation.
func (g *Gateway) autoriser(ctx context.Context, r *http.Request) (*plan, error) {
	s, err := g.session(r)
	if err != nil {
		return nil, err
	}
	if s == nil {
		return nil, access.ErrDenied
	}
	p := &plan{sess: s}
	var grantID, expires int64
	var mfa bool
	var web string
	err = g.DB.QueryRowContext(ctx, `DELETE FROM tickets WHERE hash=? RETURNING web_hash,machine_id,grant_id,reason,mfa,expires`,
		auth.Hash(r.URL.Query().Get("ticket"))).Scan(&web, &p.machine, &grantID, &p.reason, &mfa, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return p, access.ErrDenied
	}
	if err != nil {
		return p, err
	}
	if web != s.Hash || time.Now().Unix() > expires {
		return p, access.ErrDenied
	}
	if err = g.DB.QueryRowContext(ctx, `SELECT name,host,port,auth,allow_weak,kind,scheme,coalesce(account_id,0) FROM machines WHERE id=?`, p.machine).
		Scan(&p.mName, &p.host, &p.port, &p.mode, &p.weak, &p.kind, &p.scheme, &p.machineAccount); err != nil {
		return p, err
	}
	if p.grant, err = access.Check(ctx, g.DB, s.UserID, grantID, p.machine, time.Now()); err != nil {
		return p, err
	}
	if p.grant.NeedMFA && !mfa {
		return p, errors.New("code TOTP requis")
	}
	if p.grant.NeedReason && strings.TrimSpace(p.reason) == "" {
		return p, errors.New("motif requis")
	}
	p.max = time.Duration(p.grant.MaxMin) * time.Minute
	if p.mode != "none" {
		acc := p.compteCible()
		if acc == 0 {
			return p, errors.New("aucun compte cible pour cette cible")
		}
		var box []byte
		err := g.DB.QueryRowContext(ctx, `SELECT name,username,networks,secret_enc FROM accounts WHERE id=?`, acc).
			Scan(&p.account, &p.user, &p.networks, &box)
		if err != nil {
			return p, errors.New("aucun compte cible pour cette cible")
		}
		if p.secret, err = g.Vault.Open(vault.AccountContext(acc, p.user, p.networks), box); err != nil {
			return p, err
		}
	}
	return p, nil
}

func (g *Gateway) reserve(uid int64) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.active == nil {
		g.active = map[int64]int{}
	}
	if g.total >= maxSessions || g.active[uid] >= maxPerUser {
		return false
	}
	g.total++
	g.active[uid]++
	g.open.Add(1)
	return true
}

func (g *Gateway) release(uid int64) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.open.Done()
	g.total--
	if g.active[uid]--; g.active[uid] == 0 {
		delete(g.active, uid)
	}
}

// dial résout le nom puis se connecte à l'adresse vérifiée : pas de seconde résolution possible.
func (g *Gateway) dial(ctx context.Context, p *plan) (net.Conn, error) {
	return g.dialPort(ctx, p, p.port, p.mode != "none")
}

// dialPort résout le nom puis se connecte au port voulu sur une adresse vérifiée : pas de seconde
// résolution possible. enforceNet exige que l'adresse appartienne aux réseaux du compte cible. Il
// est TOUJOURS vrai pour une cible SSH (qui a toujours un compte). Pour le VNC il suit le mode : un
// poste sans compte (mode « none ») n'a pas de réseau à opposer.
func (g *Gateway) dialPort(ctx context.Context, p *plan, port int, enforceNet bool) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, connectTimeout)
	defer cancel()
	resoudre := g.resoudre
	if resoudre == nil {
		resoudre = net.DefaultResolver.LookupNetIP
	}
	ips, err := resoudre(ctx, "ip", p.host)
	if err != nil {
		return nil, refusCible{rfb.Refused{Msg: "nom de machine introuvable"}, RaisonNom}
	}
	err = refusCible{rfb.Refused{Msg: "adresse interdite : hors des réseaux du compte cible"}, RaisonInterdite}
	for _, ip := range ips {
		ip = ip.Unmap()
		if !g.allowedEx(ip, p, enforceNet) {
			if e, ok := err.(refusCible); ok && e.raison == RaisonInterdite && g.allowedEx(ip, p, false) {
				if e.raison = RaisonHorsCompte; p.sansCompte {
					e.raison = RaisonHorsPlage
				}
				err = e
			}
			continue
		}
		var d net.Dialer
		c, e := d.DialContext(ctx, "tcp", netip.AddrPortFrom(ip, uint16(port)).String())
		if e == nil {
			return c, nil
		}
		slog.Warn("connexion à la cible", "machine", p.mName, "err", e)
		err = refusCible{rfb.Refused{Msg: "machine injoignable"}, raisonConnexion(e)}
	}
	return nil, err
}

func (g *Gateway) allowed(ip netip.Addr, p *plan) bool {
	return g.allowedEx(ip, p, p.mode != "none")
}

func (g *Gateway) allowedEx(ip netip.Addr, p *plan, enforceNet bool) bool {
	if ip.IsLoopback() {
		if !g.AllowLoopback {
			return false
		}
	} else if !ip.IsGlobalUnicast() {
		return false
	}
	if !enforceNet {
		return true
	}
	return InNetworks(p.networks, ip)
}

func InNetworks(list string, ip netip.Addr) bool {
	for _, s := range strings.Fields(strings.ReplaceAll(list, ",", " ")) {
		if n, err := netip.ParsePrefix(s); err == nil && n.Contains(ip) {
			return true
		}
	}
	return false
}

const (
	fichierTimeout    = 5 * time.Minute  // délai d'un transfert complet (dépôt -> poste ou poste -> dépôt)
	permissionTimeout = 15 * time.Second // réponse du poste à la demande de transfert
	// dossierPoste est le seul dossier du poste où l'on dépose et d'où l'on récupère un fichier : « Documents
	// publics », présent sur tout Windows. Un poste UltraVNC exige un chemin complet.
	dossierPoste = `C:\Users\Public\Documents`
	maxEntrees   = 10000 // entrées lues dans un dossier du poste
)

// PreparerFichiers construit la zone de dépôt du transfert de fichiers (dossier 0700). Sans dossier
// configuré, ou avec un plafond par fichier nul ou négatif, le transfert reste désactivé : depot
// demeure nil et les points /fichier/* refusent. À appeler une fois au démarrage.
func (g *Gateway) PreparerFichiers() error {
	if g.FichierDir == "" || g.FichierCap <= 0 {
		return nil
	}
	if err := os.MkdirAll(g.FichierDir, 0o700); err != nil {
		return err
	}
	g.depot = &depot{racine: g.FichierDir, capFichier: g.FichierCap, quota: g.FichierQuota}
	slog.Info("transfert de fichiers activé", "dossier", g.FichierDir, "plafond_Mo", g.FichierCap>>20, "quota_Mo", g.FichierQuota>>20)
	return nil
}

// connexionFT ouvre une connexion dédiée au poste, authentifiée exactement comme la session, pour
// un transfert de fichiers (modèle courtier). Elle ne demande JAMAIS de mise à jour d'image : le
// transfert n'a donc aucun effet sur le flux noVNC en direct. Le secret du coffre est effacé dès
// l'authentification faite. La connexion rendue porte déjà un délai couvrant tout le transfert. Un poste
// qui n'est pas UltraVNC rend errHorsUltra : le transfert est une extension d'UltraVNC.
func (g *Gateway) connexionFT(ctx context.Context, p *plan) (net.Conn, *rfb.Transfert, error) {
	up, err := g.dial(ctx, p)
	if err != nil {
		return nil, nil, err
	}
	up.SetDeadline(time.Now().Add(consentTimeout))
	_, _, ultra, err := rfb.Connect(up, rfb.Options{Mode: p.mode, AllowWeak: p.weak, User: p.user,
		Password: string(p.secret), Info: p.sess.Display + " (transfert via le bastion)"})
	clear(p.secret)
	if err == nil && !ultra {
		err = errHorsUltra
	}
	if err != nil {
		up.Close()
		return nil, nil, err
	}
	up.SetDeadline(time.Now().Add(permissionTimeout))
	t, err := rfb.OuvrirTransfert(up)
	if err != nil {
		up.Close()
		var delai net.Error
		if errors.As(err, &delai) && delai.Timeout() {
			err = rfb.Refused{Msg: "le poste n'a pas répondu à la demande de transfert : vérifier que le transfert de fichiers est activé dans UltraVNC"}
		} else if errors.Is(err, rfb.ErrTransfertInterdit) {
			err = rfb.Refused{Msg: err.Error()}
		}
		return nil, nil, err
	}
	up.SetDeadline(time.Now().Add(fichierTimeout))
	return up, t, nil
}

var errHorsUltra = rfb.Refused{Msg: "le poste ne gère pas le transfert de fichiers (hors UltraVNC)"}

// refusFichier dit pourquoi un transfert ne peut pas avoir lieu, une condition à la fois : zone de
// transfert désactivée côté serveur (BASTION_FT_CAP à 0), droit d'envoi ou de réception absent de
// l'autorisation. Renvoie ok à vrai si les deux conditions sont réunies. Le droit reste exigé ici,
// côté passerelle ; le portail ne décide jamais.
func (g *Gateway) refusFichier(p *plan, droit access.Features) (string, bool) {
	if g.depot == nil {
		return "transfert de fichiers désactivé sur le serveur (BASTION_FT_CAP)", false
	}
	if !p.grant.Features.Has(droit) {
		if droit == access.FileSend {
			return p.mName + " : droit d'envoi de fichier absent de l'autorisation", false
		}
		return p.mName + " : droit de réception de fichier absent de l'autorisation", false
	}
	return "", true
}

// fichierEnvoi reçoit un fichier du navigateur (HTTPS, relayé par le portail) et le pousse vers le
// poste. Tout est revérifié ici : session, ticket, autorisation et droit FileSend. Le fichier est
// d'abord déposé dans la zone dédiée (plafond, quota, SHA-256 exacts) puis envoyé sur une connexion
// dédiée. Il est effacé à la fin comme en cas d'échec, et chaque transfert est journalisé.
func (g *Gateway) fichierEnvoi(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	ip := clientIP(r)
	p, err := g.autoriser(ctx, r)
	if p == nil {
		if err != nil && !errors.Is(err, access.ErrDenied) {
			slog.Error("autorisation", "err", err)
		}
		http.Error(w, "accès refusé", http.StatusForbidden)
		return
	}
	defer clear(p.secret)
	name := p.sess.Name
	if err != nil {
		audit.Log(ctx, g.DB, name, ip, "session.fichier_refuse", p.mName+" : "+err.Error())
		http.Error(w, "accès refusé", http.StatusForbidden)
		return
	}
	if msg, ok := g.refusFichier(p, access.FileSend); !ok {
		audit.Log(ctx, g.DB, name, ip, "session.fichier_refuse", p.mName+" : "+msg)
		http.Error(w, msg, http.StatusForbidden)
		return
	}
	nom, err := nomPoste(r.URL.Query().Get("nom"))
	if err != nil {
		audit.Log(ctx, g.DB, name, ip, "session.fichier_refuse", p.mName+" : "+err.Error())
		http.Error(w, "nom refusé : "+err.Error(), http.StatusBadRequest)
		return
	}
	st, err := g.depot.recevoir(nom, http.MaxBytesReader(w, r.Body, g.FichierCap+1))
	if err != nil {
		code, msg := http.StatusBadRequest, "fichier refusé : "+err.Error()
		if errors.Is(err, errFichierTropGrand) {
			code, msg = http.StatusRequestEntityTooLarge, "fichier trop grand (plafond "+strconv.FormatInt(g.FichierCap>>20, 10)+" Mio)"
		} else if errors.Is(err, errQuotaDepot) {
			code, msg = http.StatusInsufficientStorage, "quota de la zone de transfert atteint"
		}
		audit.Log(ctx, g.DB, name, ip, "session.fichier_refuse", p.mName+" : "+msg)
		http.Error(w, msg, code)
		return
	}
	defer g.depot.supprimer(st)

	conn, tr, err := g.connexionFT(ctx, p)
	if err != nil {
		msg := "connexion au poste impossible"
		if e := (rfb.Refused{}); errors.As(err, &e) {
			msg = e.Msg
		} else {
			slog.Warn("transfert", "machine", p.mName, "err", err)
		}
		audit.Log(ctx, g.DB, name, ip, "session.fichier_echec", p.mName+" : "+msg)
		http.Error(w, msg, http.StatusBadGateway)
		return
	}
	defer conn.Close()

	f, err := os.Open(st.chemin)
	if err != nil {
		audit.Log(ctx, g.DB, name, ip, "session.fichier_echec", p.mName+" : lecture du dépôt")
		http.Error(w, "erreur interne", http.StatusInternalServerError)
		return
	}
	defer f.Close()

	if err := g.pousser(tr, st, f); err != nil {
		code, msg := http.StatusBadGateway, "transfert interrompu"
		switch {
		case errors.Is(err, errDejaPresent):
			code, msg = http.StatusConflict, err.Error()
		case errors.Is(err, rfb.ErrTransfertRefuse), errors.Is(err, rfb.ErrDossierIllisible), errors.Is(err, errNonRetrouve):
			msg = err.Error()
		default:
			slog.Warn("transfert", "machine", p.mName, "err", err)
		}
		audit.Log(ctx, g.DB, name, ip, "session.fichier_echec", fmt.Sprintf("%s : %s (%s)", p.mName, st.nom, msg))
		http.Error(w, msg, code)
		return
	}
	audit.Log(ctx, g.DB, name, ip, "session.fichier",
		fmt.Sprintf("vers %s : %s (%d o, SHA-256 %s)", p.mName, dossierPoste+`\`+st.nom, st.taille, st.sha))
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"nom": st.nom, "taille": st.taille, "sha": st.sha})
}

var (
	errDejaPresent = errors.New("un fichier porte déjà ce nom dans " + dossierPoste + " sur le poste : il n'est pas remplacé")
	errNonRetrouve = errors.New("le poste n'a pas gardé le fichier en entier")
)

// pousser envoie le fichier dans dossierPoste. Un fichier déjà présent n'est jamais remplacé, et le résultat
// est relu : le protocole n'a pas d'accusé de réception, un envoi sans erreur ne prouve rien.
func (g *Gateway) pousser(tr *rfb.Transfert, st *fichierStocke, f io.Reader) error {
	l, err := tr.Lister(dossierPoste, maxEntrees)
	if err != nil {
		return err
	}
	if _, ok := trouver(l, st.nom); ok {
		return errDejaPresent
	}
	if err := tr.Envoyer(dossierPoste+`\`+st.nom, uint64(st.taille), time.Now(), f); err != nil {
		return err
	}
	if l, err = tr.Lister(dossierPoste, maxEntrees); err != nil {
		return err
	}
	if e, ok := trouver(l, st.nom); !ok || e.Taille != st.taille {
		return errNonRetrouve
	}
	return nil
}

func trouver(l []rfb.Entree, nom string) (rfb.Entree, bool) {
	for _, e := range l {
		if strings.EqualFold(e.Nom, nom) { // Windows ne distingue pas la casse
			return e, true
		}
	}
	return rfb.Entree{}, false
}

// fichierReception télécharge un fichier DEPUIS le poste et le renvoie au navigateur (HTTPS, relayé
// par le portail). Tout est revérifié ici : session, ticket, autorisation et droit FileRecv. Le
// fichier est tiré sur une connexion dédiée (jamais d'image), déposé dans la zone dédiée (plafond,
// quota, SHA-256), journalisé, renvoyé en pièce jointe, puis supprimé (à la fin comme en cas
// d'échec). Seul un nom simple est accepté : le téléchargement arborescent viendra avec l'interface.
func (g *Gateway) fichierReception(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	ip := clientIP(r)
	p, err := g.autoriser(ctx, r)
	if p == nil {
		if err != nil && !errors.Is(err, access.ErrDenied) {
			slog.Error("autorisation", "err", err)
		}
		http.Error(w, "accès refusé", http.StatusForbidden)
		return
	}
	defer clear(p.secret)
	name := p.sess.Name
	if err != nil {
		audit.Log(ctx, g.DB, name, ip, "session.fichier_refuse", p.mName+" : "+err.Error())
		http.Error(w, "accès refusé", http.StatusForbidden)
		return
	}
	if msg, ok := g.refusFichier(p, access.FileRecv); !ok {
		audit.Log(ctx, g.DB, name, ip, "session.fichier_refuse", p.mName+" : "+msg)
		http.Error(w, msg, http.StatusForbidden)
		return
	}
	nom := r.URL.Query().Get("nom")
	nom, err = nomPoste(nom)
	if err != nil {
		audit.Log(ctx, g.DB, name, ip, "session.fichier_refuse", p.mName+" : "+err.Error())
		http.Error(w, "nom refusé : "+err.Error(), http.StatusBadRequest)
		return
	}

	conn, tr, err := g.connexionFT(ctx, p)
	if err != nil {
		msg := "connexion au poste impossible"
		if e := (rfb.Refused{}); errors.As(err, &e) {
			msg = e.Msg
		} else {
			slog.Warn("transfert", "machine", p.mName, "err", err)
		}
		audit.Log(ctx, g.DB, name, ip, "session.fichier_echec", p.mName+" : "+msg)
		http.Error(w, msg, http.StatusBadGateway)
		return
	}
	defer conn.Close()

	st, err := g.depot.recevoirDepuis(nom, func(dst io.Writer, borne int64) (int64, error) {
		return tr.Recevoir(dossierPoste+`\`+nom, dst, borne)
	})
	if err != nil {
		if errors.Is(err, rfb.ErrTransfertRefuse) {
			audit.Log(ctx, g.DB, name, ip, "session.fichier_refuse", fmt.Sprintf("%s : %s refusé ou introuvable", p.mName, nom))
			http.Error(w, "le poste a refusé le fichier : introuvable dans "+dossierPoste+", ou verrouillé", http.StatusNotFound)
			return
		}
		if errors.Is(err, rfb.ErrPlafond) {
			msg := "fichier trop grand (plafond " + strconv.FormatInt(g.FichierCap>>20, 10) + " Mio)"
			audit.Log(ctx, g.DB, name, ip, "session.fichier_refuse", fmt.Sprintf("%s : %s, %s", p.mName, nom, msg))
			http.Error(w, msg, http.StatusRequestEntityTooLarge)
			return
		}
		slog.Warn("transfert", "machine", p.mName, "err", err)
		audit.Log(ctx, g.DB, name, ip, "session.fichier_echec", fmt.Sprintf("%s : %s (%s)", p.mName, nom, err))
		http.Error(w, "transfert interrompu", http.StatusBadGateway)
		return
	}
	defer g.depot.supprimer(st)

	audit.Log(ctx, g.DB, name, ip, "session.fichier",
		fmt.Sprintf("depuis %s : %s (%d o, SHA-256 %s)", p.mName, dossierPoste+`\`+st.nom, st.taille, st.sha))

	f, err := os.Open(st.chemin)
	if err != nil {
		audit.Log(ctx, g.DB, name, ip, "session.fichier_echec", p.mName+" : lecture du dépôt")
		http.Error(w, "erreur interne", http.StatusInternalServerError)
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", st.nom))
	w.Header().Set("Content-Length", fmt.Sprint(st.taille))
	io.Copy(w, f)
}

func (g *Gateway) serveVNC(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	ip := clientIP(r)
	p, err := g.authorize(ctx, r)
	if p == nil {
		if err != nil && !errors.Is(err, access.ErrDenied) {
			slog.Error("autorisation", "err", err)
		}
		http.Error(w, "accès refusé", http.StatusForbidden)
		return
	}
	// L'origine est vérifiée ici : un autre site ne peut pas ouvrir ce flux.
	ws, werr := websocket.Accept(w, r, &websocket.AcceptOptions{CompressionMode: websocket.CompressionDisabled})
	if werr != nil {
		return
	}
	defer ws.CloseNow()
	ws.SetReadLimit(2 << 20)
	if err != nil {
		audit.Log(ctx, g.DB, p.sess.Name, ip, "session.refusee", p.mName+" : "+err.Error())
		closeWS(ws, 4003, err.Error())
		return
	}
	if p.kind != "vnc" {
		audit.Log(ctx, g.DB, p.sess.Name, ip, "session.refusee", p.mName+" : cette cible n'est pas une cible VNC")
		closeWS(ws, 4003, "cette cible n'est pas une cible VNC")
		return
	}
	if !g.reserve(p.sess.UserID) {
		closeWS(ws, 4008, "trop de sessions ouvertes")
		return
	}
	defer g.release(p.sess.UserID)
	reason := g.run(ctx, ws, p, ip)
	closeWS(ws, 4000, reason)
}

func closeWS(ws *websocket.Conn, code websocket.StatusCode, reason string) {
	for len(reason) > 120 {
		r := []rune(reason)
		reason = string(r[:len(r)-1])
	}
	ws.Close(code, reason)
}

// freeBytes rend l'espace disponible, en octets, pour le système de fichiers de dir.
func freeBytes(dir string) (uint64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return 0, err
	}
	return st.Bavail * uint64(st.Bsize), nil
}

// SurveillerDisque émet une alarme dans le journal (donc chez le collecteur distant) quand
// l'espace libre du dossier des enregistrements passe sous WarnFree, et le signale rétabli
// quand il repasse au-dessus. La suppression automatique après la durée de conservation est
// faite à part, par PurgerEnregistrements.
func (g *Gateway) SurveillerDisque(ctx context.Context) {
	if g.WarnFree == 0 {
		return
	}
	alerte := false
	controle := func() {
		free, err := freeBytes(g.RecDir)
		if err != nil {
			slog.Error("espace disque", "dossier", g.RecDir, "err", err)
			return
		}
		switch {
		case free < g.WarnFree && !alerte:
			alerte = true
			slog.Warn("espace disque faible pour les enregistrements", "libre_Mo", free>>20)
			audit.Log(ctx, g.DB, "système", "", "enregistrement.espace_faible", fmt.Sprintf("espace libre sous le seuil : %d Mo dans %s", free>>20, g.RecDir))
		case free >= g.WarnFree && alerte:
			alerte = false
			slog.Info("espace disque rétabli pour les enregistrements", "libre_Mo", free>>20)
			audit.Log(ctx, g.DB, "système", "", "enregistrement.espace_retabli", fmt.Sprintf("espace libre rétabli : %d Mo dans %s", free>>20, g.RecDir))
		}
	}
	controle()
	t := time.NewTicker(10 * time.Minute)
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

// stockage renseigne le portail sur l'occupation des enregistrements : le portail ne peut pas
// lire le dossier (0700, propriété de la passerelle). Réservé aux droits « enregistrements »
// ou « sessions ».
func (g *Gateway) stockage(w http.ResponseWriter, r *http.Request) {
	s, err := g.session(r)
	if err != nil {
		g.fail(w, err)
		return
	}
	if s == nil {
		reply(w, 401, map[string]string{"error": "session"})
		return
	}
	lvl, err := access.Level(r.Context(), g.DB, s.UserID, "recordings")
	if err == nil && lvl < 1 {
		lvl, err = access.Level(r.Context(), g.DB, s.UserID, "sessions")
	}
	if err != nil {
		g.fail(w, err)
		return
	}
	if lvl < 1 {
		reply(w, 403, map[string]string{"error": "interdit"})
		return
	}
	var octets uint64
	var nombre int
	entrees, err := os.ReadDir(g.RecDir)
	if err != nil {
		g.fail(w, err)
		return
	}
	for _, e := range entrees {
		if e.IsDir() {
			continue
		}
		if info, err := e.Info(); err == nil {
			octets += uint64(info.Size())
			nombre++
		}
	}
	libres, _ := freeBytes(g.RecDir)
	reply(w, 200, map[string]any{"octets": octets, "nombre": nombre, "libres": libres, "jours": g.KeepDays})
}

// PurgerEnregistrements supprime périodiquement les fichiers d'enregistrement des sessions
// terminées depuis plus de KeepDays jours. Le journal d'audit et les empreintes SHA-256 déjà
// déportées restent intacts : seule la vidéo chiffrée est effacée. Une session en cours ou
// gelée (hold=1) n'est jamais touchée. KeepDays <= 0 désactive la purge (tout est conservé).
func (g *Gateway) PurgerEnregistrements(ctx context.Context) {
	if g.KeepDays <= 0 {
		return
	}
	g.purgeOnce(ctx)
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			g.purgeOnce(ctx)
		}
	}
}

func (g *Gateway) purgeOnce(ctx context.Context) {
	if g.KeepDays <= 0 {
		return
	}
	seuil := time.Now().AddDate(0, 0, -g.KeepDays).Unix()
	rows, err := g.DB.QueryContext(ctx, `SELECT id, recording FROM vnc_sessions
		WHERE ended IS NOT NULL AND ended < ? AND hold = 0 AND recording <> ''`, seuil)
	if err != nil {
		slog.Error("purge des enregistrements", "err", err)
		return
	}
	type vieux struct {
		id   int64
		file string
	}
	var liste []vieux
	for rows.Next() {
		var v vieux
		if err := rows.Scan(&v.id, &v.file); err == nil {
			liste = append(liste, v)
		}
	}
	rows.Close()
	for _, v := range liste {
		if err := os.Remove(filepath.Join(g.RecDir, filepath.Base(v.file))); err != nil && !os.IsNotExist(err) {
			slog.Error("purge d'un enregistrement", "session", v.id, "err", err)
			continue
		}
		if _, err := g.DB.ExecContext(ctx, `UPDATE vnc_sessions SET recording='' WHERE id=?`, v.id); err != nil {
			slog.Error("purge d'un enregistrement", "session", v.id, "err", err)
			continue
		}
		audit.Log(ctx, g.DB, "système", "", "enregistrement.supprime",
			fmt.Sprintf("enregistrement de la session n° %d supprimé après %d jours de conservation", v.id, g.KeepDays))
	}
}

func (g *Gateway) run(ctx context.Context, ws *websocket.Conn, p *plan, ip string) string {
	name := p.sess.Name
	refused := func(err error) string {
		msg := "échec de la connexion VNC"
		if e := (rfb.Refused{}); errors.As(err, &e) {
			msg = e.Msg
		} else {
			slog.Warn("vnc", "machine", p.mName, "err", err)
		}
		audit.Log(ctx, g.DB, name, ip, "session.echec", p.mName+" : "+msg)
		return msg
	}
	up, err := g.dial(ctx, p)
	if err != nil {
		return refused(err)
	}
	defer up.Close()
	stop := context.AfterFunc(ctx, func() { up.Close() })
	defer stop()
	up.SetDeadline(time.Now().Add(consentTimeout))
	init, method, ultra, err := rfb.Connect(up, rfb.Options{Mode: p.mode, AllowWeak: p.weak, User: p.user,
		Password: string(p.secret), Info: p.sess.Display + " (via le bastion)"})
	clear(p.secret)
	if err != nil {
		return refused(err)
	}
	up.SetDeadline(time.Time{})

	// Journal et enregistrement d'abord : s'ils échouent, la session n'a pas lieu.
	res, err := g.DB.ExecContext(ctx, `INSERT INTO vnc_sessions(user_name,machine_name,account_name,grant_name,ip,features,reason,started) VALUES(?,?,?,?,?,?,?,?)`,
		name, p.mName, p.account, p.grant.Name, ip, p.grant.Features, p.reason, time.Now().Unix())
	if err != nil {
		return refused(err)
	}
	id, _ := res.LastInsertId()
	// ultra note si la cible a proposé UltraVNC : utile pour diagnostiquer le masquage des
	// fonctions avancées. Sa transmission au navigateur viendra avec le canal de contrôle.
	slog.Info("session vnc", "id", id, "machine", p.mName, "ultra_vnc", ultra)
	var rec *vault.Recorder
	var recFile string
	recClosed, recOK := false, false
	closeRec := func() {
		if rec != nil && !recClosed {
			recClosed = true
			if err := rec.Close(); err != nil {
				slog.Error("fermeture enregistrement", "session", id, "err", err)
			} else {
				recOK = true
			}
		}
	}
	defer closeRec()
	if p.grant.Record {
		recFile = fmt.Sprintf("vnc-%d.rec", id)
		if g.MinFree > 0 {
			if free, err := freeBytes(g.RecDir); err == nil && free < g.MinFree {
				audit.Log(ctx, g.DB, name, ip, "enregistrement.espace_insuffisant", fmt.Sprintf("n° %d, %s : %d Mo libres, enregistrement refusé", id, p.mName, free>>20))
				g.end(ctx, id, "espace disque insuffisant pour l'enregistrement")
				return refused(rfb.Refused{Msg: "espace disque insuffisant pour l'enregistrement"})
			}
		}
		f, err := os.OpenFile(filepath.Join(g.RecDir, recFile), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			g.end(ctx, id, "enregistrement impossible")
			return refused(err)
		}
		rec = g.Vault.NewRecorder(recFile, f)
		if _, err := rec.Write(init); err != nil {
			g.end(ctx, id, "enregistrement impossible")
			return refused(err)
		}
		if _, err := g.DB.ExecContext(ctx, `UPDATE vnc_sessions SET recording=? WHERE id=?`, recFile, id); err != nil {
			g.end(ctx, id, "enregistrement impossible")
			return refused(err)
		}
	}
	if err := audit.Log(ctx, g.DB, name, ip, "session.ouverte", fmt.Sprintf("n° %d, %s, compte %s, %s, autorisation « %s », motif : %s", id, p.mName, p.account, method, p.grant.Name, p.reason)); err != nil {
		g.end(ctx, id, "journal indisponible")
		return refused(err)
	}

	logChat := func(text string) {
		// Chat admin -> poste, journalisé. Best-effort : un échec n'interrompt pas la
		// session, comme les autres audits de milieu de session.
		if err := audit.Log(context.WithoutCancel(ctx), g.DB, name, ip, "session.chat", fmt.Sprintf("n° %d, %s : %s", id, p.mName, text)); err != nil {
			slog.Warn("audit chat", "session", id, "err", err)
		}
	}
	reason := g.relay(ctx, ws, up, init, p, id, rec, logChat)
	closeRec() // ferme l'enregistrement avant d'en publier l'empreinte
	if rec != nil && recOK {
		// Empreinte du fichier d'enregistrement, émise dans le journal donc déportée hors du
		// serveur : un fichier local remplacé ou supprimé se détecte alors par comparaison.
		audit.Log(context.WithoutCancel(ctx), g.DB, name, ip, "session.enregistrement", fmt.Sprintf("n° %d, %s, empreinte %s", id, recFile, rec.Sum()))
	}
	g.end(ctx, id, reason)
	audit.Log(context.WithoutCancel(ctx), g.DB, name, ip, "session.fermee", fmt.Sprintf("n° %d, %s : %s", id, p.mName, reason))
	return reason
}

func (g *Gateway) end(ctx context.Context, id int64, reason string) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 6*time.Second)
	defer cancel()
	if _, err := g.DB.ExecContext(ctx, `UPDATE vnc_sessions SET ended=?,end_reason=? WHERE id=?`, time.Now().Unix(), reason, id); err != nil {
		slog.Error("fin de session", "id", id, "err", err)
	}
}

func (g *Gateway) relay(ctx context.Context, ws *websocket.Conn, up net.Conn, init []byte, p *plan, id int64, rec *vault.Recorder, logChat func(string)) string {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	down := websocket.NetConn(ctx, ws, websocket.MessageBinary)
	down.SetDeadline(time.Now().Add(20 * time.Second))
	if err := rfb.Accept(down, init); err != nil {
		return "navigateur déconnecté"
	}
	down.SetDeadline(time.Time{})

	start := time.Now()
	var last atomic.Int64
	last.Store(start.UnixNano())
	why := make(chan string, 3)
	var wg sync.WaitGroup
	wg.Go(func() {
		err := rfb.Filter(down, up, p.grant.Features, func() { last.Store(time.Now().UnixNano()) }, logChat)
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || websocket.CloseStatus(err) != -1 || ctx.Err() != nil {
			why <- "fermée par l'utilisateur"
			return
		}
		slog.Warn("filtre", "session", id, "err", err)
		var ne net.Error
		if errors.As(err, &ne) {
			why <- "connexion perdue"
			return
		}
		why <- "message non autorisé : " + err.Error()
	})
	wg.Go(func() { why <- g.toBrowser(up, down, rec, start) })
	wg.Go(func() { why <- g.watch(ctx, p, id, start, &last) })
	reason := <-why
	// Le poste d'abord : plus rien ne passe. Puis le navigateur, tant que le contexte vit encore,
	// sinon la connexion tombe sans que le motif lui parvienne.
	up.Close()
	closeWS(ws, 4000, reason)
	cancel()
	wg.Wait() // les trois tâches doivent finir avant de fermer l'enregistrement
	return reason
}

func (g *Gateway) toBrowser(up net.Conn, down net.Conn, rec *vault.Recorder, start time.Time) string {
	buf := make([]byte, 64*1024)
	for {
		n, err := up.Read(buf[4:])
		if n > 0 {
			if rec != nil {
				ms := uint32(time.Since(start).Milliseconds())
				buf[0], buf[1], buf[2], buf[3] = byte(ms>>24), byte(ms>>16), byte(ms>>8), byte(ms)
				if _, err := rec.Write(buf[:4+n]); err != nil {
					slog.Error("enregistrement", "err", err)
					return "enregistrement impossible"
				}
			}
			down.SetWriteDeadline(time.Now().Add(30 * time.Second))
			if _, err := down.Write(buf[4 : 4+n]); err != nil {
				return "navigateur déconnecté"
			}
		}
		if err != nil {
			return "fermée par le poste"
		}
	}
}

// watch coupe la session dès qu'un droit disparaît, et pas seulement à l'ouverture.
func (g *Gateway) watch(ctx context.Context, p *plan, id int64, start time.Time, last *atomic.Int64) string {
	t := time.NewTicker(g.Poll)
	defer t.Stop()
	fails := 0
	for {
		select {
		case <-ctx.Done():
			return "fermée"
		case <-t.C:
		}
		seen := time.Unix(0, last.Load())
		if time.Since(start) > p.max {
			return "durée maximale atteinte"
		}
		if time.Since(seen) > time.Duration(p.grant.IdleMin)*time.Minute {
			return "inactivité"
		}
		if time.Since(seen) < g.Poll*2 {
			auth.Touch(ctx, g.DB, p.sess.Hash)
		}
		var kill bool
		err := g.DB.QueryRowContext(ctx, `SELECT kill FROM vnc_sessions WHERE id=?`, id).Scan(&kill)
		if err == nil && kill {
			return "coupée par un administrateur"
		}
		var s *auth.Session
		if err == nil {
			if s, err = auth.Lookup(ctx, g.DB, p.sess.Hash); err == nil && s == nil {
				return "session du portail terminée"
			}
		}
		if err == nil {
			var now *access.Grant
			now, err = access.Check(ctx, g.DB, p.sess.UserID, p.grant.ID, p.machine, time.Now())
			if errors.Is(err, access.ErrHours) {
				return "fin de la plage horaire"
			}
			if errors.Is(err, access.ErrDenied) || (err == nil && now.Features != p.grant.Features) {
				return "droits modifiés"
			}
		}
		if err != nil {
			slog.Error("contrôle de session", "id", id, "err", err)
			if fails++; fails >= 3 {
				return "contrôle des droits impossible"
			}
			continue
		}
		fails = 0
	}
}

// ---- Sessions SSH (terminal)
//
// Le bastion TERMINE le SSH : il ouvre lui-même la connexion vers la cible (jamais le navigateur),
// vérifie la clé d'hôte (internal/ssh, jamais InsecureIgnoreHostKey) et n'ouvre qu'un canal
// session + pty + shell. Le navigateur ne voit qu'un flux d'octets de terminal. L'autorisation est
// revérifiée pendant toute la session comme pour le VNC, et le clavier suit le droit access.Input :
// sans lui (« lecture seule »), toute frappe du navigateur est jetée côté passerelle (voir relaySSH).
// Le bit access.SSHShell est défini mais pas encore exigé ni proposé dans l'interface.

// serveSSH ouvre une session SSH vers la cible : session, ticket et autorisation revérifiés. Le port
// SSH est lu dans machine_ssh et la cible est jointe par une connexion validée anti-SSRF, les réseaux
// du compte étant TOUJOURS exigés.
func (g *Gateway) serveSSH(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	ip := clientIP(r)
	p, err := g.authorize(ctx, r)
	if p == nil {
		if err != nil && !errors.Is(err, access.ErrDenied) {
			slog.Error("autorisation", "err", err)
		}
		http.Error(w, "accès refusé", http.StatusForbidden)
		return
	}
	defer clear(p.secret)
	// L'origine est vérifiée ici : un autre site ne peut pas ouvrir ce flux.
	ws, werr := websocket.Accept(w, r, &websocket.AcceptOptions{CompressionMode: websocket.CompressionDisabled})
	if werr != nil {
		return
	}
	defer ws.CloseNow()
	ws.SetReadLimit(1 << 20)
	if err != nil {
		audit.Log(ctx, g.DB, p.sess.Name, ip, "session.ssh.refusee", p.mName+" : "+err.Error())
		closeWS(ws, 4003, err.Error())
		return
	}
	if p.kind != "ssh" {
		audit.Log(ctx, g.DB, p.sess.Name, ip, "session.ssh.refusee", p.mName+" : cette cible n'est pas une cible SSH")
		closeWS(ws, 4003, "cette cible n'est pas une cible SSH")
		return
	}
	if !g.reserve(p.sess.UserID) {
		closeWS(ws, 4008, "trop de sessions ouvertes")
		return
	}
	defer g.release(p.sess.UserID)
	// Taille initiale du terminal, fournie par le navigateur (bornée). 0 => taille par défaut
	// côté ssh.Connecter. Le redimensionnement APRÈS ouverture (window-change) n'est pas encore
	// câblé : il demanderait un canal de contrôle sur le websocket (ssh.Client.Redimensionner prêt).
	cols := queryDim(r, "cols", 500)
	lignes := queryDim(r, "rows", 300)
	reason := g.runSSH(ctx, ws, p, ip, cols, lignes)
	closeWS(ws, 4000, reason)
}

// queryDim lit une dimension de terminal dans la query, bornée à [1, max] ; toute valeur absente,
// illisible ou hors limites rend 0 (taille par défaut appliquée par ssh.Connecter).
func queryDim(r *http.Request, name string, max int) int {
	n, err := strconv.Atoi(r.URL.Query().Get(name))
	if err != nil || n < 1 || n > max {
		return 0
	}
	return n
}

func (g *Gateway) runSSH(ctx context.Context, ws *websocket.Conn, p *plan, ip string, cols, lignes int) string {
	name := p.sess.Name
	refused := func(err error) string {
		msg := "échec de la connexion SSH"
		if e := (rfb.Refused{}); errors.As(err, &e) {
			msg = e.Msg
		} else {
			slog.Warn("ssh", "machine", p.mName, "err", err)
		}
		audit.Log(ctx, g.DB, name, ip, "session.ssh.echec", p.mName+" : "+msg)
		return msg
	}
	// Une cible SSH a TOUJOURS un compte (utilisateur + secret). On prend le compte relié à la
	// cible (1 pour 1), sinon celui de l'autorisation, et on exige ses réseaux (anti-SSRF).
	acc := p.compteCible()
	if acc == 0 {
		return refused(rfb.Refused{Msg: "aucun compte cible pour cette cible"})
	}
	var box []byte
	if err := g.DB.QueryRowContext(ctx, `SELECT name,username,networks,secret_enc FROM accounts WHERE id=?`, acc).
		Scan(&p.account, &p.user, &p.networks, &box); err != nil {
		return refused(rfb.Refused{Msg: "aucun compte cible pour cette cible"})
	}
	if strings.TrimSpace(p.user) == "" {
		return refused(rfb.Refused{Msg: "le compte cible n'a pas d'identifiant (nom d'utilisateur), requis pour SSH"})
	}
	secret, err := g.Vault.Open(vault.AccountContext(acc, p.user, p.networks), box)
	if err != nil {
		return refused(err)
	}
	p.secret = secret
	// Port SSH de la cible (table dédiée : le port VNC reste séparé).
	var sshPort int
	if err := g.DB.QueryRowContext(ctx, `SELECT port FROM machine_ssh WHERE machine_id=?`, p.machine).Scan(&sshPort); err != nil {
		clear(p.secret)
		return refused(rfb.Refused{Msg: "accès SSH non configuré pour cette machine"})
	}
	// Connexion validée anti-SSRF : les réseaux du compte sont TOUJOURS exigés pour une cible SSH.
	up, err := g.dialPort(ctx, p, sshPort, true)
	if err != nil {
		clear(p.secret)
		return refused(err)
	}
	cli, err := ssh.Connecter(ctx, ssh.Config{
		Conn:       up,
		Adresse:    fmt.Sprintf("%s:%d", p.host, sshPort),
		Nom:        p.mName,
		MachineID:  p.machine,
		Store:      ssh.DBStore{DB: g.DB},
		User:       p.user,
		MotDePasse: string(p.secret),
		Audit:      func(ev, det string) { audit.Log(context.WithoutCancel(ctx), g.DB, name, ip, ev, det) },
		Colonnes:   cols,
		Lignes:     lignes,
	})
	clear(p.secret) // le secret ne survit pas à l'authentification
	if err != nil {
		return refused(err) // Connecter a déjà fermé up en cas d'échec
	}
	defer cli.Fermer()

	// Ligne de session (table vnc_sessions réutilisée pour le SSH : coupure administrateur,
	// purge et comptage du stockage s'y appliquent de la même façon). Journal et enregistrement
	// d'abord : s'ils échouent, la session n'a pas lieu.
	res, err := g.DB.ExecContext(ctx, `INSERT INTO vnc_sessions(user_name,machine_name,account_name,grant_name,ip,features,reason,started) VALUES(?,?,?,?,?,?,?,?)`,
		name, p.mName, p.account, p.grant.Name, ip, p.grant.Features, p.reason, time.Now().Unix())
	if err != nil {
		return refused(err)
	}
	id, _ := res.LastInsertId()

	var rec *vault.Recorder
	var recFile string
	recClosed, recOK := false, false
	closeRec := func() {
		if rec != nil && !recClosed {
			recClosed = true
			if err := rec.Close(); err != nil {
				slog.Error("fermeture enregistrement", "session", id, "err", err)
			} else {
				recOK = true
			}
		}
	}
	defer closeRec()
	if p.grant.Record {
		recFile = fmt.Sprintf("ssh-%d.rec", id)
		if g.MinFree > 0 {
			if free, err := freeBytes(g.RecDir); err == nil && free < g.MinFree {
				audit.Log(ctx, g.DB, name, ip, "enregistrement.espace_insuffisant", fmt.Sprintf("n° %d, %s : %d Mo libres, enregistrement refusé", id, p.mName, free>>20))
				g.end(ctx, id, "espace disque insuffisant pour l'enregistrement")
				return refused(rfb.Refused{Msg: "espace disque insuffisant pour l'enregistrement"})
			}
		}
		f, err := os.OpenFile(filepath.Join(g.RecDir, recFile), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			g.end(ctx, id, "enregistrement impossible")
			return refused(err)
		}
		rec = g.Vault.NewRecorder(recFile, f)
		if _, err := g.DB.ExecContext(ctx, `UPDATE vnc_sessions SET recording=? WHERE id=?`, recFile, id); err != nil {
			g.end(ctx, id, "enregistrement impossible")
			return refused(err)
		}
	}
	if err := audit.Log(ctx, g.DB, name, ip, "session.ssh.ouverte",
		fmt.Sprintf("n° %d, %s, compte %s, autorisation « %s », motif : %s", id, p.mName, p.account, p.grant.Name, p.reason)); err != nil {
		g.end(ctx, id, "journal indisponible")
		return refused(err)
	}

	reason := g.relaySSH(ctx, ws, cli, p, id, rec)
	closeRec() // ferme l'enregistrement avant d'en publier l'empreinte
	if rec != nil && recOK {
		audit.Log(context.WithoutCancel(ctx), g.DB, name, ip, "session.enregistrement", fmt.Sprintf("n° %d, %s, empreinte %s", id, recFile, rec.Sum()))
	}
	g.end(ctx, id, reason)
	audit.Log(context.WithoutCancel(ctx), g.DB, name, ip, "session.ssh.fermee", fmt.Sprintf("n° %d, %s : %s", id, p.mName, reason))
	return reason
}

// relaySSH fait passer les octets dans les deux sens entre le navigateur et le terminal de la
// cible, enregistre la sortie (horodatée, comme le VNC) et surveille en parallèle la durée,
// l'inactivité, la coupure administrateur et le maintien des droits.
func (g *Gateway) relaySSH(ctx context.Context, ws *websocket.Conn, cli *ssh.Client, p *plan, id int64, rec *vault.Recorder) string {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	down := websocket.NetConn(ctx, ws, websocket.MessageBinary)
	start := time.Now()
	var last atomic.Int64
	last.Store(start.UnixNano())
	why := make(chan string, 3)
	var wg sync.WaitGroup
	// Navigateur -> cible : frappes relayées vers l'entrée du terminal, mais seulement si
	// l'autorisation donne le clavier et la souris (access.Input). Sans ce droit (« lecture seule »),
	// toute frappe est jetée ICI, côté passerelle : la personne voit l'écran sans pouvoir agir, comme
	// un VNC en lecture seule. On continue de lire le navigateur (activité, détection de déconnexion).
	saisie := p.grant.Features.Has(access.Input)
	wg.Go(func() {
		buf := make([]byte, 32*1024)
		for {
			n, err := down.Read(buf)
			if n > 0 {
				last.Store(time.Now().UnixNano())
				if saisie {
					if _, werr := cli.Entree.Write(buf[:n]); werr != nil {
						why <- "session terminée"
						return
					}
				}
			}
			if err != nil {
				why <- "navigateur déconnecté"
				return
			}
		}
	})
	// Cible -> navigateur : sortie du terminal relayée telle quelle, et enregistrée. Chaque bloc
	// est précédé d'un horodatage en millisecondes (4 octets), comme le flux VNC (toBrowser), pour
	// un futur lecteur de terminal.
	wg.Go(func() {
		buf := make([]byte, 4+32*1024)
		for {
			n, err := cli.Sortie.Read(buf[4:])
			if n > 0 {
				if rec != nil {
					ms := uint32(time.Since(start).Milliseconds())
					buf[0], buf[1], buf[2], buf[3] = byte(ms>>24), byte(ms>>16), byte(ms>>8), byte(ms)
					if _, werr := rec.Write(buf[:4+n]); werr != nil {
						slog.Error("enregistrement", "session", id, "err", werr)
						why <- "enregistrement impossible"
						return
					}
				}
				down.SetWriteDeadline(time.Now().Add(30 * time.Second))
				if _, werr := down.Write(buf[4 : 4+n]); werr != nil {
					why <- "navigateur déconnecté"
					return
				}
			}
			if err != nil {
				why <- "session fermée par le poste"
				return
			}
		}
	})
	wg.Go(func() { why <- g.watchSSH(ctx, p, id, start, &last) })
	reason := <-why
	// On coupe d'abord la cible, puis le navigateur tant que le contexte vit encore.
	cli.Fermer()
	closeWS(ws, 4000, reason)
	cancel()
	wg.Wait()
	return reason
}

// watchSSH coupe la session SSH dès qu'un droit disparaît, pas seulement à l'ouverture : durée
// maximale, inactivité, coupure administrateur, fin de session du portail, plage horaire ou droits
// modifiés. C'est le pendant de watch() pour le VNC.
func (g *Gateway) watchSSH(ctx context.Context, p *plan, id int64, start time.Time, last *atomic.Int64) string {
	t := time.NewTicker(g.Poll)
	defer t.Stop()
	fails := 0
	for {
		select {
		case <-ctx.Done():
			return "fermée"
		case <-t.C:
		}
		seen := time.Unix(0, last.Load())
		if time.Since(start) > p.max {
			return "durée maximale atteinte"
		}
		if time.Since(seen) > time.Duration(p.grant.IdleMin)*time.Minute {
			return "inactivité"
		}
		if time.Since(seen) < g.Poll*2 {
			auth.Touch(ctx, g.DB, p.sess.Hash)
		}
		var kill bool
		err := g.DB.QueryRowContext(ctx, `SELECT kill FROM vnc_sessions WHERE id=?`, id).Scan(&kill)
		if err == nil && kill {
			return "coupée par un administrateur"
		}
		var s *auth.Session
		if err == nil {
			if s, err = auth.Lookup(ctx, g.DB, p.sess.Hash); err == nil && s == nil {
				return "session du portail terminée"
			}
		}
		if err == nil {
			var now *access.Grant
			now, err = access.Check(ctx, g.DB, p.sess.UserID, p.grant.ID, p.machine, time.Now())
			if errors.Is(err, access.ErrHours) {
				return "fin de la plage horaire"
			}
			if errors.Is(err, access.ErrDenied) || (err == nil && now.Features != p.grant.Features) {
				return "droits modifiés"
			}
		}
		if err != nil {
			slog.Error("contrôle de session SSH", "machine", p.mName, "err", err)
			if fails++; fails >= 3 {
				return "contrôle des droits impossible"
			}
			continue
		}
		fails = 0
	}
}
