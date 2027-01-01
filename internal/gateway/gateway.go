// Package gateway ouvre les sessions vers les cibles. C'est le seul composant qui détient la clé du coffre.
//
// Il écoute sur une socket Unix et revérifie tout lui-même : session, ticket, autorisation,
// approbation. Le portail ne fait que relayer le navigateur.
package gateway

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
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
	"github.com/vigilium-project/vigilium/internal/confiance"
	"github.com/vigilium-project/vigilium/internal/courriel"
	"github.com/vigilium-project/vigilium/internal/rfb"
	"github.com/vigilium-project/vigilium/internal/ssh"
	"github.com/vigilium-project/vigilium/internal/vault"
	"github.com/vigilium-project/vigilium/internal/webproxy"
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
	ftMu                     sync.Mutex
	vivantes                 map[int64]*vivante // sessions VNC et SSH en cours, par numéro (voir transfert.go)
	seances                  map[string]*seance // explorateurs ouverts, par jeton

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

	echanges   sync.Map     // dernier échange de clés vu, par équipement (voir noterEchange)
	codeMu     sync.Mutex   // une pose de code e-mail à la fois (voir codeEnvoyer)
	repMu      sync.RWMutex // protège rep (voir reperes.go)
	rep        reperes
	repFichier string

	coffreMu       sync.Mutex     // protège les trois suivants (voir coffre.go)
	coffrePause    time.Time      // TeamPass a refusé le compte du bastion : aucun essai avant cette heure
	coffreTour     chan struct{}  // une seule lecture à la fois dans TeamPass
	coffreLectures map[string]int // lectures en cours ou en attente, par personne

	plageMu sync.Mutex // un seul changement de la plage des équipements à la fois (voir plage.go)

	webMu sync.Mutex // une console web s'ouvre une seule fois (voir ouvrirWeb)

	// Preuves d'accès (voir preuve.go) : instance change à chaque démarrage, consommes garde les jetons à
	// usage unique déjà servis jusqu'à leur échéance.
	instanceUne sync.Once
	instance    string
	consommesMu sync.Mutex
	consommes   map[string]int64
	totpMu      sync.Mutex
	totpVus     map[int64]int64 // dernier pas de temps TOTP accepté, par personne (voir totpFrais)

	// Plafonds des consoles web (voir web_limites.go).
	LimitesWeb LimitesWeb
	filesMu    sync.Mutex
	files      map[string]*fileWeb
	placesWeb  chan struct{}
	pleins     map[string]time.Time

	refusMu sync.Mutex // protège refus
	refus   map[int64]map[string]time.Time

	recMu  sync.Mutex // protège releve, et interdit d'effacer un enregistrement pendant un relevé
	releve *releveStockage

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
	m.HandleFunc("POST /acces/ouvrir", g.accesOuvrir)
	m.HandleFunc("POST /acces/debloquer", g.accesDebloquer)
	m.HandleFunc("POST /console/ouvrir", g.consoleOuvrir)
	m.HandleFunc("POST /account/secret", g.accountSecret)
	m.HandleFunc("POST /account/rotate", g.accountRotate)
	m.HandleFunc("POST /target/rehome", g.targetRehome)
	m.HandleFunc("POST /maj/demander", g.majDemander)
	m.HandleFunc("POST /email-code/send", g.emailCodeSend)
	m.HandleFunc("POST /email-code/verify", g.emailCodeVerify)
	m.HandleFunc("POST /email-code/send-sensible", g.emailSensibleSend)
	m.HandleFunc("POST /email-notice", g.emailNotice)
	m.HandleFunc("POST /smtp/save", g.smtpSave)
	m.HandleFunc("POST /smtp/tester", g.smtpTester)
	m.HandleFunc("POST /syslog/save", g.syslogSave)
	m.HandleFunc("POST /syslog/tester", g.syslogTester)
	m.HandleFunc("POST /plage", g.plageLire)
	m.HandleFunc("POST /plage/save", g.plageSave)
	m.HandleFunc("POST /coffre", g.coffreLire)
	m.HandleFunc("POST /coffre/inspecter", g.coffreInspecter)
	m.HandleFunc("POST /coffre/save", g.coffreSave)
	m.HandleFunc("POST /coffre/tester", g.coffreTester)
	m.HandleFunc("POST /coffre/lier", g.coffreLier)
	m.HandleFunc("POST /cible/cle-ssh", g.cleSSHLire)
	m.HandleFunc("POST /cible/cle-ssh/valider", g.cleSSHValider)
	m.HandleFunc("POST /cible/empreinte", g.webEmpreinte)     // inspection du cert d'une console web (première confiance)
	m.HandleFunc("POST /cible/empreinte-vnc", g.vncEmpreinte) // inspection du cert VeNCrypt d'une cible VNC (première confiance)
	m.HandleFunc("POST /stockage", g.stockage)
	m.HandleFunc("POST /fichier/ouvrir", g.fichierOuvrir)
	m.HandleFunc("POST /fichier/liste", g.fichierListe)
	m.HandleFunc("POST /fichier/dossier", g.fichierDossier)
	m.HandleFunc("POST /fichier/fermer", g.fichierFermer)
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
	var in struct {
		User int64
		Code string
	}
	if !body(w, r, &in) {
		return
	}
	// Anti-escalade exigée CÔTÉ PASSERELLE (invariant) : l'inscription d'un TOTP n'est ouverte qu'à un
	// compte dont les facteurs incluent le TOTP ('totp' ou 'both'). Un compte en e-mail seul ne peut pas
	// s'ajouter un TOTP de lui-même : l'administrateur seul décide des facteurs d'un compte.
	var name, kind string
	if err := g.DB.QueryRowContext(r.Context(), `SELECT name,mfa_kind FROM users WHERE id=? AND totp_ok=0 AND disabled=0 AND mfa_kind IN('totp','both')`, in.User).Scan(&name, &kind); err != nil {
		reply(w, 409, map[string]string{"error": "TOTP déjà configuré ou non prévu pour ce compte"})
		return
	}
	if kind == "both" && !g.codeAvantTOTP(w, r, in.User, in.Code) {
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
	g.totpMu.Lock()
	delete(g.totpVus, in.User) // nouveau secret : les pas de l'ancien ne comptent plus
	g.totpMu.Unlock()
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
		ok = n == 1 && g.pasNeuf(user, step)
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

// pasNeuf garde aussi en mémoire le dernier pas accepté : celui de la base, que le portail peut écrire, ne
// suffit pas à empêcher un rejeu.
func (g *Gateway) pasNeuf(user, pas int64) bool {
	g.totpMu.Lock()
	defer g.totpMu.Unlock()
	if g.totpVus == nil {
		g.totpVus = map[int64]int64{}
	}
	if pas <= g.totpVus[user] {
		return false
	}
	g.totpVus[user] = pas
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
	anciens           bool     // algorithmes SSH en SHA-1 acceptés pour cet équipement
	sansCompte        bool     // aucun compte cible
	plage             *string  // plage des équipements, opposée en plus des réseaux du compte ; nil : non opposée
	vncChiffre        bool     // chiffrer le flux VNC par VeNCrypt (TLS), réglé sur la fiche cible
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
// (droits, plage horaire, MFA, motif). La décision d'accès repose sur droits (access.Check) ; il n'y a pas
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
	a, err := g.prendre(ctx, "tickets", "ticket", r.URL.Query().Get("ticket"))
	if err != nil {
		return p, err
	}
	if a.session != s.Hash {
		return p, access.ErrDenied
	}
	p.machine, p.reason = a.machine, a.motif
	if err = g.DB.QueryRowContext(ctx, `SELECT name,host,port,auth,allow_weak,kind,scheme,coalesce(account_id,0),ssh_anciens,vnc_chiffre FROM machines WHERE id=?`, p.machine).
		Scan(&p.mName, &p.host, &p.port, &p.mode, &p.weak, &p.kind, &p.scheme, &p.machineAccount, &p.anciens, &p.vncChiffre); err != nil {
		return p, err
	}
	if p.grant, err = g.droits(ctx, s.UserID, a.grant, p.machine); err != nil {
		return p, err
	}
	if p.grant.NeedMFA && !a.facteur {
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
		if p.secret, err = g.secretCompte(ctx, acc, p.user, p.networks, box, s.Name, clientIP(r)); err != nil {
			return p, err
		}
	} else if p.kind == "vnc" {
		return p, g.reseauxSansCompte(ctx, p)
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
	// Le port vient de la base (table machines) ou d'une table de ports dédiée ; il est borné ici avant
	// toute conversion en uint16, pour qu'une valeur hors plage soit refusée plutôt que repliée.
	if port < 1 || port > 65535 {
		return nil, refusCible{rfb.Refused{Msg: "port de la cible invalide"}, RaisonRefusee}
	}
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
			if e, ok := err.(refusCible); ok && e.raison == RaisonInterdite && g.allowedEx(ip, &plan{}, false) {
				if e.raison = RaisonHorsCompte; p.sansCompte || p.plage != nil && !InNetworks(*p.plage, ip) {
					e.raison, e.Msg = RaisonHorsPlage, "adresse interdite : hors de la plage des équipements réglée dans les Paramètres"
				}
				err = e
			}
			continue
		}
		var d net.Dialer
		c, e := d.DialContext(ctx, "tcp", netip.AddrPortFrom(ip, uint16(port)).String()) //#nosec G115 -- port borné à [1,65535] ci-dessus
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
	if p.plage != nil && !InNetworks(*p.plage, ip) {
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
	return st.Bavail * uint64(st.Bsize), nil //#nosec G115 -- taille de bloc renvoyee par statfs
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

// effacerEnregistrement retire le fichier puis sa mention. Les deux vont ensemble : un relevé fait entre
// les deux annoncerait un enregistrement manquant.
func (g *Gateway) effacerEnregistrement(ctx context.Context, id int64, fichier string, seuil time.Time) error {
	g.recMu.Lock()
	defer g.recMu.Unlock()
	chemin := filepath.Join(g.RecDir, filepath.Base(fichier))
	// La date de fin vient de la base, que le portail écrit aussi : le fichier doit être vieux lui-même.
	if i, err := os.Lstat(chemin); err == nil && i.ModTime().After(seuil) {
		return errors.New("le fichier est plus récent que la durée de conservation : gardé")
	}
	if err := os.Remove(chemin); err != nil && !os.IsNotExist(err) {
		return err
	}
	_, err := g.DB.ExecContext(ctx, `UPDATE vnc_sessions SET recording='' WHERE id=?`, id)
	return err
}

func (g *Gateway) purgeOnce(ctx context.Context) {
	if g.KeepDays <= 0 {
		return
	}
	seuil := time.Now().AddDate(0, 0, -g.KeepDays)
	rows, err := g.DB.QueryContext(ctx, `SELECT id, recording FROM vnc_sessions
		WHERE ended IS NOT NULL AND ended < ? AND hold = 0 AND recording <> ''`, seuil.Unix())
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
		if err := g.effacerEnregistrement(ctx, v.id, v.file, seuil); err != nil {
			slog.Error("purge d'un enregistrement", "session", v.id, "err", err)
			continue
		}
		audit.Log(ctx, g.DB, "système", "", "enregistrement.supprime",
			fmt.Sprintf("enregistrement de la session n° %d supprimé après %d jours de conservation", v.id, g.KeepDays))
	}
}

// tlsVNC construit la configuration TLS d'épinglage pour le chiffrement VeNCrypt d'une cible VNC,
// ou nil si le chiffrement n'est pas activé pour cette cible (comportement en clair inchangé).
// Le magasin vide est refusé (confiance.ErrVide) : rien n'est accepté tant que l'administrateur
// n'a pas vérifié et épinglé le certificat de la cible (refus par défaut, comme les consoles web).
func (g *Gateway) tlsVNC(ctx context.Context, p *plan) (*tls.Config, error) {
	if !p.vncChiffre || p.kind != "vnc" {
		return nil, nil
	}
	mag, err := g.webMagasin(ctx, p.machine)
	if err != nil {
		return nil, err
	}
	if mag.Vide() {
		return nil, confiance.ErrVide
	}
	return webproxy.ConfigTLS(p.host, mag, nil)
}

// vncInspecter ouvre une connexion d'INSPECTION vers le serveur VeNCrypt d'une cible VNC (dial
// anti-SSRF, poignée RFB puis VeNCrypt jusqu'à la poignée TLS, qui capture le certificat feuille et
// s'interrompt) et rend son empreinte SHA-256 ainsi que sa date d'expiration (NotAfter). À n'utiliser
// que pour la première confiance : montrer l'empreinte à l'administrateur avant épinglage. Aucune
// donnée ne transite ; la poignée TLS est volontairement refusée (webproxy.ErrInspection).
func (g *Gateway) vncInspecter(ctx context.Context, p *plan) (confiance.Empreinte, time.Time, error) {
	var zero confiance.Empreinte
	// Sous le délai du portail (15 s), pour qu'il reçoive la raison au lieu d'abandonner avant.
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	raw, err := g.dialPort(ctx, p, p.port, true)
	if err != nil {
		return zero, time.Time{}, err
	}
	defer raw.Close()
	cfg, insp := webproxy.ConfigInspection(p.host)
	err = rfb.InspecterVeNCrypt(raw, cfg) // renvoie webproxy.ErrInspection ; le certificat est capturé au passage
	if insp.Feuille == nil {
		if err == nil || errors.Is(err, webproxy.ErrInspection) {
			err = confiance.ErrSansCert
		}
		return zero, time.Time{}, err
	}
	return confiance.Calculer(insp.Feuille), insp.Feuille.NotAfter, nil
}

// vncEmpreinte lit et renvoie l'empreinte SHA-256 du certificat présenté par le serveur VeNCrypt
// d'une cible VNC (première confiance), pour que l'administrateur la vérifie puis l'épingle au
// portail. Jamais d'épinglage automatique : ce point ne fait que LIRE l'empreinte. Réservé au droit
// « targets » (édition). Aucune donnée ne transite (vncInspecter interrompt la poignée). L'anti-SSRF
// reste exigé : la cible est jointe via les réseaux de son compte, comme pour un accès ; un compte
// relié est donc nécessaire (il donne le réseau où la cible peut être jointe).
func (g *Gateway) vncEmpreinte(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	s, err := g.session(r)
	if err != nil {
		g.fail(w, err)
		return
	}
	niveau := 0
	if s != nil {
		if niveau, err = access.Level(ctx, g.DB, s.UserID, "targets"); err != nil {
			g.fail(w, err)
			return
		}
	}
	if niveau < access.Edit {
		reply(w, 403, map[string]string{"error": "accès refusé"})
		return
	}
	var in struct{ Machine int64 }
	if !body(w, r, &in) {
		return
	}
	p := &plan{sess: s, machine: in.Machine}
	err = g.DB.QueryRowContext(ctx, `SELECT m.name,m.host,m.port,a.networks FROM machines m JOIN accounts a ON a.id=m.account_id WHERE m.id=? AND m.kind='vnc'`, in.Machine).
		Scan(&p.mName, &p.host, &p.port, &p.networks)
	if errors.Is(err, sql.ErrNoRows) {
		reply(w, 400, map[string]string{"error": "enregistrez d'abord les identifiants de cette cible VNC : ils donnent le réseau où elle peut être jointe"})
		return
	}
	if err != nil {
		g.fail(w, err)
		return
	}
	emp, exp, err := g.vncInspecter(ctx, p)
	if err != nil {
		slog.Warn("inspection VNC", "machine", in.Machine, "err", err)
		repondreRaison(w, 502, raisonWeb(err))
		return
	}
	audit.Log(ctx, g.DB, s.Name, clientIP(r), "cible.cert_inspecte", fmt.Sprintf("machine %d (VNC) : %s", in.Machine, emp.String()))
	reply(w, 200, map[string]any{"empreinte": emp.String(), "expire": exp.Unix()})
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
	tlsCfg, err := g.tlsVNC(ctx, p)
	if err != nil {
		if errors.Is(err, confiance.ErrVide) {
			return refused(rfb.Refused{Msg: "chiffrement VNC activé, mais aucun certificat de la cible n'est encore épinglé : inspectez et épinglez-le d'abord"})
		}
		return refused(err)
	}
	up, err := g.dial(ctx, p)
	if err != nil {
		return refused(err)
	}
	defer up.Close()
	stop := context.AfterFunc(ctx, func() { up.Close() })
	defer stop()
	up.SetDeadline(time.Now().Add(consentTimeout))
	fluxCible, init, method, ultra, err := rfb.Connect(up, rfb.Options{Mode: p.mode, AllowWeak: p.weak, User: p.user,
		Password: string(p.secret), Info: p.sess.Display + " (via le bastion)", TLS: tlsCfg})
	clear(p.secret)
	if err != nil {
		return refused(err)
	}
	up.SetDeadline(time.Time{})

	// flux est la connexion à relayer : la connexion brute, ou le canal TLS si VeNCrypt a été
	// négocié. up reste la connexion brute, gardée pour l'échéance et la fermeture (fermer up
	// interrompt aussi le canal TLS qui s'appuie dessus).
	flux, ok := fluxCible.(net.Conn)
	if !ok {
		flux = up
	}

	// Journal et enregistrement d'abord : s'ils échouent, la session n'a pas lieu.
	res, err := g.DB.ExecContext(ctx, `INSERT INTO vnc_sessions(user_name,machine_name,account_name,grant_name,ip,features,reason,started,protocole) VALUES(?,?,?,?,?,?,?,?,'vnc')`,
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
		f, err := g.creerEnregistrement(ctx, recFile)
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
	reason := g.relay(ctx, ws, flux, init, p, id, ip, rec, logChat)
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

func (g *Gateway) relay(ctx context.Context, ws *websocket.Conn, up net.Conn, init []byte, p *plan, id int64, ip string, rec *vault.Recorder, logChat func(string)) string {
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
	finTransferts := g.inscrire(ctx, p, id, ip, &last)
	defer finTransferts()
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
	finTransferts()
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
				ms := uint32(time.Since(start).Milliseconds())                                     //#nosec G115 -- duree de session bornee
				buf[0], buf[1], buf[2], buf[3] = byte(ms>>24), byte(ms>>16), byte(ms>>8), byte(ms) //#nosec G115 -- encodage gros-boutiste d une duree, octets masques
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
			now, err = g.droits(ctx, p.sess.UserID, p.grant.ID, p.machine)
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
		} else if t := texteCle(err); t != "" {
			msg = t
		} else if t := ssh.SansAccord(err); t != "" {
			msg = t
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
	secret, err := g.secretCompte(ctx, acc, p.user, p.networks, box, name, ip)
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
		Store:      magasinCles{g},
		User:       p.user,
		MotDePasse: string(p.secret),
		Audit:      func(ev, det string) { audit.Log(context.WithoutCancel(ctx), g.DB, name, ip, ev, det) },
		Anciens:    p.anciens,
		Echange:    func(e string) { g.noterEchange(ctx, p.machine, p.mName, name, ip, e) },
		Colonnes:   cols,
		Lignes:     lignes,
	})
	clear(p.secret) // le secret ne survit pas à l'authentification
	if err != nil {
		return refused(err) // Connecter a déjà fermé up en cas d'échec
	}
	defer cli.Fermer()
	avertissement, err := g.avertirCle(ctx, p.machine, p.mName, name, ip)
	if err != nil {
		return refused(err)
	}
	cli.Sortie = io.MultiReader(strings.NewReader(avertissement), cli.Sortie) // vu à l'écran, et enregistré

	// Ligne de session (table vnc_sessions réutilisée pour le SSH : coupure administrateur,
	// purge et comptage du stockage s'y appliquent de la même façon). Journal et enregistrement
	// d'abord : s'ils échouent, la session n'a pas lieu.
	res, err := g.DB.ExecContext(ctx, `INSERT INTO vnc_sessions(user_name,machine_name,account_name,grant_name,ip,features,reason,started,protocole) VALUES(?,?,?,?,?,?,?,?,'ssh')`,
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
		f, err := g.creerEnregistrement(ctx, recFile)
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

	reason := g.relaySSH(ctx, ws, cli, p, id, ip, rec)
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
func (g *Gateway) relaySSH(ctx context.Context, ws *websocket.Conn, cli *ssh.Client, p *plan, id int64, ip string, rec *vault.Recorder) string {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	down := websocket.NetConn(ctx, ws, websocket.MessageBinary)
	start := time.Now()
	var last atomic.Int64
	last.Store(start.UnixNano())
	finTransferts := g.inscrire(ctx, p, id, ip, &last)
	defer finTransferts()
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
					ms := uint32(time.Since(start).Milliseconds())                                     //#nosec G115 -- duree de session bornee
					buf[0], buf[1], buf[2], buf[3] = byte(ms>>24), byte(ms>>16), byte(ms>>8), byte(ms) //#nosec G115 -- encodage gros-boutiste d une duree, octets masques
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
	finTransferts()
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
			now, err = g.droits(ctx, p.sess.UserID, p.grant.ID, p.machine)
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
