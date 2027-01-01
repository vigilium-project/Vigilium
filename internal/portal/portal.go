// Package portal sert l'interface web : comptes, administration et affichage VNC.
//
// Il ne détient pas la clé du coffre. Pour tout secret et toute session, il passe par la passerelle,
// qui refait ses propres vérifications.
package portal

import (
	"bytes"
	"context"
	"database/sql"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/vigilium-project/vigilium/internal/access"
	"github.com/vigilium-project/vigilium/internal/audit"
	"github.com/vigilium-project/vigilium/internal/auth"
	"github.com/vigilium-project/vigilium/internal/echange"
	"github.com/vigilium-project/vigilium/internal/fido"
	"github.com/vigilium-project/vigilium/internal/fond"
	"github.com/vigilium-project/vigilium/internal/gateway"
	"github.com/vigilium-project/vigilium/internal/ldapauth"
)

//go:embed ui
var ui embed.FS

type Portal struct {
	db          *sql.DB
	host        string                                          // nom DNS attendu du portail, sans port
	consoleHost string                                          // sous-domaine dédié aux consoles web (isolation d'origine) ; chaque équipement a « cN. » devant
	resoudre    func(context.Context, string) ([]string, error) // DNS vu du serveur, remplaçable en test
	gw          *http.Client
	tr          *http.Transport
	tpl         *template.Template

	Version       string           // version du binaire, posée à la compilation (« dev » hors version publiée)
	Rotation      bool             // rotation du mot de passe d'un compte cible SSH activée (BASTION_ROTATION) ; AFFICHAGE seulement, la passerelle fait foi
	EtatFichier   string           // fichier d'état écrit par le script de mise à jour (vide = pas de bandeau)
	MajSysteme    string           // fichier des mises à jour Ubuntu en attente, écrit par le minuteur système
	MajWeb        bool             // mise à jour depuis le web (BASTION_MAJ_WEB) : affichage et relais, la passerelle décide
	MajDisponible string           // version prête à installer, lue pour l'affichage
	MajResultat   string           // avancement de la dernière installation, lu pour l'affichage
	Verifs        string           // résultat du contrôle du serveur, écrit en root par bastion-verifs.service
	CertExpiry    func() time.Time // expiration du certificat TLS servi par le bastion (nil si inconnue)

	CertCouvre func(nom string) bool // le certificat servi couvre-t-il ce nom DNS (nil si inconnu)

	// Annuaires AD/LDAP connus, par nom (la valeur d'auth_source d'un utilisateur). Vide = aucun
	// annuaire configuré : tous les comptes s'authentifient localement. Rempli par cmd/bastion.
	Annuaires map[string]ldapauth.Config
	// ldapAuth vérifie un couple (identifiant, mot de passe) contre un annuaire. Par défaut
	// ldapauth.Authentifier ; remplaçable en test pour éviter un vrai serveur LDAPS.
	ldapAuth func(context.Context, ldapauth.Config, string, string) (ldapauth.Resultat, error)

	// Fido mène les cérémonies WebAuthn (MFA par clé de sécurité). nil = non configuré. Vérifié
	// CÔTÉ PORTAIL : la clé publique n'est pas un secret, donc aucun besoin du coffre et
	// l'invariant « le portail ne charge jamais la clé du coffre » est préservé (contraste avec le
	// TOTP, qui passe par la passerelle). Rempli par cmd/bastion. Le TOTP reste le MFA obligatoire.
	Fido *fido.Service
	// waMu/waSess gardent la donnée de session d'une cérémonie WebAuthn en cours, le temps que le
	// navigateur réponde. Clé = hash de la session ; valeur à usage unique, expirée après un court
	// délai. En mémoire seulement : une cérémonie interrompue est simplement à reprendre.
	waMu   sync.Mutex
	waSess map[string]ceremonie

	mu      sync.Mutex
	flash   map[string]flash
	noms    map[string]nomConnu // réponses DNS récentes (voir console_adresse.go)
	chain   chainState
	mesure  mesure                 // dernier contrôle de la passerelle et de la base (voir etat.go)
	vusJ    map[int]alertesJournal // alertes tirées du journal, par période (voir alertes.go)
	guarded []string               // routes protégées, relues par les tests

	mesureMu sync.Mutex // une seule mesure à la fois
	verifMu  sync.Mutex // une seule relecture de la chaîne à la fois ; garde aussi verifLe
	verifLe  time.Time  // dernière relecture demandée par une personne
}

type flash struct {
	Text string
	Bad  bool
}

type chainState struct {
	OK    bool
	Lines int64
	At    time.Time
}

func New(d *sql.DB, host, socket string) (*Portal, error) {
	tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var dl net.Dialer
		return dl.DialContext(ctx, "unix", socket)
	}}
	h := strings.ToLower(host)
	p := &Portal{db: d, host: h, consoleHost: "console." + h, resoudre: resoudreSysteme, tr: tr, gw: &http.Client{Transport: tr}, flash: map[string]flash{}, ldapAuth: ldapauth.Authentifier}
	t, err := template.New("").Option("missingkey=error").Funcs(funcs).ParseFS(ui, "ui/*.html")
	p.tpl = t
	return p, err
}

// Watch vérifie régulièrement la chaîne du journal.
func (p *Portal) Watch(ctx context.Context) {
	for {
		p.verifMu.Lock()
		err := p.controlerChaine(ctx)
		p.verifMu.Unlock()
		if err != nil {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(10 * time.Minute):
		}
	}
}

func (p *Portal) Handler() http.Handler {
	m := http.NewServeMux()
	static, _ := fs.Sub(ui, "ui/static")
	files := http.StripPrefix("/static/", http.FileServerFS(static))
	m.HandleFunc("GET /static/", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/") {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-cache")
		files.ServeHTTP(w, r)
	})
	// Sans session complète
	m.HandleFunc("GET /login", p.loginPage)
	m.HandleFunc("GET /fond-connexion", p.fondImage) // fond de la page de connexion : public, lecture seule
	m.HandleFunc("POST /login", p.login)
	m.HandleFunc("GET /totp", p.stage(auth.StageMFA, p.totpPage))
	m.HandleFunc("POST /totp", p.stage(auth.StageMFA, p.totp))
	m.HandleFunc("POST /totp/inscrire", p.stage(auth.StageMFA, p.totpInscrire))
	// Second facteur par clé FIDO2 (facultatif, à la place du code TOTP). Cérémonie WebAuthn menée
	// côté portail, pendant l'étape MFA, avant toute session complète.
	m.HandleFunc("POST /mfa/webauthn/begin", p.stage(auth.StageMFA, p.mfaWebauthnBegin))
	m.HandleFunc("POST /mfa/webauthn/finish", p.stage(auth.StageMFA, p.mfaWebauthnFinish))
	m.HandleFunc("GET /mfa/email", p.stage(auth.StageMFA, p.mfaEmailPage))
	m.HandleFunc("POST /mfa/email/send", p.stage(auth.StageMFA, p.mfaEmailSend))
	m.HandleFunc("POST /mfa/email/verify", p.stage(auth.StageMFA, p.mfaEmailVerify))
	m.HandleFunc("GET /first-password", p.stage(auth.StageChange, p.passwordPage))
	m.HandleFunc("POST /first-password", p.stage(auth.StageChange, p.password))
	// État de session, pour la déconnexion après inactivité (idle.js). Lecture seule :
	// /session ne touche pas la session (le minuteur n'est pas remis à zéro) ;
	// /keepalive la prolonge quand l'utilisateur est actif.
	m.HandleFunc("GET /session", func(w http.ResponseWriter, r *http.Request) {
		c, _ := p.load(w, r)
		reply(w, http.StatusOK, map[string]bool{"vivante": c != nil && c.s.Stage == auth.StageFull})
	})
	m.HandleFunc("POST /keepalive", func(w http.ResponseWriter, r *http.Request) {
		c, _ := p.load(w, r)
		alive := c != nil && c.s.Stage == auth.StageFull
		if alive {
			auth.Touch(r.Context(), p.db, c.s.Hash)
		}
		reply(w, http.StatusOK, map[string]bool{"vivante": alive})
	})
	// Session complète, droit vérifié pour chaque route
	on := func(route, perm string, level int, h handler) {
		p.guarded = append(p.guarded, route)
		m.HandleFunc(route, p.need(perm, level, h))
	}
	on("GET /{$}", "", 0, p.home)
	on("GET /password", "", 0, p.passwordPage)
	on("POST /password", "", 0, p.password)
	on("POST /logout", "", 0, p.logout)
	// Gestion par chacun de ses propres clés de sécurité (enrôlement et retrait), session complète.
	on("GET /profil", "", 0, p.profilPage)
	on("POST /profil/webauthn/begin", "", 0, p.profilWebauthnBegin)
	on("POST /profil/webauthn/finish", "", 0, p.profilWebauthnFinish)
	on("POST /profil/webauthn/suppr", "", 0, p.profilWebauthnSuppr)
	on("GET /dashboard", "sessions", 1, p.dashboard)
	// Actualisation du tableau de bord : hors de need(), pour ne JAMAIS prolonger la session.
	p.guarded = append(p.guarded, "GET /tableau/etat")
	m.HandleFunc("GET /tableau/etat", p.sansProlonger("sessions", access.View, p.tableauEtat))
	on("GET /alertes", "audit", 1, p.alertesPage)
	on("POST /alertes", "audit", 1, p.alerteVue)              // demande en plus « sessions » en édition
	on("POST /audit/verifier", "audit", 1, p.verifierJournal) // relit la chaîne, n'écrit rien
	on("GET /recherche", "", 0, p.recherche)                  // chaque catégorie demande son propre droit
	on("GET /access", "connect", 2, p.accessPage)
	on("POST /favori", "connect", 2, p.favori) // favori purement visuel : même garde que la page des accès, aucun droit accordé
	on("GET /vnc", "connect", 2, p.vncPage)
	on("GET /ssh", "connect", 2, p.sshPage)
	on("POST /ticket", "connect", 2, p.ticket)
	on("GET /console", "connect", 2, p.console)
	on("POST /console", "connect", 2, p.consolePost)
	on("POST /console/fermer", "connect", 2, p.consoleFermer)
	on("GET /breakglass", "connect", 2, p.breakGlassPage)
	on("POST /breakglass", "connect", 2, p.breakGlassPost)
	on("GET /sessions", "", 0, p.sessionsPage)
	on("GET /sessions/{id}", "", 0, p.sessionPage)               // droit vérifié dans le gestionnaire (sessions ou recordings)
	on("GET /sessions/{id}/couper", "sessions", 2, p.couperPage) // demande confirmation, ne coupe rien
	on("POST /sessions", "sessions", 2, p.kill)
	on("POST /sessions/hold", "", 0, p.hold) // droit vérifié dans le gestionnaire (sessions ou recordings, édition)
	on("GET /supervision", "", 0, p.supervision)
	on("GET /replay", "recordings", 1, p.replayPage)
	on("GET /releve", "recordings", 1, p.releve)
	on("GET /audit", "audit", 1, p.auditPage)
	on("POST /audit/export", "audit", 1, p.auditExport) // lecture : POST parce que l'export s'inscrit au journal
	on("GET /conformite", "audit", 1, p.conformitePage)
	on("POST /conformite/export", "audit", 1, p.conformiteExport) // POST : l'export s'inscrit au journal
	on("GET /users", "users", 1, p.usersPage)
	on("POST /users", "users", 2, p.usersPost)
	on("GET /users/{id}", "users", 1, p.userPage)
	on("POST /users/{id}", "", 0, p.userPost) // droit vérifié selon l'action
	on("GET /targets", "targets", 1, p.targetsPage)
	on("POST /targets", "targets", 2, p.targetsPost)
	on("GET /targets/{id}", "targets", 1, p.targetPage)
	on("POST /targets/{id}", "targets", 2, p.targetPost)
	// Rotation du mot de passe d'un compte cible SSH : réservée au droit « comptes » en édition.
	// La passerelle revérifie tout (verrou, droit, TOTP frais, motif) : c'est elle qui fait foi.
	on("POST /targets/{id}/rotate", "accounts", access.Edit, p.targetRotate)
	on("GET /groupes/utilisateurs/{id}", "users", 1, groupePersonnes.page)
	on("POST /groupes/utilisateurs/{id}", "users", 2, groupePersonnes.post)
	on("GET /groupes/equipements/{id}", "targets", 1, groupeEquipements.page)
	on("POST /groupes/equipements/{id}", "targets", 2, groupeEquipements.post)
	on("GET /timeframes", "grants", 1, p.timeframesPage)
	on("POST /timeframes", "grants", 2, p.timeframesPost)
	on("GET /timeframes/{id}", "grants", 1, p.timeframePage)
	on("POST /timeframes/{id}", "grants", 2, p.timeframePost)
	on("GET /grants", "grants", 1, p.grantsPage)
	on("GET /grants/{id}", "grants", 1, p.grantPage)
	on("POST /grants/{id}", "grants", 2, p.grantPost)
	on("GET /revue", "grants", 1, p.revuePage)
	on("POST /revue", "grants", 2, p.revueMarquer) // marque la revue trimestrielle des habilitations au journal
	on("GET /roles", "roles", 1, p.rolesPage)
	on("POST /roles", "roles", 2, p.rolesPost)
	// Réservées à l'administrateur complet.
	on("GET /maj", access.Full, access.View, p.maj)
	on("POST /maj", access.Full, access.View, p.majDemander)
	on("GET /fond", access.Full, access.View, p.fondPage)
	on("POST /fond", access.Full, access.Edit, p.fondPost)
	on("GET /smtp", access.Full, access.View, p.smtpPage)
	on("POST /smtp", access.Full, access.View, p.smtpPost)
	on("GET /parametres", access.Full, access.View, p.parametresPage)
	on("POST /parametres/plage", access.Full, access.View, p.plagePost)
	on("POST /parametres/coffre", access.Full, access.View, p.coffrePost)
	on("POST /parametres/coffre/tester", access.Full, access.View, p.coffreTester)
	on("POST /parametres/syslog", access.Full, access.View, p.syslogPost)
	on("POST /mfa/email/send-sensible", "", 0, p.mfaEmailSensible) // envoi d'un code e-mail pour une action sensible (session complète)

	relais := func(prefixe string) http.Handler {
		return &httputil.ReverseProxy{Transport: p.tr, Rewrite: func(r *httputil.ProxyRequest) {
			r.Out.URL.Scheme, r.Out.URL.Host = "http", "gateway"
			r.Out.URL.Path = prefixe + r.Out.URL.Path
			if r.Out.URL.RawPath != "" {
				r.Out.URL.RawPath = prefixe + r.Out.URL.RawPath
			}
			r.Out.Host = r.In.Host // la passerelle compare l'origine à ce nom
			r.Out.Header.Set("X-Bastion-Client", clientIP(r.In))
		}, ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			slog.Error("passerelle injoignable", "err", err)
			http.Error(w, "passerelle indisponible", http.StatusBadGateway)
		}}
	}
	proxy := relais("")
	m.Handle("GET /ws/vnc", proxy)
	m.Handle("GET /ws/ssh", proxy)
	m.Handle("GET /ws/replay", proxy)
	// Transfert de fichiers : le portail relaie seulement. La passerelle exige une session VNC ou SSH en
	// cours pour cette personne, puis revérifie à chaque opération la session, le droit et le chemin.
	for _, r := range []string{"POST /fichier/ouvrir", "POST /fichier/liste", "POST /fichier/dossier",
		"POST /fichier/envoi", "GET /fichier/reception", "POST /fichier/fermer"} {
		m.Handle(r, proxy)
	}

	// Hôte des consoles : jamais le ServeMux du portail, donc aucune de ses routes. Tout y appartient à
	// l'équipement, pour que ses liens absolus (/login, /css/...) fonctionnent, sauf un chemin : celui
	// qui consomme le passage à usage unique posé par /console et ouvre la session web. Le reste part à
	// la passerelle sous le préfixe /web, sans autre issue ; elle revérifie tout (jeton de session web,
	// droit, plage horaire) et ouvre la connexion vers la cible.
	relaisWeb := relais("/web")
	consoles := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case !strings.HasPrefix(r.URL.Path, "/"): // « OPTIONS * »
			http.Error(w, "requête refusée", http.StatusBadRequest)
		case r.URL.Path == cheminOuverture:
			p.ouvrirConsole(w, r)
		default:
			relaisWeb.ServeHTTP(w, r)
		}
	})
	return p.guard(memeOrigine(m), http.NewCrossOriginProtection().Handler(consoles))
}

// memeOrigine n'admet au portail que ce qui part de ses propres pages. Les consoles vivent sur des
// sous-domaines, donc du même « site » pour le navigateur : ni SameSite ni « same-site » ne les arrêtent.
//
//   - un envoi doit s'annoncer de la même origine ; sans aucune annonce (Sec-Fetch-Site, sinon Origin) il est
//     refusé, un navigateur en fournissant toujours une. Nos pages n'envoient pas de Referer, et le
//     navigateur masque alors l'origine d'un formulaire (« null ») : seul Sec-Fetch-Site: same-origin,
//     qu'aucune page ne peut écrire, la confirme ;
//   - une lecture venue d'ailleurs n'est admise que pour ouvrir une page dans son onglet, par un lien ;
//   - les écrans (WebSocket) exigent l'origine exacte, et les fichiers ne se récupèrent que d'ici.
func memeOrigine(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !origineAdmise(r) {
			slog.Warn("requête d'une autre origine refusée", "chemin", r.URL.Path, "site", r.Header.Get("Sec-Fetch-Site"), "origine", r.Header.Get("Origin"))
			http.Error(w, "requête venue d'un autre site : refusée", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func origineAdmise(r *http.Request) bool {
	site, origines := r.Header.Get("Sec-Fetch-Site"), r.Header.Values("Origin")
	exacte := len(origines) == 1 && strings.EqualFold(origines[0], "https://"+r.Host)
	if len(origines) > 0 && !exacte {
		masquee := len(origines) == 1 && origines[0] == "null"
		return masquee && site == "same-origin" && r.Method == http.MethodPost && !strings.HasPrefix(r.URL.Path, "/ws/")
	}
	lecture := r.Method == http.MethodGet || r.Method == http.MethodHead
	switch {
	case strings.HasPrefix(r.URL.Path, "/ws/"):
		return exacte && (site == "" || site == "same-origin")
	case !lecture:
		return site == "same-origin" || site == "" && exacte
	case site == "" || site == "same-origin" || site == "none":
		return true
	}
	return !strings.HasPrefix(r.URL.Path, "/fichier/") && r.Header.Get("Sec-Fetch-Mode") == "navigate" && r.Header.Get("Sec-Fetch-Dest") == "document"
}

func (p *Portal) guard(next, consoles http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		onConsole := p.hoteConsole(host)
		if !onConsole && !strings.EqualFold(host, p.host) {
			http.Error(w, "nom de serveur inconnu", http.StatusMisdirectedRequest)
			return
		}
		// Isolation d'origine : la console web est servie UNIQUEMENT sur le sous-domaine dédié, et le
		// portail ne la sert JAMAIS en same-origin. Ainsi le JavaScript d'une console (BMC
		// éventuellement vulnérable) tourne sous une origine distincte et ne peut pas atteindre
		// l'API du portail avec la session de l'administrateur.
		if onConsole {
			// La console relayée est une application tierce (la cible) : elle porte ses propres
			// en-têtes de sécurité et peut recevoir de gros corps (firmware). On ne lui impose donc
			// ni la CSP stricte du portail — qui la casserait — ni le plafond de corps de 64 Kio.
			if _, err := r.Cookie(gateway.WebCookie); err == nil {
				// Envoi d'un microcode ou téléchargement par la page de l'équipement : les délais du portail le
				// couperaient. La passerelle, elle, refuse aussitôt une requête sans console valable.
				allonger(w)
			}
			consoles.ServeHTTP(w, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/web/") { // sur l'hôte portail, la console n'est jamais servie (origine séparée)
			http.NotFound(w, r)
			return
		}
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self' data:; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
		h.Set("Strict-Transport-Security", "max-age=31536000")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Cache-Control", "no-store")
		if r.URL.Path == "/fond" && r.Method == http.MethodPost {
			// Image du fond : plafond propre à cette route, lu seulement après contrôle de la session et
			// du droit complet.
			r.Body = http.MaxBytesReader(w, r.Body, fond.MaxFichier+64<<10)
		} else if r.URL.Path == "/fichier/envoi" && r.Method == http.MethodPost {
			// Route de transfert seule : le fichier est relayé au fil de l'eau, jamais chargé en mémoire ni
			// écrit ici. La passerelle, seule à connaître BASTION_FT_CAP, contrôle la session et le
			// droit, puis coupe la lecture au plafond. Le délai de lecture du serveur, trop court pour
			// un envoi long, est relevé.
			allonger(w)
		} else {
			r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
			if strings.HasPrefix(r.URL.Path, "/fichier/") {
				allonger(w)
			}
		}
		next.ServeHTTP(w, r)
	})
}

// fichierDelai borne une opération de transfert côté portail. Il dépasse un peu la plus longue de la
// passerelle (la récupération d'un dossier, douze minutes), pour que ce soit elle qui coupe et l'écrive au
// journal.
const fichierDelai = 15 * time.Minute

// allonger relève les deux délais du serveur pour une opération de transfert : la lecture d'un envoi, et
// l'écriture d'une réponse qui n'arrive qu'après l'accord du poste ou la copie depuis la cible.
func allonger(w http.ResponseWriter) {
	c, fin := http.NewResponseController(w), time.Now().Add(fichierDelai)
	_ = c.SetReadDeadline(fin)
	_ = c.SetWriteDeadline(fin)
}

func clientIP(r *http.Request) string {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return "inconnue"
	}
	return h
}

// ---- Contexte d'une requête

type req struct {
	p     *Portal
	w     http.ResponseWriter
	r     *http.Request
	s     *auth.Session
	perms map[string]int
	ip    string
}

type handler func(*req) error

// bad est une erreur destinée à l'utilisateur ; toute autre erreur reste dans le journal technique.
type bad string

func (b bad) Error() string { return string(b) }

var errForbidden = errors.New("interdit")

func (p *Portal) load(w http.ResponseWriter, r *http.Request) (*req, error) {
	c, err := r.Cookie(gateway.Cookie)
	if err != nil {
		return nil, nil
	}
	s, err := auth.Lookup(r.Context(), p.db, auth.Hash(c.Value))
	if err != nil || s == nil {
		return nil, err
	}
	return &req{p: p, w: w, r: r, s: s, ip: clientIP(r)}, nil
}

func (p *Portal) stage(stage string, h handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, err := p.load(w, r)
		if err == nil && (c == nil || c.s.Stage != stage) {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		if err == nil {
			err = h(c)
		}
		p.finish(w, r, c, err)
	}
}

func (p *Portal) need(perm string, level int, h handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, err := p.load(w, r)
		if err == nil && (c == nil || c.s.Stage != auth.StageFull) {
			if r.URL.Path == "/ticket" {
				reply(w, http.StatusUnauthorized, map[string]string{"error": "Session expirée, reconnectez-vous."})
			} else {
				http.Redirect(w, r, "/login", http.StatusSeeOther)
			}
			return
		}
		if err == nil {
			c.perms, err = perms(r.Context(), p.db, c.s.UserID)
		}
		if err == nil && perm != "" && c.perms[perm] < level {
			err = errForbidden
		}
		if err == nil {
			auth.Touch(r.Context(), p.db, c.s.Hash)
			err = h(c)
		}
		p.finish(w, r, c, err)
	}
}

// sansProlonger sert une lecture demandée par un script, pas par une personne : mêmes contrôles que need,
// mais la session n'est jamais prolongée. Sinon, un onglet oublié resterait connecté sans fin. Une session
// morte rend 401, pour que le script ramène à la connexion.
func (p *Portal) sansProlonger(perm string, level int, h handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, err := p.load(w, r)
		if err == nil && (c == nil || c.s.Stage != auth.StageFull) {
			reply(w, http.StatusUnauthorized, map[string]string{"error": "Session expirée, reconnectez-vous."})
			return
		}
		if err == nil {
			c.perms, err = perms(r.Context(), p.db, c.s.UserID)
		}
		if err == nil && c.perms[perm] < level {
			err = errForbidden
		}
		if err == nil {
			err = h(c)
		}
		p.finish(w, r, c, err)
	}
}

func (p *Portal) finish(w http.ResponseWriter, r *http.Request, c *req, err error) {
	var b bad
	switch {
	case err == nil:
	case errors.Is(err, errForbidden):
		http.Error(w, "Accès refusé.", http.StatusForbidden)
	case errors.As(err, &b) && r.Method == http.MethodPost && c != nil:
		c.say(string(b), true)
		// La page d'où vient le formulaire, paramètres compris : sans eux, /console et /breakglass ne
		// sauraient plus de quelle cible il s'agit et le message serait perdu.
		http.Redirect(w, r, (&url.URL{Path: r.URL.Path, RawQuery: r.URL.RawQuery}).String(), http.StatusSeeOther)
	case errors.As(err, &b):
		http.Error(w, string(b), http.StatusBadRequest)
	default:
		slog.Error("portail", "chemin", r.URL.Path, "err", err)
		http.Error(w, "Erreur interne, inscrite au journal technique.", http.StatusInternalServerError)
	}
}

func perms(ctx context.Context, q querier, uid int64) (map[string]int, error) {
	m := map[string]int{access.Full: 0}
	for _, k := range access.Perms {
		m[k] = 0
	}
	rs, err := rows(ctx, q, `SELECT p.perm AS perm,max(p.level) AS level FROM user_roles r JOIN role_perms p ON p.role_id=r.role_id WHERE r.user_id=? GROUP BY p.perm`, uid)
	for _, r := range rs {
		m[r["perm"].(string)] = int(r["level"].(int64))
	}
	return m, err
}

func (c *req) ctx() context.Context { return c.r.Context() }

func (c *req) say(text string, isBad bool) {
	c.p.mu.Lock()
	defer c.p.mu.Unlock()
	if len(c.p.flash) > 1000 { // messages jamais lus
		clear(c.p.flash)
	}
	c.p.flash[c.s.Hash] = flash{text, isBad}
}

func (c *req) done(text, to string) error {
	c.say(text, false)
	http.Redirect(c.w, c.r, to, http.StatusSeeOther)
	return nil
}

// totpFrais fait vérifier et consommer un facteur frais par la passerelle, avant une action sensible.
// Le facteur dépend du compte : TOTP, code e-mail, ou l'un des deux pour un compte à deux facteurs. Le
// portail transmet le facteur choisi (champ « facteur » du formulaire, vide = laisser la passerelle
// choisir le seul facteur actif, ou le TOTP pour un compte à deux facteurs). La passerelle (facteurFrais)
// reste seule juge. Il rend le message à montrer si le facteur est refusé, vide sinon.
func (c *req) totpFrais(refus string) (string, error) {
	code, out, err := c.call("/totp/verify", map[string]any{"User": c.s.UserID, "Code": c.f("code"), "Facteur": c.f("facteur")})
	if err != nil || code == http.StatusOK {
		return "", err
	}
	return texteRefus(code, out, refus), nil
}

// texteRefus rend le message d'un refus de la passerelle : le sien quand il est fait pour être lu (409), sa
// raison quand le compte ne peut pas présenter de facteur (403), et codeRefuse pour un mauvais code.
func texteRefus(code int, out map[string]any, codeRefuse string) string {
	e, _ := out["error"].(string)
	switch {
	case code == http.StatusConflict && e != "":
		return e
	case code == http.StatusForbidden && e != "":
		return "Action refusée : " + e + "."
	}
	return codeRefuse
}

// frais renvoie, pour le compte courant, les facteurs frais qu'il peut présenter avant une action
// sensible : le TOTP (facteur 'totp' ou 'both') et le code e-mail (facteur 'email' ou 'both' ET autorisé
// au sensible). Les formulaires d'action sensible s'en servent pour proposer le bon choix ; la passerelle
// (facteurFrais) reste seule juge à la validation.
func (c *req) frais() (map[string]any, error) {
	m, err := c.one(`SELECT mfa_kind,email_sensible FROM users WHERE id=?`, c.s.UserID)
	if err != nil {
		return nil, err
	}
	kind, _ := m["mfa_kind"].(string)
	sens, _ := m["email_sensible"].(int64)
	return map[string]any{
		"TOTP":  kind == "totp" || kind == "both",
		"Email": (kind == "email" || kind == "both") && sens == 1,
	}, nil
}

// mfaEmailSensible fait envoyer par la passerelle un code e-mail pour une ACTION SENSIBLE, pendant une
// session complète. La passerelle vérifie le facteur du compte et l'autorisation au sensible. Répond en
// JSON : appelé en fetch depuis la page de l'action (script /static/frais.js).
func (p *Portal) mfaEmailSensible(c *req) error {
	code, out, err := c.call("/email-code/send-sensible", map[string]any{})
	if b := bad(""); errors.As(err, &b) { // page appelée en fetch : le message part en JSON
		reply(c.w, http.StatusBadGateway, map[string]string{"error": string(b)})
		return nil
	}
	if err != nil {
		return err
	}
	if code != http.StatusOK {
		msg, _ := out["error"].(string)
		if msg == "" {
			msg = "Envoi du code impossible."
		}
		reply(c.w, code, map[string]any{"error": msg})
		return nil
	}
	reply(c.w, http.StatusOK, map[string]bool{"ok": true})
	return nil
}

// smtpPage affiche les réglages SMTP (sans le mot de passe, jamais réaffiché). Pleine session, droit
// d'administrateur complet.
func (p *Portal) smtpPage(c *req) error {
	m, err := c.one(`SELECT enabled,host,port,security,sender,username,(password_enc IS NOT NULL AND length(password_enc)>0) AS haspw FROM smtp WHERE id=1`)
	if err != nil {
		return err
	}
	fr, err := c.frais()
	if err != nil {
		return err
	}
	u, err := c.one(`SELECT email FROM users WHERE id=?`, c.s.UserID)
	if err != nil {
		return err
	}
	return c.render("smtp", "smtp", "Réglages SMTP", "Serveur d'envoi des codes et avis par e-mail.", map[string]any{"S": m, "Frais": fr, "Moi": u["email"]})
}

// smtpPost relaie les réglages SMTP à la passerelle, qui seule les écrit (mot de passe scellé par le
// coffre) et exige un facteur frais (action sensible). Le portail ne manipule jamais le mot de passe scellé.
func (p *Portal) smtpPost(c *req) error {
	if c.f("do") == "tester" {
		return c.smtpTester()
	}
	port := c.num("port")
	if port < 1 || port > 65535 { // la passerelle le revérifie ; ici, avant toute conversion
		return bad("Port invalide.")
	}
	in := map[string]any{
		"Enabled":     c.on("enabled"),
		"Host":        c.f("host"),
		"Port":        int(port),
		"Security":    c.f("security"),
		"Sender":      c.f("sender"),
		"Username":    c.f("username"),
		"SetPassword": c.on("setpw"),
		"Password":    c.r.PostFormValue("password"),
		"Code":        c.f("code"),
		"Facteur":     c.f("facteur"),
	}
	code, out, err := c.call("/smtp/save", in)
	if err != nil {
		return err
	}
	if code != http.StatusOK {
		c.say(fmt.Sprintf("Réglages refusés : %v.", out["error"]), true)
	} else {
		c.say("Réglages SMTP enregistrés.", false)
	}
	http.Redirect(c.w, c.r, "/smtp", http.StatusSeeOther)
	return nil
}

// smtpTester demande un message d'essai à la passerelle, qui choisit le destinataire (l'adresse du compte
// connecté) et rend la cause exacte d'un échec.
func (c *req) smtpTester() error {
	code, out, err := c.callDelai("/smtp/tester", map[string]any{}, 30*time.Second)
	if err != nil {
		return err
	}
	if code != http.StatusOK {
		c.say(fmt.Sprintf("Essai échoué : %v.", out["error"]), true)
	} else {
		texte := "Message d'essai accepté par le serveur SMTP. Vérifiez votre boîte de réception, et les indésirables."
		if e, _ := out["echange"].(string); e != "" {
			texte += " Connexion : " + e + "."
		}
		c.say(texte, false)
	}
	http.Redirect(c.w, c.r, "/smtp", http.StatusSeeOther)
	return nil
}

// syslogPost relaie les réglages à la passerelle, qui seule les écrit et exige un facteur frais. Le
// réglage vit dans la page Paramètres (section « Journal distant »), pas d'entrée de menu à part.
func (p *Portal) syslogPost(c *req) error {
	if c.f("do") == "tester" {
		return c.syslogTester()
	}
	port := c.num("port")
	if port < 1 || port > 65535 { // la passerelle le revérifie ; ici, avant toute conversion
		return bad("Port invalide.")
	}
	in := map[string]any{
		"Enabled": c.on("enabled"),
		"Host":    c.f("host"),
		"Port":    int(port),
		"Ca":      c.r.PostFormValue("ca"),
		"Code":    c.f("code"),
		"Facteur": c.f("facteur"),
	}
	code, out, err := c.call("/syslog/save", in)
	if err != nil {
		return err
	}
	if code != http.StatusOK {
		c.say(fmt.Sprintf("Réglages refusés : %v.", out["error"]), true)
	} else {
		c.say("Réglages du journal distant enregistrés.", false)
	}
	http.Redirect(c.w, c.r, "/parametres#syslog", http.StatusSeeOther)
	return nil
}

// syslogTester demande à la passerelle une ligne d'essai vers le collecteur enregistré et rend la cause
// exacte d'un échec.
func (c *req) syslogTester() error {
	code, out, err := c.callDelai("/syslog/tester", map[string]any{}, 30*time.Second)
	if err != nil {
		return err
	}
	if code != http.StatusOK {
		c.say(fmt.Sprintf("Essai échoué : %v.", out["error"]), true)
	} else {
		c.say("Message d'essai accepté par le collecteur.", false)
	}
	http.Redirect(c.w, c.r, "/parametres#syslog", http.StatusSeeOther)
	return nil
}

func (c *req) audit(event, detail string) error {
	return audit.Log(c.ctx(), c.p.db, c.s.Name, c.ip, event, detail)
}

// change inscrit l'action au journal AVANT de la faire : sans journal, pas de changement.
func (c *req) change(event, detail string, fn func(*sql.Tx) error) error {
	if err := c.audit(event, detail); err != nil {
		return err
	}
	tx, err := c.p.db.BeginTx(c.ctx(), nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = fn(tx); err == nil {
		err = tx.Commit()
	}
	if err == nil {
		return nil
	}
	tx.Rollback()
	switch s := err.Error(); {
	case strings.Contains(s, "UNIQUE constraint"):
		err = bad("Ce nom existe déjà.")
	case strings.Contains(s, "FOREIGN KEY constraint"):
		err = bad("Cet élément est encore utilisé par une autorisation, ou un élément choisi n'existe plus.")
	case strings.Contains(s, "constraint failed"):
		err = bad("Une valeur est hors limites.")
	}
	c.audit(event+".annule", detail+" : "+err.Error())
	return err
}

func (c *req) f(name string) string { return strings.TrimSpace(c.r.PostFormValue(name)) }
func (c *req) on(name string) bool  { return c.f(name) != "" }

func (c *req) num(name string) int64 {
	n, _ := strconv.ParseInt(c.f(name), 10, 64)
	return n
}

func (c *req) id() int64 {
	n, _ := strconv.ParseInt(c.r.PathValue("id"), 10, 64)
	return n
}

func (c *req) ids(name string) (l []int64) {
	c.r.ParseForm()
	for _, s := range c.r.PostForm[name] {
		if n, err := strconv.ParseInt(s, 10, 64); err == nil {
			l = append(l, n)
		}
	}
	return
}

// label valide un nom affiché : court, sur une ligne, sans caractère de contrôle.
func (c *req) label(name string) (string, error) {
	s := c.f(name)
	if s == "" || len([]rune(s)) > 64 || strings.ContainsFunc(s, func(r rune) bool { return r < 32 || r == 127 }) {
		return "", bad("Le nom doit faire entre 1 et 64 caractères.")
	}
	return s, nil
}

// names rend des noms lisibles pour le journal, à partir d'identifiants.
func (c *req) names(table string, ids ...int64) string {
	l := []string{}
	for _, id := range ids {
		if r, err := c.one(`SELECT name FROM `+table+` WHERE id=?`, id); err == nil {
			l = append(l, r["name"].(string))
		}
	}
	if len(l) == 0 {
		return "aucun"
	}
	return strings.Join(l, ", ")
}

func yes(b bool) string {
	if b {
		return "oui"
	}
	return "non"
}

// ---- Base

type querier interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

type row map[string]any

func rows(ctx context.Context, q querier, query string, args ...any) ([]row, error) {
	rs, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	cols, err := rs.Columns()
	if err != nil {
		return nil, err
	}
	out := []row{}
	for rs.Next() {
		v := make([]any, len(cols))
		ptr := make([]any, len(cols))
		for i := range v {
			ptr[i] = &v[i]
		}
		if err := rs.Scan(ptr...); err != nil {
			return nil, err
		}
		m := row{}
		for i, n := range cols {
			m[n] = v[i]
		}
		out = append(out, m)
	}
	return out, rs.Err()
}

func (c *req) rows(q string, a ...any) ([]row, error) { return rows(c.ctx(), c.p.db, q, a...) }

func (c *req) one(q string, a ...any) (row, error) {
	l, err := c.rows(q, a...)
	if err != nil {
		return nil, err
	}
	if len(l) == 0 {
		return nil, bad("Élément introuvable.")
	}
	return l[0], nil
}

// ---- Affichage

type page struct {
	Title, Sub, Nav string
	Me              *auth.Session
	P               map[string]int
	Alerte          string // bandeau d'alerte de mise à jour, pour les administrateurs ; vide sinon
	Flash           *flash
	Role, Facteur   string // affichage du profil, en bas du menu
	Replie          bool   // menu réduit à ses icônes, choix d'affichage de la personne
	Cherche         bool   // barre de recherche : au moins une catégorie est permise
	Cloche          *cloche
	D               map[string]any
}

// profil remplit le bas du menu : rôles et second facteur du compte connecté, lus en base.
func (c *req) profil(pg *page) error {
	m, err := c.one(`SELECT mfa_kind,coalesce((SELECT group_concat(r.name,', ') FROM user_roles x JOIN roles r ON r.id=x.role_id WHERE x.user_id=users.id),'Aucun rôle') AS roles FROM users WHERE id=?`, c.s.UserID)
	if err != nil {
		return err
	}
	pg.Role, _ = m["roles"].(string)
	switch m["mfa_kind"] {
	case "email":
		pg.Facteur = "Code e-mail actif"
	case "both":
		pg.Facteur = "TOTP et code e-mail actifs"
	default:
		pg.Facteur = "TOTP actif"
	}
	k, err := c.r.Cookie(cookieMenu)
	pg.Replie = err == nil && k.Value == "replie"
	return nil
}

// cookieMenu est posé par menu.js. Il ne règle que l'affichage : aucune décision n'en dépend.
const cookieMenu = "__Host-menu"

func (c *req) render(tpl, nav, title, sub string, d map[string]any) error {
	pg := page{Title: title, Sub: sub, Nav: nav, Me: c.s, P: c.perms, D: d}
	if err := c.profil(&pg); err != nil {
		return err
	}
	if c.perms["roles"] >= access.Edit {
		pg.Alerte = c.p.alerteMaj()
	}
	pg.Cherche, pg.Cloche = c.peutChercher(), c.cloche()
	c.p.mu.Lock()
	if f, ok := c.p.flash[c.s.Hash]; ok {
		pg.Flash = &f
		delete(c.p.flash, c.s.Hash)
	}
	c.p.mu.Unlock()
	return c.p.write(c.w, 200, tpl, pg)
}

func (p *Portal) write(w http.ResponseWriter, code int, tpl string, v any) error {
	var b bytes.Buffer
	if err := p.tpl.ExecuteTemplate(&b, tpl, v); err != nil {
		return err
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(code)
	b.WriteTo(w)
	return nil
}

func reply(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

// etatFichier est l'état d'installation écrit par le script de mise à jour. Le bastion étant
// isolé, il ne peut pas détecter seul une mise à jour : ce fichier local en tient lieu.
type etatFichier struct {
	Version  string `json:"version"`
	Installe int64  `json:"installe"` // date d'installation (epoch)
	Controle int64  `json:"controle"` // date du dernier contrôle de sécurité (epoch), 0 si aucun
	Verdict  string `json:"verdict"`  // résultat du dernier contrôle
}

// etat lit le fichier d'état. Sans fichier (dossier de dev, ou chemin vide), il rend nil et
// aucun bandeau ne s'affiche. La lecture échoue en silence : un état illisible n'empêche rien.
func (p *Portal) etat() *etatFichier {
	if p.EtatFichier == "" {
		return nil
	}
	b, err := os.ReadFile(p.EtatFichier)
	if err != nil {
		return nil
	}
	var e etatFichier
	if json.Unmarshal(b, &e) != nil {
		return nil
	}
	return &e
}

// installee rend la version affichée et sa date d'installation. La version compilée dans le binaire
// fait foi ; le fichier d'état ne sert de repli que pour un binaire sans version. La date n'est
// rendue que si le fichier d'état parle bien de cette version.
func (p *Portal) installee() (string, int64) {
	e := p.etat()
	if p.Version != "" && p.Version != "dev" {
		if e != nil && e.Version == p.Version {
			return p.Version, e.Installe
		}
		return p.Version, 0
	}
	if e != nil {
		return e.Version, e.Installe
	}
	return p.Version, 0
}

// majSysteme est le décompte des mises à jour Ubuntu en attente, écrit chaque jour par un
// minuteur systemd côté système (avec apt). Le portail ne fait que le lire.
type majSysteme struct {
	Securite int   `json:"securite"` // correctifs de sécurité en attente
	Total    int   `json:"total"`    // mises à jour en attente, toutes catégories
	Calcule  int64 `json:"calcule"`  // date du calcul (epoch)
}

func (p *Portal) majSysteme() *majSysteme {
	if p.MajSysteme == "" {
		return nil
	}
	b, err := os.ReadFile(p.MajSysteme)
	if err != nil {
		return nil
	}
	var m majSysteme
	if json.Unmarshal(b, &m) != nil {
		return nil
	}
	return &m
}

// alerteMaj rend le texte d'un bandeau d'alerte pour les administrateurs : correctifs de
// sécurité Ubuntu en attente, ou mise à jour / contrôle de sécurité datant de plus de 35 jours
// (cycle mensuel choisi), et points à corriger sur le serveur (horloge, services). Vide si rien n'appelle l'attention.
func (p *Portal) alerteMaj() string {
	var msgs []string
	if e := p.etat(); e != nil {
		if e.Installe > 0 {
			if j := int(time.Since(time.Unix(e.Installe, 0)).Hours() / 24); j > 35 {
				msgs = append(msgs, fmt.Sprintf("Dernière mise à jour il y a %d jours.", j))
			}
		}
		if e.Controle > 0 {
			if j := int(time.Since(time.Unix(e.Controle, 0)).Hours() / 24); j > 35 {
				msgs = append(msgs, fmt.Sprintf("Dernier contrôle de sécurité il y a %d jours.", j))
			}
		}
	}
	if m := p.majSysteme(); m != nil && m.Securite > 0 {
		msgs = append(msgs, fmt.Sprintf("%d correctif(s) de sécurité Ubuntu en attente.", m.Securite))
	}
	alerte := p.alerteVerifs()
	if len(msgs) == 0 {
		return alerte
	}
	return strings.TrimSpace(alerte + " " + strings.Join(msgs, " ") + " Le cycle mensuel de contrôle et de mise à jour est à respecter.")
}

// call interroge la passerelle.
func (c *req) call(path string, in any) (int, map[string]any, error) {
	return c.callDelai(path, in, 15*time.Second)
}

// rotationDelai laisse à la passerelle le temps de finir une rotation (45 s sur la cible, voir
// delaiRotation) tout en restant sous le délai d'écriture du serveur web (60 s).
const rotationDelai = 55 * time.Second

func (c *req) callDelai(path string, in any, delai time.Duration) (int, map[string]any, error) {
	ctx, annuler := context.WithTimeout(c.ctx(), delai)
	defer annuler()
	b, err := json.Marshal(in)
	if err != nil {
		return 0, nil, err
	}
	r, err := http.NewRequestWithContext(ctx, "POST", (&url.URL{Scheme: "http", Host: "gateway", Path: path}).String(), bytes.NewReader(b))
	if err != nil {
		return 0, nil, err
	}
	r.Header.Set("X-Bastion-Client", c.ip)
	if k, err := c.r.Cookie(gateway.Cookie); err == nil {
		r.AddCookie(&http.Cookie{Name: k.Name, Value: k.Value})
	}
	res, err := c.p.gw.Do(r)
	if err != nil {
		return 0, nil, err
	}
	defer res.Body.Close()
	var out map[string]any
	if err := json.NewDecoder(res.Body).Decode(&out); err != nil {
		return 0, nil, err
	}
	if res.StatusCode >= 500 {
		// Une raison connue est affichée avec le texte de la liste, jamais avec celui reçu. Le reste est
		// technique : message générique, détail au journal du service.
		code, _ := out["raison"].(string)
		if texte := gateway.Raison(code).Texte(); texte != "" {
			return 0, nil, bad(texte)
		}
		return 0, nil, fmt.Errorf("passerelle : %v", out["error"])
	}
	return res.StatusCode, out, nil
}

type feature struct {
	Bit   access.Features
	Name  string
	Help  string
	Ready bool
}

var featureNames = []feature{
	{access.Input, "Clavier et souris", "Décoché : lecture seule, imposée par la passerelle. En SSH, aucune frappe n'est transmise ; en console web, seules les consultations passent, donc une page de connexion par formulaire ne fonctionnera pas.", true},
	{access.CtrlAltDel, "Ctrl+Alt+Suppr", "", true},
	{access.Clipboard, "Presse-papiers", "Dans les deux sens", true},
	{access.Screen, "Choisir l'écran", "Postes UltraVNC à plusieurs écrans", true},
	{access.Chat, "Chat", "Discuter avec l'utilisateur du poste (UltraVNC) ; tracé au journal", true},
	{access.FileSend, "Envoyer des fichiers vers la cible", "Poste UltraVNC, ou serveur SSH par SFTP, dans le seul dossier autorisé de la cible ; taille maximale fixée par BASTION_FT_CAP, 0 coupe le transfert", true},
	{access.FileRecv, "Récupérer des fichiers de la cible", "Poste UltraVNC, ou serveur SSH par SFTP, dans le seul dossier autorisé de la cible ; taille maximale fixée par BASTION_FT_CAP, 0 coupe le transfert", true},
	{access.BlockInput, "Bloquer le clavier de l'utilisateur", "Gèle le clavier et la souris locaux du poste (UltraVNC)", true},
}

var permNames = []struct{ Key, Name string }{
	{"users", "Utilisateurs et groupes"}, {"targets", "Équipements et groupes"}, {"accounts", "Identifiants des équipements"},
	{"grants", "Autorisations"}, {"sessions", "Sessions en cours, les couper"},
	{"recordings", "Relire un enregistrement"}, {"audit", "Journal d'audit"}, {"roles", "Rôles"}, {"connect", "Se connecter à une cible autorisée"},
}

type options struct {
	List []row
	Sel  any
}

func features(f access.Features) (l []string) {
	if !f.Has(access.Input) {
		l = append(l, "Lecture seule")
	}
	for _, x := range featureNames {
		if x.Ready && f.Has(x.Bit) {
			l = append(l, x.Name)
		}
	}
	return
}

var funcs = template.FuncMap{
	"icone":     icone,
	"initiales": initiales,
	"opts":      func(l []row, sel any) options { return options{l, sel} },
	"newmachine": func() row {
		return row{"name": "", "host": "", "port": int64(5900), "auth": "mslogon", "allow_weak": int64(0), "kind": "vnc", "scheme": "", "ultravnc": int64(0), "ssh_anciens": int64(0), "vnc_chiffre": int64(0), "dossier": ""}
	},
	"when": func(ts any) string {
		n, _ := ts.(int64)
		if n == 0 {
			return ""
		}
		return time.Unix(n, 0).Format("02/01/2006 15:04")
	},
	"ago": func(ts int64) string {
		d := time.Since(time.Unix(ts, 0))
		if d < time.Hour {
			return fmt.Sprintf("%d min", int(d.Minutes()))
		}
		return fmt.Sprintf("%d h %02d", int(d.Hours()), int(d.Minutes())%60)
	},
	"has": func(f any, bit access.Features) bool {
		n, _ := f.(int64)
		return access.Features(n).Has(bit) //#nosec G115 -- bits d autorisation lus en base
	},
	"features":      func(f int64) []string { return features(access.Features(f)) }, //#nosec G115 -- bits d autorisation lus en base
	"milliers":      func(n int) string { return milliers(int64(n)) },
	"actions":       func(s row, p map[string]int) map[string]any { return map[string]any{"S": s, "P": p} },
	"instant":       func(ts int64) string { return time.Unix(ts, 0).Format("15:04:05") },
	"accord":        accord,
	"entier":        func(n int) int64 { return int64(n) },
	"ligneVide":     func() ligne { return ligne{} },
	"phraseEchange": func(v any) string { return echange.Phrase(fmt.Sprint(v)) },
	"dash": func(v any) any {
		if v == nil || v == "" {
			return "Aucun"
		}
		return v
	},
	"in": func(l any, id int64) bool {
		s, _ := l.(string)
		return strings.Contains(","+s+",", fmt.Sprintf(",%d,", id))
	},
}
