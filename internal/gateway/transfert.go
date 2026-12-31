package gateway

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"os"
	"path"
	"strings"
	"sync/atomic"
	"time"

	"github.com/vigilium-project/vigilium/internal/access"
	"github.com/vigilium-project/vigilium/internal/audit"
	"github.com/vigilium-project/vigilium/internal/auth"
	"github.com/vigilium-project/vigilium/internal/chemin"
	"github.com/vigilium-project/vigilium/internal/rfb"
	"github.com/vigilium-project/vigilium/internal/vault"
)

// ---- Transferts de fichiers (VNC et SSH)
//
// Une séance de transfert vit à l'intérieur d'une session VNC ou SSH ouverte : la personne a donc déjà
// présenté ce que l'autorisation exige (motif, facteur frais), et l'explorateur ne redemande rien. Elle
// disparaît avec la session, quelle qu'en soit la fin : fermeture, coupure par un administrateur, durée,
// inactivité, droit retiré. En plus, l'autorisation et le droit d'envoi ou de réception sont relus avant
// chaque opération.
//
// La passerelle ouvre une connexion séparée vers la cible, avec le compte du coffre et les mêmes contrôles
// (réseaux, clé d'hôte). Le navigateur ne nomme que des chemins relatifs au dossier autorisé (internal/chemin).
// Chaque fichier passe par la zone de dépôt, le temps du plafond et de l'empreinte, puis en est effacé, que le
// transfert ait réussi ou non. Le fichier d'origine n'est jamais supprimé.

const (
	fichierTimeout    = 5 * time.Minute  // délai d'un fichier entre le dépôt et la cible
	dossierTimeout    = 12 * time.Minute // délai d'un dossier entier
	permissionTimeout = 15 * time.Second // réponse du poste à la demande de transfert
	maxEntrees        = 10000            // entrées lues dans un dossier
	maxArchive        = 2000             // fichiers et dossiers d'un même téléchargement
)

// entree est une ligne d'un dossier de la cible. Bloque dit pourquoi elle n'est pas utilisable.
type entree struct {
	Nom     string `json:"nom"`
	Dossier bool   `json:"dossier"`
	Taille  int64  `json:"taille"`
	Modifie int64  `json:"modifie"`
	Bloque  string `json:"bloque,omitempty"`
}

const (
	bloqueLien = "raccourci"
	bloqueNom  = "nom non géré"
)

// distant est le système de fichiers de la cible. Les chemins sont des suites de noms déjà vérifiés,
// relatives au dossier autorisé. Une opération à la fois.
type distant interface {
	Racine() string
	Lister(l []string) ([]entree, error)
	Creer(l []string) (cree bool, err error)
	Envoyer(ctx context.Context, l []string, taille int64, f *os.File, ecraser bool) error
	Recevoir(ctx context.Context, l []string, w io.Writer, max int64) (int64, error)
	Casse(err error) bool // la connexion n'est plus utilisable après cette erreur
	Fermer()
}

// Refus rendus par les deux protocoles, avec le code HTTP que comprend l'explorateur.
type refusTransfert struct {
	code int
	msg  string
}

func (e refusTransfert) Error() string { return e.msg }

var (
	errDejaPresent = refusTransfert{http.StatusConflict, "un fichier porte déjà ce nom dans ce dossier"}
	errEstDossier  = refusTransfert{http.StatusConflict, "un dossier porte déjà ce nom"}
	errAbsent      = refusTransfert{http.StatusNotFound, "introuvable sur la cible"}
	errLien        = refusTransfert{http.StatusForbidden, "raccourci refusé : il peut mener hors du dossier autorisé"}
	errPasFichier  = refusTransfert{http.StatusForbidden, "ce n'est pas un fichier ordinaire"}
	errPasDossier  = refusTransfert{http.StatusConflict, "ce n'est pas un dossier"}
	errRefusCible  = refusTransfert{http.StatusForbidden, "la cible refuse : droits insuffisants ou fichier verrouillé"}
	errTropEntrees = refusTransfert{http.StatusRequestEntityTooLarge, "dossier trop grand : téléchargez-le par parties"}
	errIncomplet   = refusTransfert{http.StatusBadGateway, "la cible n'a pas gardé le fichier en entier"}
	errFermee      = refusTransfert{http.StatusGone, "transfert fermé : la session est terminée ou la connexion a été perdue"}
)

func tropGrand(max int64) error {
	return refusTransfert{http.StatusRequestEntityTooLarge, fmt.Sprintf("fichier trop grand (plafond %d Mio)", max>>20)}
}

// vivante est une session VNC ou SSH en cours, à laquelle un transfert peut se rattacher.
type vivante struct {
	p    *plan
	id   int64
	ip   string
	ctx  context.Context // finit avec la session
	last *atomic.Int64   // dernière activité, partagée avec le contrôle d'inactivité
}

func (v *vivante) activite() { v.last.Store(time.Now().UnixNano()) }

// inscrire rend la session visible des transferts. La fonction rendue ferme les explorateurs de la session et
// l'en retire : à appeler dès que la fin est décidée, sans attendre que le navigateur réponde.
func (g *Gateway) inscrire(ctx context.Context, p *plan, id int64, ip string, last *atomic.Int64) func() {
	v := &vivante{p: p, id: id, ip: ip, last: last}
	var fin context.CancelFunc
	v.ctx, fin = context.WithCancel(ctx)
	g.ftMu.Lock()
	defer g.ftMu.Unlock()
	if g.vivantes == nil {
		g.vivantes = map[int64]*vivante{}
	}
	g.vivantes[id] = v
	return func() {
		fin()
		g.ftMu.Lock()
		defer g.ftMu.Unlock()
		delete(g.vivantes, id)
	}
}

// seance est un explorateur ouvert.
type seance struct {
	v      *vivante
	jeton  string
	d      distant
	conn   net.Conn
	ctx    context.Context
	cancel context.CancelFunc
	tour   chan struct{} // une opération à la fois
}

func (s *seance) prendre(ctx context.Context) error {
	select {
	case s.tour <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	case <-s.ctx.Done():
		return errFermee
	}
	if s.ctx.Err() != nil {
		s.rendre()
		return errFermee
	}
	s.v.activite()
	s.conn.SetDeadline(time.Now().Add(fichierTimeout))
	return nil
}

func (s *seance) rendre() {
	s.v.activite()
	s.conn.SetDeadline(time.Time{})
	<-s.tour
}

// PreparerFichiers construit la zone de dépôt (dossier 0700) et efface ce qu'un arrêt brutal y aurait laissé.
// Sans dossier configuré, ou avec un plafond par fichier nul ou négatif, le transfert reste désactivé : depot
// demeure nil et les points /fichier/* refusent. À appeler une fois au démarrage.
func (g *Gateway) PreparerFichiers() error {
	if g.FichierDir == "" || g.FichierCap <= 0 {
		return nil
	}
	if err := os.MkdirAll(g.FichierDir, 0o700); err != nil {
		return err
	}
	g.depot = &depot{racine: g.FichierDir, capFichier: g.FichierCap, quota: g.FichierQuota, minLibre: g.MinFree}
	if err := g.depot.purger(); err != nil {
		slog.Warn("zone de transfert", "err", err)
	}
	slog.Info("transfert de fichiers activé", "dossier", g.FichierDir, "plafond_Mo", g.FichierCap>>20, "quota_Mo", g.FichierQuota>>20)
	return nil
}

// refusFichier dit pourquoi un transfert ne peut pas avoir lieu, une condition à la fois. Le droit est exigé
// ici, côté passerelle ; le portail ne décide jamais.
func (g *Gateway) refusFichier(f access.Features, droit access.Features) string {
	switch {
	case g.depot == nil:
		return "transfert de fichiers désactivé sur le serveur (BASTION_FT_CAP)"
	case f.Has(droit):
		return ""
	case droit == access.FileSend:
		return "droit d'envoi de fichier absent de l'autorisation"
	default:
		return "droit de réception de fichier absent de l'autorisation"
	}
}

// permis relit l'autorisation : elle doit encore valoir, avec les mêmes fonctions qu'à l'ouverture.
func (g *Gateway) permis(ctx context.Context, v *vivante, droit access.Features) error {
	now, err := g.droits(ctx, v.p.sess.UserID, v.p.grant.ID, v.p.machine)
	switch {
	case errors.Is(err, access.ErrDenied), errors.Is(err, access.ErrHours):
		return refusTransfert{http.StatusForbidden, err.Error()}
	case err != nil:
		return err
	case now.Features != v.p.grant.Features:
		return refusTransfert{http.StatusForbidden, "droits modifiés"}
	}
	if msg := g.refusFichier(now.Features, droit); msg != "" {
		return refusTransfert{http.StatusForbidden, msg}
	}
	return nil
}

func (g *Gateway) noter(v *vivante, event, detail string) error {
	return audit.Log(context.WithoutCancel(v.ctx), g.DB, v.p.sess.Name, v.ip, event,
		fmt.Sprintf("n° %d, %s : %s", v.id, v.p.mName, detail))
}

// refuser répond et journalise un transfert qui n'a pas eu lieu (refus) ou pas abouti (échec).
func (g *Gateway) refuser(w http.ResponseWriter, v *vivante, quoi string, err error) {
	code, msg, event := http.StatusBadGateway, "transfert interrompu", "session.fichier_echec"
	var ref refusTransfert
	var rf rfb.Refused
	switch {
	case errors.As(err, &ref):
		code, msg = ref.code, ref.msg
		if code == http.StatusForbidden || code == http.StatusConflict || code == http.StatusRequestEntityTooLarge {
			event = "session.fichier_refuse"
		}
	case errors.As(err, &rf):
		msg = rf.Msg
	case errors.Is(err, errFichierTropGrand):
		code, msg, event = http.StatusRequestEntityTooLarge, tropGrand(g.FichierCap).Error(), "session.fichier_refuse"
	case errors.Is(err, errQuotaDepot), errors.Is(err, errDisque):
		code, msg, event = http.StatusInsufficientStorage, err.Error(), "session.fichier_refuse"
	case errors.Is(err, context.Canceled):
		msg = "transfert annulé"
	default:
		slog.Warn("transfert", "machine", v.p.mName, "err", err)
	}
	if quoi != "" {
		quoi += " : "
	}
	g.noter(v, event, quoi+msg)
	reply(w, code, map[string]string{"error": msg})
}

// fichierOuvrir ouvre l'explorateur sur la session en cours de cette personne vers cette cible.
func (g *Gateway) fichierOuvrir(w http.ResponseWriter, r *http.Request) {
	s, err := g.session(r)
	if err != nil {
		g.fail(w, err)
		return
	}
	if s == nil {
		reply(w, 401, map[string]string{"error": "session"})
		return
	}
	var in struct{ Grant, Machine int64 }
	if !body(w, r, &in) {
		return
	}
	var v *vivante
	g.ftMu.Lock()
	for _, x := range g.vivantes {
		if x.p.sess.Hash == s.Hash && x.p.grant.ID == in.Grant && x.p.machine == in.Machine && (v == nil || x.id > v.id) {
			v = x
		}
	}
	g.ftMu.Unlock()
	if v == nil {
		reply(w, 409, map[string]string{"error": "ouvrez d'abord la session vers cette cible"})
		return
	}
	droit := access.FileSend
	if !v.p.grant.Features.Has(droit) {
		droit = access.FileRecv
	}
	if err := g.permis(r.Context(), v, droit); err != nil {
		g.refuser(w, v, "ouverture de l'explorateur", err)
		return
	}
	g.fermerSeances(v)
	d, conn, err := g.connecterDistant(v)
	if err != nil {
		g.refuser(w, v, "ouverture de l'explorateur", err)
		return
	}
	n := &seance{v: v, jeton: auth.Token(), d: d, conn: conn, tour: make(chan struct{}, 1)}
	n.ctx, n.cancel = context.WithCancel(v.ctx)
	if err := g.noter(v, "session.fichiers_ouverts", "dossier autorisé "+d.Racine()); err != nil {
		d.Fermer()
		g.fail(w, err)
		return
	}
	g.ftMu.Lock()
	if g.seances == nil {
		g.seances = map[string]*seance{}
	}
	g.seances[n.jeton] = n
	g.ftMu.Unlock()
	context.AfterFunc(n.ctx, func() {
		g.ftMu.Lock()
		delete(g.seances, n.jeton)
		g.ftMu.Unlock()
		// Laisser l'opération en cours, déjà interrompue par le contexte, effacer son fichier partiel.
		select {
		case n.tour <- struct{}{}:
		case <-time.After(2 * time.Second):
		}
		d.Fermer()
	})
	reply(w, 200, map[string]any{"s": n.jeton, "racine": d.Racine(), "plafond": g.FichierCap,
		"envoi": v.p.grant.Features.Has(access.FileSend), "reception": v.p.grant.Features.Has(access.FileRecv)})
}

func (g *Gateway) fermerSeances(v *vivante) {
	g.ftMu.Lock()
	defer g.ftMu.Unlock()
	for _, s := range g.seances {
		if s.v == v {
			s.cancel()
		}
	}
}

// connecterDistant ouvre la connexion de transfert, avec le compte relu au coffre et les contrôles d'une
// session : réseaux du compte et clé d'hôte.
func (g *Gateway) connecterDistant(v *vivante) (distant, net.Conn, error) {
	p := *v.p
	p.secret = nil
	defer func() { clear(p.secret) }()
	var dossier string
	if err := g.DB.QueryRowContext(v.ctx, `SELECT dossier FROM machines WHERE id=?`, p.machine).Scan(&dossier); err != nil {
		return nil, nil, err
	}
	dossier, err := chemin.Dossier(p.kind, dossier)
	if err != nil {
		return nil, nil, rfb.Refused{Msg: "dossier autorisé invalide sur la fiche de la cible : " + err.Error()}
	}
	if p.mode != "none" || p.kind == chemin.SSH {
		acc := p.compteCible()
		var box []byte
		if err := g.DB.QueryRowContext(v.ctx, `SELECT username,networks,secret_enc FROM accounts WHERE id=?`, acc).
			Scan(&p.user, &p.networks, &box); err != nil {
			return nil, nil, rfb.Refused{Msg: "aucun compte cible pour cette cible"}
		}
		if p.secret, err = g.Vault.Open(vault.AccountContext(acc, p.user, p.networks), box); err != nil {
			return nil, nil, err
		}
	} else if err := g.reseauxSansCompte(v.ctx, &p); err != nil {
		return nil, nil, err
	}
	if p.kind == chemin.SSH {
		return g.connecterSFTP(v, &p, dossier)
	}
	return g.connecterUltra(v, &p, dossier)
}

// seanceDe retrouve l'explorateur d'une requête et relit les droits. En cas de refus, la réponse est écrite.
func (g *Gateway) seanceDe(w http.ResponseWriter, r *http.Request, jeton string, droits ...access.Features) *seance {
	s, err := g.session(r)
	if err != nil {
		g.fail(w, err)
		return nil
	}
	if s == nil {
		reply(w, 401, map[string]string{"error": "session"})
		return nil
	}
	g.ftMu.Lock()
	n := g.seances[jeton]
	g.ftMu.Unlock()
	if n == nil || n.v.p.sess.Hash != s.Hash || n.ctx.Err() != nil {
		reply(w, errFermee.code, map[string]string{"error": errFermee.msg})
		return nil
	}
	for _, d := range droits {
		if err = g.permis(r.Context(), n.v, d); err == nil {
			return n
		}
	}
	g.refuser(w, n.v, "", err)
	return nil
}

// faire exécute une opération sur la cible, seule, et ferme l'explorateur si la connexion n'en sort pas saine.
func (s *seance) faire(ctx context.Context, op func() error) error {
	if err := s.prendre(ctx); err != nil {
		return err
	}
	err := op()
	s.rendre()
	if err != nil && s.d.Casse(err) {
		s.cancel()
	}
	return err
}

func (g *Gateway) fichierListe(w http.ResponseWriter, r *http.Request) {
	var in struct{ S, Chemin string }
	if !body(w, r, &in) {
		return
	}
	s := g.seanceDe(w, r, in.S, access.FileSend, access.FileRecv)
	if s == nil {
		return
	}
	l, err := chemin.Relatif(s.v.p.kind, in.Chemin)
	if err != nil {
		g.refuser(w, s.v, "lecture d'un dossier", refusTransfert{http.StatusForbidden, "chemin refusé : " + err.Error()})
		return
	}
	var es []entree
	if err := s.faire(r.Context(), func() (err error) { es, err = s.d.Lister(l); return }); err != nil {
		g.refuser(w, s.v, "lecture du dossier « "+s.nom(l)+" »", err)
		return
	}
	if es == nil {
		es = []entree{}
	}
	reply(w, 200, map[string]any{"entrees": es})
}

// nom rend le chemin complet sur la cible, pour le journal.
func (s *seance) nom(l []string) string {
	return abreger(chemin.Joindre(s.v.p.kind, s.d.Racine(), l...))
}

func (g *Gateway) fichierDossier(w http.ResponseWriter, r *http.Request) {
	var in struct{ S, Chemin string }
	if !body(w, r, &in) {
		return
	}
	s := g.seanceDe(w, r, in.S, access.FileSend)
	if s == nil {
		return
	}
	l, err := chemin.Relatif(s.v.p.kind, in.Chemin)
	if err == nil && len(l) == 0 {
		err = errors.New("nom de fichier vide")
	}
	if err != nil {
		g.refuser(w, s.v, "création d'un dossier", refusTransfert{http.StatusForbidden, "chemin refusé : " + err.Error()})
		return
	}
	var cree bool
	if err := s.faire(r.Context(), func() (err error) { cree, err = s.d.Creer(l); return }); err != nil {
		g.refuser(w, s.v, "création du dossier « "+s.nom(l)+" »", err)
		return
	}
	if cree {
		if err := g.noter(s.v, "session.fichier_dossier", "dossier créé « "+s.nom(l)+" »"); err != nil {
			g.fail(w, err)
			return
		}
	}
	reply(w, 200, map[string]bool{"cree": cree})
}

// fichierEnvoi reçoit un fichier du navigateur dans le dépôt, puis le pousse vers la cible. Un fichier déjà
// présent n'est remplacé que si la personne l'a demandé (ecraser=1).
func (g *Gateway) fichierEnvoi(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	s := g.seanceDe(w, r, q.Get("s"), access.FileSend)
	if s == nil {
		return
	}
	l, err := chemin.Relatif(s.v.p.kind, q.Get("dossier"))
	nom := q.Get("nom")
	if err == nil {
		_, err = chemin.NomCible(s.v.p.kind, nom)
	}
	if err != nil {
		g.refuser(w, s.v, "envoi", refusTransfert{http.StatusForbidden, "chemin refusé : " + err.Error()})
		return
	}
	l = append(l, nom)
	quoi, ecraser := "envoi de « "+s.nom(l)+" »", q.Get("ecraser") == "1"
	st, err := g.depot.recevoir(r.ContentLength, s.suivi(r.Context(), r.Body))
	if err != nil {
		g.refuser(w, s.v, quoi, err)
		return
	}
	defer g.depot.supprimer(st)
	f, err := os.Open(st.chemin)
	if err != nil {
		g.refuser(w, s.v, quoi, err)
		return
	}
	defer f.Close()
	quoi += fmt.Sprintf(" (%d o, SHA-256 %s)", st.taille, st.sha)
	// Les droits ont pu changer pendant un long dépôt : ils sont relus juste avant d'écrire sur la cible.
	if err := g.permis(r.Context(), s.v, access.FileSend); err != nil {
		g.refuser(w, s.v, quoi, err)
		return
	}
	if err := s.faire(r.Context(), func() error { return s.d.Envoyer(r.Context(), l, st.taille, f, ecraser) }); err != nil {
		g.refuser(w, s.v, quoi, err)
		return
	}
	if ecraser {
		quoi += ", remplacement autorisé par la personne"
	}
	if err := g.noter(s.v, "session.fichier", quoi); err != nil {
		g.fail(w, err)
		return
	}
	reply(w, 200, map[string]any{"taille": st.taille, "sha": st.sha})
}

// suivi compte la lecture comme une activité, et l'arrête avec la requête ou la session.
func (s *seance) suivi(ctx context.Context, r io.Reader) io.Reader { return &lecteurSuivi{s, ctx, r} }

type lecteurSuivi struct {
	s   *seance
	ctx context.Context
	r   io.Reader
}

func (l *lecteurSuivi) Read(b []byte) (int, error) {
	if err := l.ctx.Err(); err != nil {
		return 0, err
	}
	if l.s.ctx.Err() != nil {
		return 0, errFermee
	}
	l.s.v.activite()
	return l.r.Read(b)
}

// ecrivainSuivi en fait autant à l'écriture, et refuse de dépasser reste octets.
type ecrivainSuivi struct {
	s     *seance
	ctx   context.Context
	w     io.Writer
	reste int64
}

func (e *ecrivainSuivi) Write(b []byte) (int, error) {
	if err := e.ctx.Err(); err != nil {
		return 0, err
	}
	if e.s.ctx.Err() != nil {
		return 0, errFermee
	}
	if int64(len(b)) > e.reste {
		return 0, errFichierTropGrand
	}
	e.s.v.activite()
	n, err := e.w.Write(b)
	e.reste -= int64(n)
	return n, err
}

// fichierReception tire un fichier de la cible dans le dépôt, puis le rend au navigateur en pièce jointe. Un
// dossier est rendu en une archive ZIP (dossier=1).
func (g *Gateway) fichierReception(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	s := g.seanceDe(w, r, q.Get("s"), access.FileRecv)
	if s == nil {
		return
	}
	l, err := chemin.Relatif(s.v.p.kind, q.Get("chemin"))
	if err == nil && len(l) == 0 {
		err = errors.New("nom de fichier vide")
	}
	if err != nil {
		g.refuser(w, s.v, "réception", refusTransfert{http.StatusForbidden, "chemin refusé : " + err.Error()})
		return
	}
	nom, quoi := l[len(l)-1], "réception de « "+s.nom(l)+" »"
	var st *fichierStocke
	if q.Get("dossier") == "1" {
		nom += ".zip"
		st, err = g.archiver(r.Context(), s, l)
	} else {
		st, err = g.depot.ecrire(g.FichierCap, func(dst io.Writer) (int64, error) {
			var n int64
			err := s.faire(r.Context(), func() (err error) {
				n, err = s.d.Recevoir(r.Context(), l, &ecrivainSuivi{s, r.Context(), dst, g.FichierCap}, g.FichierCap)
				return
			})
			return n, err
		})
	}
	if err != nil {
		g.refuser(w, s.v, quoi, err)
		return
	}
	defer g.depot.supprimer(st)
	quoi += fmt.Sprintf(" (%d o, SHA-256 %s)", st.taille, st.sha)
	f, err := os.Open(st.chemin)
	if err != nil {
		g.refuser(w, s.v, quoi, err)
		return
	}
	defer f.Close()
	// Journal d'abord : un fichier qui sort de la cible sans trace ne part pas.
	if err := g.noter(s.v, "session.fichier", quoi); err != nil {
		g.fail(w, err)
		return
	}
	h := w.Header()
	h.Set("Content-Type", "application/octet-stream")
	h.Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": nom}))
	h.Set("Content-Length", fmt.Sprint(st.taille))
	h.Set("X-Fichier-Sha256", st.sha)
	if _, err := io.Copy(w, s.suivi(r.Context(), f)); err != nil {
		g.noter(s.v, "session.fichier_echec", quoi+" : interrompue vers le navigateur")
	}
}

// archiver réunit un dossier de la cible en une archive ZIP dans le dépôt. Chaque fichier garde ses propres
// contrôle de droit, plafond et ligne au journal. Un raccourci n'est jamais suivi. Ce qui n'a pas pu être lu
// est nommé dans l'archive : elle ne doit pas passer pour complète.
func (g *Gateway) archiver(ctx context.Context, s *seance, racine []string) (*fichierStocke, error) {
	ctx, cancel := context.WithTimeout(ctx, dossierTimeout)
	defer cancel()
	type element struct {
		l []string
		e entree
	}
	var tout []element
	var ecartes []string
	vues, total := 0, int64(64<<10)
	for file := [][]string{racine}; len(file) > 0; file = file[1:] {
		l := file[0]
		var es []entree
		if err := s.faire(ctx, func() (err error) { es, err = s.d.Lister(l); return }); err != nil {
			if len(l) == len(racine) || s.ctx.Err() != nil || ctx.Err() != nil {
				return nil, err
			}
			ecartes = append(ecartes, path.Join(l[len(racine)-1:]...)+"/ : "+err.Error())
			continue
		}
		for _, e := range es {
			sous := append(append(make([]string, 0, len(l)+1), l...), e.Nom)
			rel := path.Join(sous[len(racine)-1:]...)
			// Toutes les entrées comptent, même écartées : des dossiers pleins de raccourcis ne doivent pas
			// remplir la mémoire.
			if vues++; vues > maxEntrees {
				return nil, errTropEntrees
			}
			total += int64(3*len(rel) + 256)
			_, err := chemin.Relatif(s.v.p.kind, strings.Join(sous, "/"))
			switch {
			case len(tout) >= maxArchive:
				return nil, errTropEntrees
			case e.Bloque != "":
				ecartes = append(ecartes, rel+" : "+e.Bloque)
				continue
			case err != nil:
				ecartes = append(ecartes, rel+" : "+err.Error())
				continue
			case e.Dossier:
				file = append(file, sous)
			case e.Taille < 0 || e.Taille > g.FichierCap:
				ecartes = append(ecartes, rel+" : fichier trop grand")
				continue
			default:
				total += e.Taille
			}
			tout = append(tout, element{sous, e})
		}
	}
	return g.depot.ecrire(total, func(dst io.Writer) (int64, error) {
		sortie := &ecrivainSuivi{s, ctx, dst, total}
		z := zip.NewWriter(sortie)
		for _, x := range tout {
			rel := path.Join(x.l[len(racine)-1:]...)
			h := &zip.FileHeader{Name: rel, Method: zip.Store, Modified: time.Unix(x.e.Modifie, 0)}
			if x.e.Dossier {
				h.Name += "/"
				if _, err := z.CreateHeader(h); err != nil {
					return 0, err
				}
				continue
			}
			if err := g.permis(ctx, s.v, access.FileRecv); err != nil {
				return 0, err
			}
			e, err := z.CreateHeader(h)
			if err != nil {
				return 0, err
			}
			somme := sha256.New()
			var n int64
			err = s.faire(ctx, func() (err error) {
				n, err = s.d.Recevoir(ctx, x.l, &ecrivainSuivi{s, ctx, io.MultiWriter(e, somme), g.FichierCap}, g.FichierCap)
				return
			})
			var ref refusTransfert
			switch {
			case err == nil:
				if err := g.noter(s.v, "session.fichier", fmt.Sprintf("réception de « %s » (%d o, SHA-256 %s)", s.nom(x.l), n, hex.EncodeToString(somme.Sum(nil)))); err != nil {
					return 0, err
				}
			case errors.As(err, &ref) && s.ctx.Err() == nil:
				ecartes = append(ecartes, rel+" : "+ref.msg)
				g.noter(s.v, "session.fichier_echec", fmt.Sprintf("réception de « %s » : %s", s.nom(x.l), ref.msg))
			default:
				return 0, err
			}
		}
		if len(ecartes) > 0 {
			e, err := z.Create("_NON_RECUPERES.txt")
			if err != nil {
				return 0, err
			}
			texte := strings.Join(ecartes, "\r\n")
			if max := 48 << 10; len(texte) > max {
				texte = texte[:max] + "\r\n..."
			}
			if _, err := io.WriteString(e, "Non récupérés :\r\n"+texte+"\r\n"); err != nil {
				return 0, err
			}
		}
		if err := z.Close(); err != nil {
			return 0, err
		}
		return total - sortie.reste, nil
	})
}

func (g *Gateway) fichierFermer(w http.ResponseWriter, r *http.Request) {
	var in struct{ S string }
	if !body(w, r, &in) {
		return
	}
	s, err := g.session(r)
	if err != nil {
		g.fail(w, err)
		return
	}
	g.ftMu.Lock()
	n := g.seances[in.S]
	g.ftMu.Unlock()
	if s != nil && n != nil && n.v.p.sess.Hash == s.Hash {
		n.cancel()
	}
	reply(w, 200, map[string]bool{"ok": true})
}
