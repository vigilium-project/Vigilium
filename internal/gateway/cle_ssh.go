package gateway

// Clé d'hôte SSH d'une cible : ce que l'on sait d'elle, et sa validation par une personne.
//
// Une clé est retenue à la première connexion et exigée ensuite : une clé DIFFÉRENTE est toujours refusée.
// Reste la première fois, où rien ne prouve que la bonne machine a répondu. Choix explicite du projet
// (v0.12.0) : une clé que personne n'a validée n'empêche pas de se connecter, mais elle se voit (page de
// connexion, terminal) et s'inscrit au journal à chaque ouverture, jusqu'à sa validation.
//
// La validation est scellée par la passerelle avec la clé : un portail compromis ne peut ni déclarer une
// clé validée, ni remplacer une clé validée par la sienne. Un sceau faux vaut refus.

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	gossh "golang.org/x/crypto/ssh"

	"github.com/vigilium-project/vigilium/internal/access"
	"github.com/vigilium-project/vigilium/internal/audit"
	"github.com/vigilium-project/vigilium/internal/rfb"
	"github.com/vigilium-project/vigilium/internal/ssh"
	"github.com/vigilium-project/vigilium/internal/vault"
)

var errCleAlteree = errors.New("validation de la clé d'hôte altérée dans la base")

// cleSSH est la clé retenue pour une cible ; vide si aucune ne l'est.
type cleSSH struct {
	cle, sceau []byte
	par        string
	le         int64
}

func (c cleSSH) validee() bool { return c.le != 0 }

func (c cleSSH) empreinte() string {
	k, err := gossh.ParsePublicKey(c.cle)
	if err != nil {
		return ""
	}
	return gossh.FingerprintSHA256(k)
}

// cleSSH lit la clé retenue et contrôle le sceau de sa validation.
func (g *Gateway) cleSSH(ctx context.Context, machine int64) (cleSSH, error) {
	c, connue, err := g.cleSSHRepere(ctx, machine)
	if err != nil || !c.validee() || connue {
		return c, err
	}
	g.repMu.Lock()
	defer g.repMu.Unlock()
	return c, g.noterCle(machine, c.repere(machine)) // validée avant que les repères n'existent
}

// repere est ce qui désigne cette validation, et aucune autre.
func (c cleSSH) repere(machine int64) string {
	return empreinteDe([]byte(vault.CleSSHContext(machine, c.cle, c.par, c.le)))
}

// cleSSHRepere lit la clé retenue, et refuse ce qui est plus ancien que la dernière validation constatée.
func (g *Gateway) cleSSHRepere(ctx context.Context, machine int64) (c cleSSH, connue bool, err error) {
	g.repMu.RLock()
	defer g.repMu.RUnlock()
	attendu := g.rep.Cles[machine]
	if c, err = g.cleSSHBase(ctx, machine); err == nil && attendu != "" && c.repere(machine) != attendu {
		err = errCleAlteree
	}
	return c, attendu != "", err
}

func (g *Gateway) cleSSHBase(ctx context.Context, machine int64) (cleSSH, error) {
	var c cleSSH
	err := g.DB.QueryRowContext(ctx, `SELECT key,valide_par,valide_le,sceau FROM ssh_host_keys WHERE machine_id=?`, machine).Scan(&c.cle, &c.par, &c.le, &c.sceau)
	if errors.Is(err, sql.ErrNoRows) {
		return cleSSH{}, nil
	}
	if err != nil {
		return c, err
	}
	if (c.le != 0 || c.par != "" || len(c.sceau) != 0) && !g.prouve(vault.CleSSHContext(machine, c.cle, c.par, c.le), c.sceau) {
		return c, errCleAlteree
	}
	return c, nil
}

// magasinCles est le magasin de clés des connexions SSH : celui de la base, sceau contrôlé.
type magasinCles struct{ g *Gateway }

func (m magasinCles) Known(ctx context.Context, machine int64) ([]byte, bool, error) {
	c, err := m.g.cleSSH(ctx, machine)
	return c.cle, len(c.cle) != 0, err
}

func (m magasinCles) Pin(ctx context.Context, machine int64, algo string, key []byte, fp string, now time.Time) error {
	return ssh.DBStore{DB: m.g.DB}.Pin(ctx, machine, algo, key, fp, now)
}

// texteCle rend le message à montrer quand une connexion est refusée à cause de la clé, vide sinon.
func texteCle(err error) string {
	switch {
	case errors.Is(err, ssh.ErrCleChangee):
		return "clé SSH différente de celle retenue pour cette cible : à comparer sur sa fiche"
	case errors.Is(err, errCleAlteree):
		return "clé SSH retenue altérée dans la base : à valider de nouveau sur la fiche de la cible"
	}
	return ""
}

// avertirCle inscrit au journal une connexion vers une cible dont la clé n'a jamais été validée, et rend
// l'avertissement à montrer. Vide si la clé est validée.
func (g *Gateway) avertirCle(ctx context.Context, machine int64, nom, acteur, ip string) (string, error) {
	c, err := g.cleSSH(ctx, machine)
	if err != nil || c.validee() {
		return "", err
	}
	if err := audit.Log(ctx, g.DB, acteur, ip, "ssh.cle_non_validee", fmt.Sprintf("%s : connexion avec une clé jamais validée (%s)", nom, c.empreinte())); err != nil {
		return "", err
	}
	return "Attention : personne n'a encore validé la clé SSH de cette cible. Rien ne prouve que c'est la bonne machine.\r\n" +
		"Empreinte présentée : " + c.empreinte() + "\r\n", nil
}

// cleSSHLire se connecte à la cible, sans présenter aucun identifiant, et rend la clé qu'elle présente à
// côté de celle qui est retenue. Droit d'édition des cibles.
func (g *Gateway) cleSSHLire(w http.ResponseWriter, r *http.Request) {
	in := cleDemande{}
	p, _, ok := g.cleDebut(w, r, &in)
	if !ok {
		return
	}
	presentee, ok := g.clePresentee(w, r, p)
	if !ok {
		return
	}
	c, err := g.cleSSH(r.Context(), p.machine)
	etat := "jamais"
	switch {
	case errors.Is(err, errCleAlteree):
		etat = "alteree"
	case err != nil:
		g.fail(w, err)
		return
	case len(c.cle) == 0:
		etat = "aucune"
	case c.validee():
		etat = "validee"
	}
	audit.Log(r.Context(), g.DB, p.sess.Name, clientIP(r), "cible.cle_ssh_inspectee", p.mName+" : "+gossh.FingerprintSHA256(presentee))
	reply(w, 200, map[string]any{"algo": presentee.Type(), "presentee": gossh.FingerprintSHA256(presentee),
		"retenue": c.empreinte(), "etat": etat, "identique": bytes.Equal(presentee.Marshal(), c.cle)})
}

// cleSSHValider retient et valide la clé que la cible présente À CET INSTANT, si c'est bien celle que la
// personne a comparée. Elle remplace la clé retenue s'il y en avait une autre. Motif et facteur frais.
func (g *Gateway) cleSSHValider(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	in := cleDemande{}
	p, uid, ok := g.cleDebut(w, r, &in)
	if !ok {
		return
	}
	motif := strings.TrimSpace(in.Motif)
	if motif == "" || len(motif) > maxMotif {
		refusAcces(w, "Indiquez un motif, 300 caractères au plus.")
		return
	}
	presentee, ok := g.clePresentee(w, r, p)
	if !ok {
		return
	}
	fp := gossh.FingerprintSHA256(presentee)
	if fp != in.Empreinte {
		refusAcces(w, "La cible présente maintenant une autre clé que celle que vous avez comparée. Rien n'est changé : inspectez de nouveau.")
		return
	}
	avant, err := g.cleSSH(ctx, p.machine)
	if err != nil && !errors.Is(err, errCleAlteree) {
		g.fail(w, err)
		return
	}
	if !g.facteurFrais(w, r, uid, in.Code, in.Facteur) {
		return
	}
	cle, le := presentee.Marshal(), time.Now().Unix()
	evenement, detail := "cible.cle_ssh_validee", p.mName+" : "+fp
	if len(avant.cle) != 0 && !bytes.Equal(avant.cle, cle) {
		evenement, detail = "cible.cle_ssh_remplacee", p.mName+" : "+avant.empreinte()+" -> "+fp
	}
	if err := audit.Log(ctx, g.DB, p.sess.Name, clientIP(r), evenement, detail+", motif : "+motif); err != nil {
		g.fail(w, err)
		return
	}
	g.repMu.Lock()
	defer g.repMu.Unlock()
	if _, err := g.DB.ExecContext(ctx, `INSERT INTO ssh_host_keys(machine_id,algo,key,fingerprint,first_seen,valide_par,valide_le,sceau) VALUES(?1,?2,?3,?4,?5,?6,?5,?7)
 ON CONFLICT(machine_id) DO UPDATE SET first_seen=CASE WHEN key=?3 THEN first_seen ELSE ?5 END,algo=?2,key=?3,fingerprint=?4,valide_par=?6,valide_le=?5,sceau=?7`,
		p.machine, presentee.Type(), cle, fp, le, p.sess.Name, g.sceller(vault.CleSSHContext(p.machine, cle, p.sess.Name, le))); err != nil {
		g.fail(w, err)
		return
	}
	if err := g.noterCle(p.machine, cleSSH{cle: cle, par: p.sess.Name, le: le}.repere(p.machine)); err != nil {
		g.fail(w, err)
		return
	}
	reply(w, 200, map[string]bool{"ok": true})
}

type cleDemande struct {
	Machine                         int64
	Empreinte, Motif, Code, Facteur string
}

// cleDebut contrôle la session et le droit, et lit la cible, son port et les réseaux de son compte.
func (g *Gateway) cleDebut(w http.ResponseWriter, r *http.Request, in *cleDemande) (*plan, int64, bool) {
	ctx := r.Context()
	s, err := g.session(r)
	if err != nil {
		g.fail(w, err)
		return nil, 0, false
	}
	niveau := 0
	if s != nil {
		if niveau, err = access.Level(ctx, g.DB, s.UserID, "targets"); err != nil {
			g.fail(w, err)
			return nil, 0, false
		}
	}
	if niveau < access.Edit {
		reply(w, 403, map[string]string{"error": "accès refusé"})
		return nil, 0, false
	}
	if !body(w, r, in) {
		return nil, 0, false
	}
	p := &plan{sess: s, machine: in.Machine}
	err = g.DB.QueryRowContext(ctx, `SELECT m.name,m.host,s.port,a.networks,m.ssh_anciens FROM machines m JOIN machine_ssh s ON s.machine_id=m.id JOIN accounts a ON a.id=m.account_id
 WHERE m.id=? AND m.kind='ssh'`, in.Machine).Scan(&p.mName, &p.host, &p.port, &p.networks, &p.anciens)
	if errors.Is(err, sql.ErrNoRows) {
		refusAcces(w, "Enregistrez d'abord les identifiants de cette cible SSH : ils donnent le réseau où elle peut être jointe.")
		return nil, 0, false
	}
	if err != nil {
		g.fail(w, err)
		return nil, 0, false
	}
	return p, s.UserID, true
}

// clePresentee lit la clé d'hôte de la cible, réseaux du compte exigés comme pour une session.
func (g *Gateway) clePresentee(w http.ResponseWriter, r *http.Request, p *plan) (gossh.PublicKey, bool) {
	up, err := g.dialPort(r.Context(), p, p.port, true)
	if err != nil {
		var refus rfb.Refused
		texte := "machine injoignable"
		if errors.As(err, &refus) {
			texte = refus.Msg
		}
		refusAcces(w, "Inspection impossible : "+texte+".")
		return nil, false
	}
	cle, err := ssh.LireCle(up, p.host, p.anciens)
	if err != nil {
		slog.Warn("inspection de clé SSH", "machine", p.mName, "err", err)
		texte := ssh.SansAccord(err)
		if texte == "" {
			texte = "la cible n'a pas présenté de clé SSH"
		}
		refusAcces(w, "Inspection impossible : "+texte+".")
		return nil, false
	}
	return cle, true
}
