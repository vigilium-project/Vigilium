package gateway

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/vigilium-project/vigilium/internal/access"
	"github.com/vigilium-project/vigilium/internal/audit"
	"github.com/vigilium-project/vigilium/internal/rotation"
	"github.com/vigilium-project/vigilium/internal/vault"
)

// delaiRotation borne tout ce qui se passe sur la cible. Il reste sous le délai du portail
// (rotationDelai dans internal/portal), pour que l'issue lui parvienne. C'est une variable pour les
// seuls tests.
var delaiRotation = 45 * time.Second

// accountRotate change le mot de passe d'un compte CIBLE SSH : il génère un secret fort, le scelle en
// attente (accounts.secret_pending_enc), le pose sur la cible par SSH, le vérifie par une nouvelle
// connexion, puis en fait le secret courant.
//
// Tous les contrôles sont faits ICI, jamais au portail seul : fonction activée (g.Rotation), droit
// « accounts » en édition, motif et code TOTP frais. Aucun secret n'apparaît dans un journal, une
// erreur ou un détail d'audit.
func (g *Gateway) accountRotate(w http.ResponseWriter, r *http.Request) {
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
	if !g.Rotation {
		reply(w, 403, map[string]string{"error": "rotation désactivée"})
		return
	}
	lvl, err := access.Level(ctx, g.DB, s.UserID, "accounts")
	if err != nil {
		g.fail(w, err)
		return
	}
	if lvl != access.Edit {
		reply(w, 403, map[string]string{"error": "accès refusé"})
		return
	}
	var in struct {
		Machine int64
		Code    string
		Motif   string
		Facteur string
	}
	if !body(w, r, &in) {
		return
	}
	motif := strings.TrimSpace(in.Motif)
	if motif == "" {
		reply(w, 400, map[string]string{"error": "motif requis"})
		return
	}
	// Action sensible : facteur frais selon le compte (TOTP ou code e-mail si l'administrateur l'autorise).
	if !g.facteurFrais(w, r, s.UserID, in.Code, in.Facteur) {
		return
	}

	// La cible, son port SSH, et le compte relié par le lien DIRECT machines.account_id.
	var name, host string
	var acc int64
	var anciens bool
	if err := g.DB.QueryRowContext(ctx, `SELECT name,host,coalesce(account_id,0),ssh_anciens FROM machines WHERE id=?`, in.Machine).Scan(&name, &host, &acc, &anciens); err != nil {
		reply(w, 400, map[string]string{"error": "cible inconnue"})
		return
	}
	var sshPort int
	if err := g.DB.QueryRowContext(ctx, `SELECT port FROM machine_ssh WHERE machine_id=?`, in.Machine).Scan(&sshPort); err != nil {
		reply(w, 400, map[string]string{"error": "accès SSH non configuré pour cette machine"})
		return
	}
	if acc == 0 {
		reply(w, 400, map[string]string{"error": "aucun compte cible pour cette cible"})
		return
	}

	// Clé d'hôte déjà épinglée EXIGÉE : pas de première confiance au moment d'envoyer un nouveau mot
	// de passe. L'administrateur ouvre d'abord une session SSH normale, qui épingle la clé.
	store := magasinCles{g}
	if _, connue, err := store.Known(ctx, in.Machine); errors.Is(err, errCleAlteree) {
		reply(w, 409, map[string]string{"error": texteCle(err)})
		return
	} else if err != nil {
		g.fail(w, err)
		return
	} else if !connue {
		reply(w, 409, map[string]string{"error": "clé d'hôte non épinglée : ouvrez d'abord une session SSH vers cette cible pour épingler sa clé"})
		return
	}

	// Une seule rotation à la fois par compte, et jamais pendant une saisie manuelle du secret. Tout
	// ce qui décrit le compte est lu SOUS ce verrou.
	verrou := g.compteVerrou(acc)
	if !verrou.TryLock() {
		reply(w, 409, map[string]string{"error": "une rotation est déjà en cours pour ce compte"})
		return
	}
	defer verrou.Unlock()

	// Le travail se détache de la requête : si le navigateur ou le portail abandonne, une rotation
	// commencée va quand même au bout. ctx sert à la base et au journal, dctx (borné) à la cible.
	// Une cible lente ne peut donc pas empêcher d'écrire l'issue.
	ctx = context.WithoutCancel(ctx)
	dctx, annuler := context.WithTimeout(ctx, delaiRotation)
	defer annuler()

	var accName, username, networks string
	var curBox, pendBox []byte
	var fiche int64
	if err := g.DB.QueryRowContext(ctx, `SELECT name,username,networks,secret_enc,secret_pending_enc,coffre_fiche FROM accounts WHERE id=?`, acc).Scan(&accName, &username, &networks, &curBox, &pendBox, &fiche); err != nil {
		reply(w, 400, map[string]string{"error": "aucun compte cible pour cette cible"})
		return
	}
	if fiche != 0 {
		reply(w, 409, map[string]string{"error": "mot de passe tenu par TeamPass : il se change dans TeamPass, le bastion n'y écrit jamais"})
		return
	}
	if strings.TrimSpace(username) == "" {
		reply(w, 400, map[string]string{"error": "le compte cible n'a pas d'identifiant"})
		return
	}

	// Compte partagé : tourner casserait les autres usages.
	autres, err := g.autresCibles(ctx, acc, in.Machine)
	if err != nil {
		g.fail(w, err)
		return
	}
	if autres > 0 {
		reply(w, 409, map[string]string{"error": "compte partagé par plusieurs cibles : rotation refusée (changez le mot de passe sur chaque cible séparément)"})
		return
	}

	// Anti-SSRF : chaque connexion passe par dialPort, bornée aux réseaux du compte.
	p := &plan{host: host, networks: networks, mName: name, machine: in.Machine}
	pousseur, err := rotation.NouveauPousseurSSH(rotation.OptionsSSH{
		Connecteur: func(c context.Context) (net.Conn, error) { return g.dialPort(c, p, sshPort, true) },
		Adresse:    fmt.Sprintf("%s:%d", host, sshPort),
		Nom:        name,
		MachineID:  in.Machine,
		Anciens:    anciens,
		Store:      store,
		User:       username,
		Commande:   rotation.Chpasswd(username),
		Audit:      func(ev, det string) { audit.Log(ctx, g.DB, s.Name, clientIP(r), ev, det) },
	})
	if err != nil {
		reply(w, 400, map[string]string{"error": err.Error()})
		return
	}

	if _, err := g.avertirCle(ctx, in.Machine, name, s.Name, clientIP(r)); err != nil {
		g.fail(w, err)
		return
	}

	// La DEMANDE et son motif sont au journal AVANT toute action sur la cible.
	if err := audit.Log(ctx, g.DB, s.Name, clientIP(r), "secret.rotation.demande", accName+" : "+motif); err != nil {
		g.fail(w, err)
		return
	}

	// On ne démarre jamais par-dessus l'attente d'une rotation interrompue : on cherche d'abord lequel
	// des deux secrets ouvre la cible.
	ctxSec := vault.AccountContext(acc, username, networks)
	actif := rotation.Secret(ouvrirOuNil(g.Vault, ctxSec, curBox))
	defer actif.Effacer()
	if pendBox != nil {
		attente := rotation.Secret(ouvrirOuNil(g.Vault, ctxSec, pendBox))
		defer attente.Effacer()
		switch {
		case len(attente) > 0 && pousseur.Verifier(dctx, attente) == nil:
			// La rotation interrompue avait abouti sur la cible.
			if err := g.promouvoir(ctx, acc, username, networks, attente); err != nil {
				g.fail(w, err)
				return
			}
			actif = attente
		case len(actif) > 0 && pousseur.Verifier(dctx, actif) == nil:
			// Elle n'avait rien changé : l'attente ne sert plus, la suivante la remplace.
		default:
			if err := audit.Log(ctx, g.DB, s.Name, clientIP(r), "secret.rotation.echec", accName+" : attente non résolue"); err != nil {
				g.fail(w, err)
				return
			}
			reply(w, 409, map[string]any{"ok": false, "error": "rotation en attente non résolue : ni l'ancien mot de passe ni celui en attente n'ouvrent la cible. Vérifiez qu'elle est joignable, puis relancez, ou changez le mot de passe sur la cible et saisissez-le ici"})
			return
		}
	}
	if len(actif) == 0 {
		reply(w, 409, map[string]string{"error": "aucun secret courant lisible pour ce compte"})
		return
	}

	// Le nouveau secret est SCELLÉ EN ATTENTE avant de toucher la cible : un arrêt en pleine rotation
	// ne perd pas l'accès.
	nouveau, err := rotation.GenererSecret(rotation.OptionsSecret{})
	if err != nil {
		g.fail(w, err)
		return
	}
	defer nouveau.Effacer()
	if err := g.ecrireCompte(ctx, `UPDATE accounts SET secret_pending_enc=? WHERE id=? AND username=? AND networks=?`, g.Vault.Seal(ctxSec, nouveau), acc, username, networks); err != nil {
		g.fail(w, err)
		return
	}

	res, err := rotation.Tourner(dctx, pousseur, rotation.Demande{Ancien: actif, Nouveau: nouveau, Motif: motif})
	if err != nil {
		g.fail(w, err)
		return
	}
	defer res.Effacer()

	evenement, detail := "secret.rotation", accName
	switch {
	case res.Etat.Reussi():
		err = g.promouvoir(ctx, acc, username, networks, res.SecretActif)
	case res.Etat.GarderNouveau():
		// L'attente reste au coffre : la rotation suivante tranchera.
		evenement, detail = "secret.rotation.echec", accName+" : "+res.Etat.String()+" (attente conservée)"
	default:
		evenement, detail = "secret.rotation.echec", accName+" : "+res.Etat.String()
		err = g.ecrireCompte(ctx, `UPDATE accounts SET secret_pending_enc=NULL WHERE id=? AND username=? AND networks=?`, acc, username, networks)
	}
	if err != nil {
		g.fail(w, err)
		return
	}
	if err := audit.Log(ctx, g.DB, s.Name, clientIP(r), evenement, detail); err != nil {
		g.fail(w, err)
		return
	}
	reply(w, 200, map[string]any{"ok": res.Etat.Reussi(), "etat": res.Etat.String(), "raison": res.Raison})
}

// compteVerrou rend le mutex propre à un compte, pour sérialiser rotation et saisie manuelle du
// secret sur le MÊME compte. Les mutex sont gardés dans une petite table protégée par rotMu.
func (g *Gateway) compteVerrou(id int64) *sync.Mutex {
	g.rotMu.Lock()
	defer g.rotMu.Unlock()
	if g.rotVerr == nil {
		g.rotVerr = map[int64]*sync.Mutex{}
	}
	m := g.rotVerr[id]
	if m == nil {
		m = &sync.Mutex{}
		g.rotVerr[id] = m
	}
	return m
}

// promouvoir fait de secret le secret courant du compte et vide l'attente. Le scellement dépend de
// l'identifiant et des réseaux : s'ils ont changé entre-temps, rien n'est écrit. Un mot de passe tenu par le
// bastion remplace le lien avec une fiche TeamPass.
func (g *Gateway) promouvoir(ctx context.Context, acc int64, user, nets string, secret []byte) error {
	return g.ecrireCompte(ctx, `UPDATE accounts SET secret_enc=?, secret_pending_enc=NULL, coffre_fiche=0, coffre_sceau=NULL WHERE id=? AND username=? AND networks=?`,
		g.Vault.Seal(vault.AccountContext(acc, user, nets), secret), acc, user, nets)
}

// autresCibles compte les équipements, autres que celui-ci, qui se servent d'un compte : (a) une autre machine
// le référence directement, ou (b) une autorisation portant ce compte couvre une autre machine sans compte, qui
// l'utilise par le repli compteCible. Une autorisation qui a gardé son compte après la migration 12 ne compte
// pas à elle seule : seule la desserte réelle d'une autre cible compte.
func (g *Gateway) autresCibles(ctx context.Context, acc, machine int64) (n int, err error) {
	err = g.DB.QueryRowContext(ctx, `SELECT
  (SELECT count(*) FROM machines WHERE account_id=? AND id<>?)
+ (SELECT count(*) FROM grants g JOIN mgroup_members mm ON mm.group_id=g.mgroup_id
     JOIN machines m ON m.id=mm.machine_id
     WHERE g.account_id=? AND m.account_id IS NULL AND m.id<>?)`, acc, machine, acc, machine).Scan(&n)
	return n, err
}

// ecrireCompte exécute une mise à jour qui doit toucher UN compte exactement.
func (g *Gateway) ecrireCompte(ctx context.Context, q string, args ...any) error {
	r, err := g.DB.ExecContext(ctx, q, args...)
	if err != nil {
		return err
	}
	if n, _ := r.RowsAffected(); n != 1 {
		return fmt.Errorf("secret de compte : %d ligne(s) touchée(s) au lieu de 1 (compte modifié entre-temps)", n)
	}
	return nil
}

// ouvrirOuNil ouvre une boîte du coffre et rend nil si elle est vide ou illisible (contexte changé) :
// l'appelant traite « illisible » comme « absent ».
func ouvrirOuNil(v *vault.Vault, contexte string, box []byte) []byte {
	if len(box) == 0 {
		return nil
	}
	b, err := v.Open(contexte, box)
	if err != nil {
		return nil
	}
	return b
}
