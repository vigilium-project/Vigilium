package gateway

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strings"

	"github.com/vigilium-project/vigilium/internal/access"
	"github.com/vigilium-project/vigilium/internal/audit"
	"github.com/vigilium-project/vigilium/internal/vault"
)

// netsPour donne les réseaux autorisés du compte pour une nouvelle adresse. Une adresse IP sans champ
// explicite prend son propre /32 (ou /128) ; un nom DNS exige un réseau explicite. Une adresse de
// boucle locale ou non globale est refusée, toujours. Les réseaux trop larges (plus grand que /16 ou /48) aussi.
func netsPour(host, champ string) (string, error) {
	champ = strings.TrimSpace(champ)
	a, errIP := netip.ParseAddr(host)
	if errIP == nil && (a.IsLoopback() || a.IsUnspecified() || a.IsMulticast() || !a.IsGlobalUnicast()) {
		// Toujours refusée, avec ou sans réseau explicite (CLAUDE.md, règle 2).
		return "", errors.New("adresse refusée : boucle locale ou non globale")
	}
	if champ == "" {
		if errIP != nil {
			return "", errors.New("nom DNS : indiquez le réseau autorisé (ex. 10.0.10.0/24)")
		}
		return netip.PrefixFrom(a, a.BitLen()).Masked().String(), nil
	}
	var l []string
	for _, s := range strings.FieldsFunc(champ, func(r rune) bool { return strings.ContainsRune(", ;\t", r) }) {
		n, err := netip.ParsePrefix(s)
		if err != nil {
			return "", fmt.Errorf("réseau invalide : %s", s)
		}
		if (n.Addr().Is4() && n.Bits() < 16) || (n.Addr().Is6() && n.Bits() < 48) {
			return "", fmt.Errorf("réseau trop large : %s", s)
		}
		l = append(l, n.Masked().String())
	}
	if errIP == nil {
		ok := false
		for _, s := range l {
			if n, _ := netip.ParsePrefix(s); n.Contains(a) {
				ok = true
			}
		}
		if !ok {
			return "", errors.New("l'adresse n'appartient à aucun des réseaux indiqués")
		}
	}
	return strings.Join(l, " "), nil
}

// targetRehome change l'adresse d'une cible SSH ou VNC. Tout est revérifié ici, jamais par le portail :
// droits d'édition des cibles ET des comptes (le secret est re-scellé), motif, facteur frais (TOTP ou code e-mail, sans quoi aucun changement).
// La passerelle lit le secret du compte avec l'ANCIEN contexte (réseaux actuels), puis le re-scelle avec
// les NOUVEAUX réseaux : le secret ne peut ainsi partir que vers une adresse acceptée ici, après facteur
// frais. L'empreinte de clé d'hôte SSH est conservée : une autre machine à la nouvelle adresse sera
// refusée (ErrCleChangee), jamais acceptée en silence. Refus si une rotation est en attente ou si le
// compte est partagé avec une autre cible. Tout est écrit en une transaction, puis journalisé.
func (g *Gateway) targetRehome(w http.ResponseWriter, r *http.Request) {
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
	for _, perm := range []string{"targets", "accounts"} {
		lvl, err := access.Level(ctx, g.DB, s.UserID, perm)
		if err != nil {
			g.fail(w, err)
			return
		}
		if lvl != access.Edit {
			reply(w, 403, map[string]string{"error": "accès refusé"})
			return
		}
	}
	var in struct {
		Machine                 int64
		Host, Nets, Motif, Code string
		Facteur, Secret         string
	}
	if !body(w, r, &in) {
		return
	}
	in.Motif = strings.TrimSpace(in.Motif)
	if in.Motif == "" || len(in.Motif) > 600 {
		reply(w, 400, map[string]string{"error": "motif requis (150 caractères au plus)"})
		return
	}
	// Action sensible : facteur frais AVANT toute lecture ou écriture. Sans lui, rien ne change.
	if !g.facteurFrais(w, r, s.UserID, in.Code, in.Facteur) {
		return
	}
	host := strings.TrimSpace(in.Host)
	if host == "" || len(host) > 255 || strings.ContainsAny(host, " /\\\t\r\n") {
		reply(w, 400, map[string]string{"error": "adresse invalide"})
		return
	}

	var name, oldHost, kind string
	var acc int64
	if err := g.DB.QueryRowContext(ctx, `SELECT name,host,kind,coalesce(account_id,0) FROM machines WHERE id=?`, in.Machine).
		Scan(&name, &oldHost, &kind, &acc); err != nil {
		reply(w, 400, map[string]string{"error": "cible inconnue"})
		return
	}
	if kind != "ssh" && kind != "vnc" {
		reply(w, 400, map[string]string{"error": "seules les cibles SSH et VNC changent d'adresse ici"})
		return
	}
	if host == oldHost {
		reply(w, 400, map[string]string{"error": "adresse inchangée"})
		return
	}
	if acc == 0 {
		reply(w, 400, map[string]string{"error": "aucun compte relié : le réseau autorisé ne peut pas être changé ici"})
		return
	}
	nets, err := netsPour(host, in.Nets)
	if err != nil {
		reply(w, 400, map[string]string{"error": err.Error()})
		return
	}

	// Hors des réseaux actuels, le mot de passe enregistré ne suit pas : la personne le ressaisit. Un portail
	// compromis, qui relaierait un vrai code, ne peut donc pas faire envoyer le secret à une autre machine.
	// Il n'est pas comparé à l'ancien : la réponse dirait s'il est bon.
	var actuels string
	var secret bool
	if err := g.DB.QueryRowContext(ctx, `SELECT networks,secret_enc IS NOT NULL FROM accounts WHERE id=?`, acc).Scan(&actuels, &secret); err != nil {
		g.fail(w, err)
		return
	}
	if secret && in.Secret == "" && !reseauxInclus(nets, actuels) {
		reply(w, 400, map[string]string{"error": "la nouvelle adresse est hors des réseaux actuels du compte : ressaisissez le mot de passe de la cible"})
		return
	}
	if len(in.Secret) > 63 {
		reply(w, 400, map[string]string{"error": "mot de passe trop long : 63 octets au plus"})
		return
	}

	// Une seule modification du compte à la fois, comme la rotation et la saisie du secret.
	verrou := g.compteVerrou(acc)
	if !verrou.TryLock() {
		reply(w, 409, map[string]string{"error": "une rotation ou une saisie de secret est en cours pour ce compte"})
		return
	}
	defer verrou.Unlock()

	var accName, user, networks string
	var curBox, pendBox []byte
	var fiche int64
	if err := g.DB.QueryRowContext(ctx, `SELECT name,username,networks,secret_enc,secret_pending_enc,coffre_fiche FROM accounts WHERE id=?`, acc).
		Scan(&accName, &user, &networks, &curBox, &pendBox, &fiche); err != nil {
		reply(w, 400, map[string]string{"error": "compte relié introuvable"})
		return
	}
	if fiche != 0 {
		// Le lien vaut pour les réseaux actuels : le refaire est la ressaisie du secret.
		reply(w, 409, map[string]string{"error": "mot de passe tenu par TeamPass : retirez le lien avec la fiche, changez l'adresse, puis reliez de nouveau"})
		return
	}
	if pendBox != nil {
		reply(w, 409, map[string]string{"error": "une rotation de mot de passe est en attente pour ce compte : relancez-la avant de changer l'adresse"})
		return
	}
	// Compte partagé : changer ses réseaux toucherait les autres cibles qui s'en servent. Refus, comme la rotation.
	var autres int
	if err := g.DB.QueryRowContext(ctx, `SELECT
  (SELECT count(*) FROM machines WHERE account_id=? AND id<>?)
+ (SELECT count(*) FROM grants g JOIN mgroup_members mm ON mm.group_id=g.mgroup_id
     JOIN machines m ON m.id=mm.machine_id
     WHERE g.account_id=? AND m.account_id IS NULL AND m.id<>?)`, acc, in.Machine, acc, in.Machine).Scan(&autres); err != nil {
		g.fail(w, err)
		return
	}
	if autres > 0 {
		reply(w, 409, map[string]string{"error": "compte partagé par plusieurs cibles : changement d'adresse refusé"})
		return
	}

	// Re-scellement : le secret actuel est lu avec l'ancien contexte, puis scellé avec le nouveau.
	var newBox []byte
	etatSecret := "aucun secret enregistré"
	if curBox != nil {
		plain, err := g.Vault.Open(vault.AccountContext(acc, user, networks), curBox)
		if err != nil {
			g.fail(w, err)
			return
		}
		etatSecret = "re-scellé pour les nouveaux réseaux"
		if in.Secret != "" {
			plain, etatSecret = []byte(in.Secret), "mot de passe ressaisi"
		}
		newBox = g.Vault.Seal(vault.AccountContext(acc, user, nets), plain)
		clear(plain)
	}

	detail := fmt.Sprintf("%s : %s vers %s, réseaux %s, %s ; empreinte SSH conservée ; motif : %s", name, oldHost, host, nets, etatSecret, in.Motif)
	// Trace de la demande AVANT la transaction : le journal écrit via la base, la transaction tient
	// le verrou d'écriture. Une demande sans issue est ensuite marquée en échec.
	if err := audit.Log(ctx, g.DB, s.Name, clientIP(r), "cible.adresse_demandee", detail); err != nil {
		g.fail(w, err)
		return
	}
	if err := g.changerAdresse(ctx, in.Machine, oldHost, host, acc, networks, nets, newBox); err != nil {
		audit.Log(ctx, g.DB, s.Name, clientIP(r), "cible.adresse_echec", detail+" : "+err.Error())
		var refus rehomeRefus
		if errors.As(err, &refus) {
			reply(w, 409, map[string]string{"error": refus.Error()})
			return
		}
		g.fail(w, err)
		return
	}
	audit.Log(ctx, g.DB, s.Name, clientIP(r), "cible.adresse_changee", detail)
	reply(w, 200, map[string]any{"host": host, "nets": nets})
}

// reseauxInclus dit si chaque réseau de la première liste tient dans un réseau de la seconde.
func reseauxInclus(nouveaux, actuels string) bool {
	for _, s := range strings.Fields(strings.ReplaceAll(nouveaux, ",", " ")) {
		n, err := netip.ParsePrefix(s)
		if err != nil || !slices.ContainsFunc(strings.Fields(strings.ReplaceAll(actuels, ",", " ")), func(t string) bool {
			a, err := netip.ParsePrefix(t)
			return err == nil && a.Bits() <= n.Bits() && a.Contains(n.Addr())
		}) {
			return false
		}
	}
	return true
}

// rehomeRefus signale une modification refusée par la base (concurrence), sans erreur interne.
type rehomeRefus string

func (r rehomeRefus) Error() string { return string(r) }

// changerAdresse écrit la nouvelle adresse et les nouveaux réseaux du compte en UNE transaction. Les
// conditions (lignes attendues, absence de rotation en attente) sont dans les écritures : une
// modification concurrente fait échouer l'ensemble.
func (g *Gateway) changerAdresse(ctx context.Context, machine int64, oldHost, host string, acc int64, networks, nets string, newBox []byte) error {
	tx, err := g.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `UPDATE machines SET host=? WHERE id=? AND host=?`, host, machine, oldHost)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return rehomeRefus("changement concurrent : réessayez")
	}
	res, err = tx.ExecContext(ctx, `UPDATE accounts SET networks=?, secret_enc=? WHERE id=? AND networks=? AND secret_pending_enc IS NULL AND coffre_fiche=0`,
		nets, newBox, acc, networks)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return rehomeRefus("changement concurrent : réessayez")
	}
	return tx.Commit()
}
