package gateway

// Plage des équipements : les adresses qu'une console web sans compte cible peut joindre (anti-SSRF).
// Elle se règle dans l'interface, mais seule la passerelle l'écrit : administrateur complet, facteur
// frais à chaque changement, ligne au journal. La valeur est scellée par le coffre. Le portail, qui
// partage la base sans avoir la clé, ne peut donc pas l'élargir : une valeur dont le sceau ne
// correspond pas est refusée, et toutes les consoles sans compte avec elle.
//
// Tant qu'elle n'a jamais été réglée (sceau NULL), BASTION_RESEAUX continue de valoir : une mise à jour
// ne change rien à un serveur en place. Une fois réglée, elle fait seule foi, même vide.

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/vigilium-project/vigilium/internal/access"
	"github.com/vigilium-project/vigilium/internal/audit"
	"github.com/vigilium-project/vigilium/internal/auth"
	"github.com/vigilium-project/vigilium/internal/vault"
)

const (
	maxPlages     = 32
	maxPlageTexte = 2000
	// Plages les plus larges acceptées : un /8 en IPv4 (10.0.0.0/8 entier), un /32 en IPv6 (la part
	// qu'un opérateur reçoit d'ordinaire, bien au-delà d'un site).
	minBitsIPv4 = 8
	minBitsIPv6 = 32
)

// plageEquipements rend la plage en vigueur, normalisée si elle vient de l'interface, et dit si elle en
// vient. RaisonPlageAlteree : la valeur en base n'a pas été écrite par la passerelle.
func (g *Gateway) plageEquipements(ctx context.Context) (reseaux string, interfaceWeb bool, err error) {
	reseaux, sceau, apprise, err := g.plageRepere(ctx)
	if err != nil {
		return "", true, err
	}
	if sceau != nil && !apprise {
		g.repMu.Lock()
		defer g.repMu.Unlock()
		if g.rep.Plage == "" { // réglée avant que les repères n'existent
			return reseaux, true, g.noterPlage(sceau)
		}
	}
	return reseaux, sceau != nil, nil
}

// plageRepere lit la plage, et refuse une valeur plus ancienne que la dernière constatée, même bien scellée.
func (g *Gateway) plageRepere(ctx context.Context) (reseaux string, sceau []byte, apprise bool, err error) {
	g.repMu.RLock()
	defer g.repMu.RUnlock()
	reseaux, sceau, err = g.plageBase(ctx)
	if err == nil && g.rep.Plage != "" && empreinteDe(sceau) != g.rep.Plage {
		return "", nil, true, RaisonPlageAlteree
	}
	return reseaux, sceau, g.rep.Plage != "", err
}

func (g *Gateway) plageBase(ctx context.Context) (reseaux string, sceau []byte, err error) {
	if err := g.DB.QueryRowContext(ctx, `SELECT reseaux,sceau FROM plage_equipements WHERE id=1`).Scan(&reseaux, &sceau); err != nil {
		return "", nil, err
	}
	if sceau == nil {
		if reseaux != "" {
			return "", nil, RaisonPlageAlteree
		}
		return strings.TrimSpace(g.ReseauxGlobal), nil, nil
	}
	if g.Vault == nil {
		return "", nil, RaisonPlageAlteree
	}
	clair, err := g.Vault.Open(vault.PlageContext(), sceau)
	if err != nil || string(clair) != reseaux {
		return "", nil, RaisonPlageAlteree
	}
	return reseaux, sceau, nil
}

// reseauxWeb pose sur le plan les réseaux opposables à une console web : la plage des équipements, et en plus
// ceux du compte cible quand il y en a un. Ceux du compte ne suffisent pas : aucun secret n'est ouvert pour
// une console, donc rien ne prouve que le portail ne les a pas élargis. Une plage vide est un refus. Seule
// exception, pour ne pas fermer les consoles d'un serveur en place : tant que la plage n'a jamais été réglée,
// ni dans l'interface ni par BASTION_RESEAUX, les réseaux du compte valent seuls.
func (g *Gateway) reseauxWeb(ctx context.Context, p *plan, compte int64) error {
	p.sansCompte, p.networks, p.plage = compte == 0, "", nil
	reseaux, interfaceWeb, err := g.plageEquipements(ctx)
	if err != nil {
		return err
	}
	if compte != 0 {
		if err := g.DB.QueryRowContext(ctx, `SELECT name,networks FROM accounts WHERE id=?`, compte).Scan(&p.account, &p.networks); err != nil {
			return err
		}
		if reseaux == "" && !interfaceWeb {
			return nil
		}
		p.plage = &reseaux
	}
	if reseaux == "" {
		return RaisonPlageVide
	}
	if compte == 0 {
		p.networks = reseaux
	}
	return nil
}

// reseauxSansCompte pose la plage des équipements sur une session VNC sans compte (poste sans mot de passe),
// dès qu'elle est réglée dans l'interface. Avant cela, seules les adresses toujours interdites le restent.
func (g *Gateway) reseauxSansCompte(ctx context.Context, p *plan) error {
	reseaux, interfaceWeb, err := g.plageEquipements(ctx)
	if err != nil || !interfaceWeb {
		return err
	}
	if reseaux == "" {
		return RaisonPlageVide
	}
	p.sansCompte, p.plage = true, &reseaux
	return nil
}

// lirePlage valide une saisie et la rend normalisée (« 192.168.1.0/24, 10.0.0.0/8 »). L'erreur est un
// message destiné à la personne. Une saisie vide est permise : elle ferme les consoles sans compte.
func (g *Gateway) lirePlage(saisie string) (string, error) {
	if len(saisie) > maxPlageTexte {
		return "", fmt.Errorf("saisie trop longue (%d caractères au plus)", maxPlageTexte)
	}
	mots := strings.FieldsFunc(saisie, func(r rune) bool { return r == ',' || r == ';' || r == ' ' || r == '\n' || r == '\r' || r == '\t' })
	if len(mots) > maxPlages {
		return "", fmt.Errorf("trop de plages (%d au plus)", maxPlages)
	}
	var l []string
	vues := map[string]bool{}
	for _, m := range mots {
		n, err := netip.ParsePrefix(m)
		if err != nil {
			a, e := netip.ParseAddr(m)
			if e != nil || a.Zone() != "" {
				return "", fmt.Errorf("« %.60s » n'est pas une plage valide, exemple : 192.168.1.0/24", m)
			}
			n = netip.PrefixFrom(a, a.BitLen())
		}
		n = n.Masked()
		a := n.Addr()
		min := minBitsIPv4
		if a.Is6() {
			min = minBitsIPv6
		}
		switch {
		case a.Is4In6():
			return "", fmt.Errorf("« %s » : écrire cette plage en IPv4", n)
		case n.Bits() < min:
			return "", fmt.Errorf("« %s » est trop large : /%d au plus large", n, min)
		case a.IsLoopback() && g.AllowLoopback:
		case !a.IsGlobalUnicast():
			return "", fmt.Errorf("« %s » n'est jamais joignable depuis le bastion (boucle locale, lien local ou adresse réservée)", n)
		}
		if s := n.String(); !vues[s] {
			vues[s] = true
			l = append(l, s)
		}
	}
	return strings.Join(l, ", "), nil
}

// administrateurComplet rend la session d'un administrateur complet. Sinon la réponse est déjà écrite.
func (g *Gateway) administrateurComplet(w http.ResponseWriter, r *http.Request) *auth.Session {
	s, err := g.session(r)
	lvl := 0
	if err == nil && s != nil {
		lvl, err = access.Level(r.Context(), g.DB, s.UserID, access.Full)
	}
	if err != nil {
		g.fail(w, err)
		return nil
	}
	if lvl < access.Edit {
		reply(w, 403, map[string]string{"error": "accès refusé"})
		return nil
	}
	return s
}

// plageLire dit à un administrateur complet quelle plage est en vigueur et d'où elle vient. Le portail
// ne peut pas le savoir seul : il ne lit ni BASTION_RESEAUX, ni le sceau.
func (g *Gateway) plageLire(w http.ResponseWriter, r *http.Request) {
	if g.administrateurComplet(w, r) == nil {
		return
	}
	var in struct{}
	if !body(w, r, &in) {
		return
	}
	reseaux, interfaceWeb, err := g.plageEquipements(r.Context())
	if err != nil && err != RaisonPlageAlteree {
		g.fail(w, err)
		return
	}
	totale := false
	for _, s := range strings.Fields(strings.ReplaceAll(reseaux, ",", " ")) {
		if n, err := netip.ParsePrefix(s); err == nil && n.Bits() == 0 {
			totale = true
		}
	}
	reply(w, 200, map[string]any{"reseaux": reseaux, "interface": interfaceWeb, "alteree": err == RaisonPlageAlteree, "totale": totale})
}

// plageSave enregistre la plage des équipements. Décidé ICI : administrateur complet et facteur frais à
// chaque changement. Le journal porte l'ancienne et la nouvelle valeur ; il est écrit avant le
// changement, qui n'a pas lieu sans lui. Prise en compte immédiate : la plage est relue à chaque requête.
func (g *Gateway) plageSave(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	s := g.administrateurComplet(w, r)
	if s == nil {
		return
	}
	var in struct{ Reseaux, Code, Facteur string }
	if !body(w, r, &in) {
		return
	}
	// La saisie est contrôlée avant le facteur : une faute de frappe ne consomme pas de code.
	nouvelle, err := g.lirePlage(in.Reseaux)
	if err != nil {
		reply(w, 400, map[string]string{"error": err.Error()})
		return
	}
	if !g.facteurFrais(w, r, s.UserID, in.Code, in.Facteur) {
		return
	}
	g.plageMu.Lock()
	defer g.plageMu.Unlock()
	ancienne, interfaceWeb, err := g.plageEquipements(ctx)
	switch {
	case err == RaisonPlageAlteree:
		ancienne = "illisible (modifiée hors du bastion)"
	case err != nil:
		g.fail(w, err)
		return
	default:
		ancienne = plageDite(ancienne)
		if !interfaceWeb {
			ancienne += " (BASTION_RESEAUX)"
		}
	}
	if err := audit.Log(ctx, g.DB, s.Name, clientIP(r), "plage.modifiee", ancienne+" -> "+plageDite(nouvelle)); err != nil {
		g.fail(w, err)
		return
	}
	err = func() error {
		g.repMu.Lock()
		defer g.repMu.Unlock()
		sceau := g.Vault.Seal(vault.PlageContext(), []byte(nouvelle))
		res, err := g.DB.ExecContext(ctx, `UPDATE plage_equipements SET reseaux=?,sceau=?,maj=? WHERE id=1`, nouvelle, sceau, time.Now().Unix())
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return fmt.Errorf("plage des équipements : ligne absente")
		}
		return g.noterPlage(sceau)
	}()
	if err != nil {
		if e := audit.Log(ctx, g.DB, s.Name, clientIP(r), "plage.modifiee.annule", ""); e != nil {
			slog.Error("journal", "err", e)
		}
		g.fail(w, err)
		return
	}
	reply(w, 200, map[string]string{"reseaux": nouvelle})
}

func plageDite(s string) string {
	if s == "" {
		return "aucune"
	}
	return s
}
