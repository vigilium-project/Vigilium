package gateway

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/vigilium-project/vigilium/internal/access"
	"github.com/vigilium-project/vigilium/internal/audit"
)

// Mise à jour depuis le web : le bastion DEMANDE seulement. Trois fichiers relient les acteurs.
//
//	disponible.json  écrit par le service de téléchargement (compte sans droit) : version contrôlée ;
//	demande.json     écrit par la passerelle : le numéro de la version à installer, rien d'autre ;
//	resultat.json    écrit par le service d'installation (root) : avancement et issue.
//
// L'installation reste le travail de deploy/scripts/mettre-a-jour.sh, qui vérifie lui-même la
// signature. Une passerelle compromise ne pourrait donc demander qu'une version signée plus récente.

// VersionDisponible décrit la version prête à installer.
type VersionDisponible struct {
	Version  string `json:"version"`
	Publiee  int64  `json:"publiee"`
	Controle int64  `json:"controle"` // dernier contrôle du dépôt
}

// EtatMaj décrit la dernière installation demandée : en_cours, reussie, refusee (rien n'a changé),
// annulee (version précédente remise) ou manuel (intervention requise sur le serveur).
type EtatMaj struct {
	Version   string `json:"version"`
	Etat      string `json:"etat"`
	Message   string `json:"message"`
	Demandeur string `json:"demandeur"`
	Debut     int64  `json:"debut"`
	Fin       int64  `json:"fin"`
}

const (
	// majPerimee : au-delà, une installation « en cours » a été interrompue (coupure de courant). Plus
	// long que TimeoutStartSec de bastion-version-installer.service.
	majPerimee = time.Hour
	// demandePerimee : le service d'installation prend une demande en quelques secondes.
	demandePerimee = 2 * time.Minute
)

// versionRe est la forme publiée d'une version : la même que MOTIF_VERSION dans lib-maj.sh.
var versionRe = regexp.MustCompile(`^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-(alpha|beta|rc)\.(0|[1-9][0-9]*))?$`)

// LireVersionDisponible rend nil si le fichier est absent, illisible ou sans version valable.
func LireVersionDisponible(chemin string) *VersionDisponible {
	var v VersionDisponible
	if !lireJSON(chemin, &v) || !versionRe.MatchString(v.Version) {
		return nil
	}
	return &v
}

// LireEtatMaj rend nil si le fichier est absent ou illisible.
func LireEtatMaj(chemin string) *EtatMaj {
	var e EtatMaj
	if !lireJSON(chemin, &e) {
		return nil
	}
	return &e
}

// EnCours est faux pour une installation interrompue, qui sinon bloquerait toute demande.
func (e *EtatMaj) EnCours(maintenant time.Time) bool {
	return e != nil && e.Etat == "en_cours" && maintenant.Sub(time.Unix(e.Debut, 0)) < majPerimee
}

func lireJSON(chemin string, v any) bool {
	if fi, err := os.Stat(chemin); err != nil || !fi.Mode().IsRegular() {
		return false
	}
	f, err := os.Open(chemin)
	if err != nil {
		return false
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 64<<10))
	return err == nil && json.Unmarshal(b, v) == nil
}

// majDemander enregistre la demande d'installer la version disponible. Tout est décidé ICI : fonction
// activée, administrateur complet, version affichée toujours disponible, aucune installation en
// cours, facteur frais (TOTP ou code e-mail si l'administrateur l'autorise). La passerelle n'installe
// rien et ne contacte pas GitHub.
func (g *Gateway) majDemander(w http.ResponseWriter, r *http.Request) {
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
	if !g.MajWeb {
		reply(w, 403, map[string]string{"error": "mise à jour depuis le web désactivée"})
		return
	}
	lvl, err := access.Level(ctx, g.DB, s.UserID, access.Full)
	if err != nil {
		g.fail(w, err)
		return
	}
	if lvl < access.View {
		reply(w, 403, map[string]string{"error": "accès refusé"})
		return
	}
	var in struct{ Version, Code, Facteur string }
	if !body(w, r, &in) {
		return
	}

	g.majMu.Lock() // deux demandes simultanées : la seconde voit la première
	defer g.majMu.Unlock()
	// Le numéro vient du dépôt. Celui du portail dit seulement ce que la personne a lu et accepté.
	dispo := LireVersionDisponible(g.MajDisponible)
	switch {
	case dispo == nil:
		reply(w, 409, map[string]string{"error": "aucune version disponible à installer"})
		return
	case dispo.Version == g.Version:
		reply(w, 409, map[string]string{"error": "cette version est déjà installée"})
		return
	case dispo.Version != in.Version:
		reply(w, 409, map[string]string{"error": "la version disponible a changé : relisez la page avant de confirmer"})
		return
	}
	if LireEtatMaj(g.MajResultat).EnCours(time.Now()) {
		reply(w, 409, map[string]string{"error": "une mise à jour est déjà en cours"})
		return
	}
	if fi, err := os.Lstat(g.MajDemande); err == nil {
		msg := "une mise à jour vient d'être demandée"
		if time.Since(fi.ModTime()) > demandePerimee {
			msg = "la demande précédente n'a pas été prise en charge : vérifiez bastion-version-installer.path sur le serveur"
		}
		reply(w, 409, map[string]string{"error": msg})
		return
	} else if !errors.Is(err, os.ErrNotExist) {
		g.fail(w, err)
		return
	}
	// Action sensible : facteur frais selon le compte (TOTP ou code e-mail si l'administrateur l'autorise).
	if !g.facteurFrais(w, r, s.UserID, in.Code, in.Facteur) {
		return
	}
	// Au journal AVANT la demande : aucune installation ne part sans trace.
	if err := audit.Log(ctx, g.DB, s.Name, clientIP(r), "maj.demande", dispo.Version); err != nil {
		g.fail(w, err)
		return
	}
	if err := g.ecrireDemande(dispo.Version, s.Name); err != nil {
		audit.Log(ctx, g.DB, s.Name, clientIP(r), "maj.demande.annulee", dispo.Version)
		g.fail(w, err)
		return
	}
	reply(w, 200, map[string]any{"ok": true, "version": dispo.Version})
}

// ecrireDemande écrit la demande d'un seul coup (fichier temporaire puis renommage) : le service
// d'installation ne lit jamais un fichier à moitié écrit.
func (g *Gateway) ecrireDemande(version, demandeur string) error {
	b, err := json.Marshal(map[string]any{"version": version, "demandeur": demandeur, "date": time.Now().Unix()})
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(g.MajDemande), ".demande-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name()) // sans effet après le renommage
	_, err = f.Write(append(b, '\n'))
	if err = errors.Join(err, f.Chmod(0o640), f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), g.MajDemande)
}
