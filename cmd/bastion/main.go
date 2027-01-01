// Commande bastion : un seul binaire, un rôle par service systemd.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/vigilium-project/vigilium/internal/audit"
	"github.com/vigilium-project/vigilium/internal/auth"
	"github.com/vigilium-project/vigilium/internal/db"
	"github.com/vigilium-project/vigilium/internal/gateway"
	"github.com/vigilium-project/vigilium/internal/sdnotify"
	"github.com/vigilium-project/vigilium/internal/vault"
)

// version et commit sont posés à la compilation d'une version publiée (outils/construire-archive.sh,
// option -ldflags -X). Une compilation ordinaire garde « dev » : elle ne doit pas passer pour une
// version publiée.
var (
	version = "dev"
	commit  = ""
)

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

// envMiB lit une taille en mébioctets dans une variable d'environnement et la rend en octets.
func envMiB(k string, defMiB uint64) uint64 {
	if v, err := strconv.ParseUint(os.Getenv(k), 10, 64); err == nil {
		return v << 20
	}
	return defMiB << 20
}

// capFichier est le plafond d'un fichier transféré, en octets (BASTION_FT_CAP, en Mio). Le défaut
// est 100 Mio : une valeur de 0 coupe le transfert, et une valeur déjà posée est respectée.
func capFichier() int64 {
	return int64(envMiB("BASTION_FT_CAP", 100)) //#nosec G115 -- plafond en Mio pose par l exploitant via variable d environnement
}

// envInt lit un entier dans une variable d'environnement.
func envInt(k string, def int) int {
	if v, err := strconv.Atoi(os.Getenv(k)); err == nil {
		return v
	}
	return def
}

// envBool lit un drapeau dans une variable d'environnement : « 1 » ou « true » (casse ignorée)
// active, tout le reste (y compris l'absence) laisse désactivé.
func envBool(k string) bool {
	v := os.Getenv(k)
	return v == "1" || strings.EqualFold(v, "true")
}

func main() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, nil)))
	cmd := ""
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var err error
	switch cmd {
	case "gateway":
		protegerMemoire()
		err = runGateway(ctx)
	case "genkey":
		fmt.Println(vault.NewKey())
	case "version":
		fmt.Println(version) // une seule ligne, sans décor : lue par deploy/scripts/mettre-a-jour.sh
	case "backup":
		err = backup(ctx, os.Args[2:])
	case "audit-verify":
		err = verify(ctx)
	case "vault-verify":
		err = coffreVerify(ctx, os.Args[2:], os.Stdin, os.Stdout)
	case "portal":
		protegerMemoire()
		err = runPortal(ctx)
	case "user-add", "user-reset", "user-unlock", "user-disable", "user-enable", "full-admin-grant", "full-admin-revoke":
		err = console(ctx, cmd, os.Args[2:])
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		slog.Error("arrêt", "err", err)
		os.Exit(1)
	}
}

const usage = `usage :
  bastion gateway | portal            services, lancés par systemd
  bastion genkey                      nouvelle clé de coffre
  bastion version                     version du binaire
  bastion backup FICHIER              copie cohérente de la base (sans sqlite3)
  bastion audit-verify                contrôle du journal
  bastion vault-verify FICHIER CLE    contrôle que la clé du coffre ouvre cette sauvegarde
  bastion user-add LOGIN "NOM"        crée un compte, sans aucun droit
  bastion user-reset LOGIN            nouveau mot de passe provisoire, TOTP à refaire
  bastion user-unlock LOGIN           efface les blocages après trop d'essais
  bastion user-disable | user-enable LOGIN
  bastion full-admin-grant | full-admin-revoke LOGIN
`

func dataDir() string { return env("BASTION_DATA", "/var/lib/bastion") }

// backup copie la base vers un fichier neuf. Elle sert à la mise à jour et à la sauvegarde
// régulière ; elle ne touche ni à la clé du coffre ni aux enregistrements.
func backup(ctx context.Context, args []string) error {
	if len(args) != 1 || args[0] == "" {
		return errors.New("usage : bastion backup FICHIER_DESTINATION")
	}
	if err := db.Backup(ctx, filepath.Join(dataDir(), "bastion.db"), args[0]); err != nil {
		return err
	}
	fmt.Printf("sauvegarde écrite : %s\n", args[0])
	return nil
}

func verify(ctx context.Context) error {
	d, err := db.Open(filepath.Join(dataDir(), "bastion.db"))
	if err != nil {
		return err
	}
	defer d.Close()
	n, err := audit.Verify(ctx, d)
	if err != nil {
		return err
	}
	fmt.Printf("journal intact : %d lignes\n", n)
	return nil
}

func runGateway(ctx context.Context) error {
	v, err := vault.Load(env("BASTION_KEY_FILE", filepath.Join(os.Getenv("CREDENTIALS_DIRECTORY"), "vault-key")))
	if err != nil {
		return err
	}
	d, err := db.Open(filepath.Join(dataDir(), "bastion.db"))
	if err != nil {
		return err
	}
	defer d.Close()
	// Après un arrêt brutal, aucune session ne peut encore être ouverte.
	if _, err := d.ExecContext(ctx, `UPDATE vnc_sessions SET ended=?,end_reason='arrêt du service' WHERE ended IS NULL`, time.Now().Unix()); err != nil {
		return err
	}
	rec := env("BASTION_RECORDINGS", filepath.Join(dataDir(), "recordings"))
	if err := os.MkdirAll(rec, 0o700); err != nil {
		return err
	}
	g := &gateway.Gateway{DB: d, Vault: v, RecDir: rec, Poll: 3 * time.Second,
		MinFree: envMiB("BASTION_REC_MIN_FREE", 512), WarnFree: envMiB("BASTION_REC_WARN_FREE", 2048),
		KeepDays:      envInt("BASTION_REC_KEEP_DAYS", 30),
		AllowLoopback: os.Getenv("BASTION_DEV_LOOPBACK") == "1",
		// Rotation du mot de passe d'un compte cible SSH : désactivée par défaut. Le verrou est tenu
		// côté passerelle (le portail n'en fait que l'affichage).
		Rotation: envBool("BASTION_ROTATION"),
		// Plafonds des consoles web ; 0 garde la valeur par défaut (internal/gateway/web_limites.go).
		LimitesWeb: gateway.LimitesWeb{
			ParPersonne: envInt("BASTION_WEB_CONSOLES_PAR_PERSONNE", 0),
			Consoles:    envInt("BASTION_WEB_CONSOLES", 0),
			Requetes:    envInt("BASTION_WEB_REQUETES_PAR_CONSOLE", 0),
			Continues:   envInt("BASTION_WEB_CONTINUES_PAR_CONSOLE", 0),
			Total:       envInt("BASTION_WEB_REQUETES", 0),
			Reponse:     time.Duration(envInt("BASTION_WEB_DELAI_REPONSE", 0)) * time.Second,
		}}
	if g.AllowLoopback {
		slog.Warn("mode essai : cibles locales autorisées, à ne jamais activer sur un serveur réel")
	}
	if g.Rotation {
		slog.Info("rotation du mot de passe des comptes cibles SSH activée (TOTP et motif exigés, droit « comptes »)")
	}
	// Plage réseau globale pour l'anti-SSRF des accès web SANS compte cible (l'utilisateur
	// s'authentifie lui-même sur la console de l'équipement). Vide = aucun accès web sans
	// compte. À limiter au vrai réseau d'administration, jamais 0.0.0.0/0.
	g.ReseauxGlobal = env("BASTION_RESEAUX", "")
	for _, s := range strings.FieldsFunc(g.ReseauxGlobal, func(r rune) bool { return r == ',' || r == ' ' }) {
		if n, err := netip.ParsePrefix(s); err == nil && n.Bits() == 0 {
			slog.Warn("BASTION_RESEAUX contient une plage /0 : anti-SSRF web sans compte quasi illimité, à éviter", "plage", s)
		}
	}
	if err := g.PreparerReperes(ctx); err != nil {
		return err
	}
	// Transfert de fichiers (modèle courtier) : plafond par défaut de 100 Mio (voir capFichier). 0 coupe
	// le transfert ; le droit FileSend/FileRecv reste requis par autorisation.
	g.FichierDir = env("BASTION_FT_DIR", filepath.Join(dataDir(), "transfert"))
	g.FichierCap = capFichier()
	g.FichierQuota = int64(envMiB("BASTION_FT_QUOTA", 2048)) //#nosec G115 -- quota en Mio pose par l exploitant via variable d environnement
	if err := g.PreparerFichiers(); err != nil {
		return err
	}
	// Mise à jour depuis le web : désactivée par défaut. La passerelle vérifie la personne et écrit une
	// demande ; elle n'installe rien et ne contacte pas GitHub (voir internal/gateway/maj.go).
	g.Version = version
	g.MajWeb = envBool("BASTION_MAJ_WEB")
	g.MajDisponible = env("BASTION_MAJ_DISPONIBLE", "/var/lib/vigilium-maj/depot/disponible.json")
	g.MajDemande = env("BASTION_MAJ_DEMANDE", "/run/bastion-maj/demande.json")
	g.MajResultat = env("BASTION_MAJ_RESULTAT", "/var/lib/vigilium-maj/resultat.json")
	if g.MajWeb {
		slog.Info("mise à jour depuis le web activée (administrateur complet et TOTP exigés)")
	}
	sock := env("BASTION_SOCKET", "/run/bastion/gateway.sock")
	if err := os.Remove(sock); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	l, err := net.Listen("unix", sock)
	if err != nil {
		return err
	}
	if err := os.Chmod(sock, 0o660); err != nil {
		return err
	}
	srv := &http.Server{Handler: g.Handler(), ReadHeaderTimeout: 5 * time.Second, MaxHeaderBytes: 16 << 10,
		BaseContext: func(net.Listener) context.Context { return ctx }}
	go func() {
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				c, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				srv.Shutdown(c)
				return
			case <-t.C:
				auth.Purge(ctx, d)
			}
		}
	}()
	go sdnotify.Watchdog(ctx)
	go g.SurveillerDisque(ctx)
	go g.SurveillerWeb(ctx)
	go g.SurveillerJournal(ctx)
	go g.PurgerEnregistrements(ctx)
	go g.SurveillerSyslog(ctx)
	// Amorçage des sceaux de droits : sceller l'existant à froid, clé du coffre en main, avant de
	// servir, pour ne verrouiller aucun accès légitime au premier démarrage après cette version.
	if err := g.AmorcerDroits(ctx); err != nil {
		slog.Error("amorçage des sceaux de droits", "err", err)
	}
	slog.Info("passerelle prête", "socket", sock, "version", version, "commit", commit)
	sdnotify.Ready()
	if err := srv.Serve(l); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	g.Wait(10 * time.Second)
	return nil
}
