// Ce fichier porte le client SSH sortant du bastion vers une cible. Le bastion TERMINE le SSH :
// il ouvre lui-même la connexion vers la cible, vérifie la clé d'hôte (VerifierCle, jamais
// ssh.InsecureIgnoreHostKey), et n'ouvre qu'UN canal session + pty-req + shell. Aucun autre
// canal ni fonctionnalité n'est activé : pas de SFTP, pas de redirection de ports (locale ou
// distante), pas de redirection d'agent, pas de X11. C'est le miroir du courtier VNC
// (internal/gateway/gateway.go) côté terminal (voir plan-ssh-cibles.md §3, §5).
package ssh

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	gossh "golang.org/x/crypto/ssh"
)

// DelaiHandshake borne la poignée de main SSH (après l'établissement TCP, fait par l'appelant).
// La session, une fois ouverte, n'a plus de délai de transport : l'inactivité et la durée max
// sont gérées en amont par la passerelle (watch), comme pour le VNC.
const DelaiHandshake = 15 * time.Second

// Tailles de terminal par défaut si l'appelant n'en fixe pas.
const (
	colonnesDefaut = 80
	lignesDefaut   = 24
)

// Config décrit une connexion SSH sortante vers une cible.
//
// Conn est une connexion TCP DÉJÀ établie et validée (anti-SSRF) par l'appelant : la passerelle
// résout le nom et se connecte à une IP autorisée pour le compte cible (gateway.dial/allowed),
// puis remet la connexion ici. Le paquet ssh ne résout donc JAMAIS de nom lui-même (pas de
// double résolution) ; Adresse n'est qu'une étiquette pour la poignée de main et les messages.
type Config struct {
	Conn      net.Conn // connexion TCP validée par l'appelant (anti-SSRF)
	Adresse   string   // étiquette « host:port » (jamais re-résolue)
	Nom       string   // nom de la machine cible (journal)
	MachineID int64    // identité de la cible pour l'épinglage de clé d'hôte
	Store     Store    // magasin de clés d'hôte connues

	User       string // compte cible
	MotDePasse string // méthode mot de passe (vide = non proposée)
	ClePrivee  []byte // méthode clé privée au format PEM (nil = non proposée)
	Passphrase []byte // passphrase de la clé privée (optionnelle)

	Anciens bool         // accepter aussi les algorithmes SHA-1 : réglage de l'équipement
	Echange func(string) // reçoit l'échange de clés obtenu (peut être nil)

	Audit            func(event, detail string) // journalisation best-effort (peut être nil)
	Colonnes, Lignes int                        // taille initiale du terminal (0 = défaut)
	Delai            time.Duration              // délai de la poignée de main (0 = DelaiHandshake)
}

// Client est une session SSH ouverte vers une cible, terminée côté bastion. Il n'expose que le
// relais du terminal : Entree (octets vers la cible), Sortie (octets de la cible) et la
// fermeture. Aucun autre canal n'est accessible.
type Client struct {
	// Entree écrit vers l'entrée standard de la cible (frappes relayées depuis le navigateur).
	Entree io.WriteCloser
	// Sortie lit la sortie du terminal de la cible (à relayer et à enregistrer).
	Sortie io.Reader

	client  *gossh.Client
	session *gossh.Session
	sortie  *io.PipeWriter
}

// Connecter ouvre la connexion SSH sur cfg.Conn, vérifie la clé d'hôte, s'authentifie, puis
// ouvre UN canal session avec pty-req et shell. En cas d'échec, cfg.Conn est fermée. En cas de
// succès, le Client possède la connexion : Fermer ferme tout.
func Connecter(ctx context.Context, cfg Config) (*Client, error) {
	client, err := connecter(ctx, cfg)
	if err != nil {
		return nil, err
	}
	c, err := ouvrirSession(client, cfg)
	if err != nil {
		client.Close()
		return nil, err
	}
	return c, nil
}

// connecter vérifie la clé d'hôte et s'authentifie, sans ouvrir de canal.
func connecter(ctx context.Context, cfg Config) (*gossh.Client, error) {
	auths, err := methodes(cfg)
	if err != nil {
		cfg.Conn.Close()
		return nil, err
	}

	clientCfg := &gossh.ClientConfig{
		User:            cfg.User,
		Auth:            auths,
		HostKeyCallback: VerifierCle(ctx, cfg.Store, cfg.MachineID, cfg.Nom, cfg.Audit),
		// La bannière éventuelle de la cible est ignorée (pas d'affichage, pas de parsing).
		BannerCallback: func(string) error { return nil },
	}
	Regler(clientCfg, cfg.Anciens)

	delai := cfg.Delai
	if delai <= 0 {
		delai = DelaiHandshake
	}
	// Borne la poignée de main : NewClientConn n'honore pas ClientConfig.Timeout.
	cfg.Conn.SetDeadline(time.Now().Add(delai))
	conn, chans, reqs, err := gossh.NewClientConn(cfg.Conn, cfg.Adresse, clientCfg)
	if err != nil {
		cfg.Conn.Close()
		return nil, fmt.Errorf("connexion SSH à %s : %w", cfg.Nom, err)
	}
	if cfg.Echange != nil {
		cfg.Echange(EchangeDe(conn))
	}
	// La session vit ensuite sans délai de transport (gérée par la passerelle en amont).
	cfg.Conn.SetDeadline(time.Time{})

	// NewClient installe le multiplexage SANS enregistrer le moindre gestionnaire de canal :
	// tout canal ouvert par le serveur (x11, forwarded-tcpip, auth-agent@openssh.com) est donc
	// refusé d'office, et toutes les requêtes globales sont ignorées. Le durcissement est
	// structurel : on ne demande jamais de redirection, d'agent ni de X11.
	return gossh.NewClient(conn, chans, reqs), nil
}

// methodes construit la liste des méthodes d'authentification à partir de la config. La clé
// privée est proposée avant le mot de passe. Au moins une méthode est exigée.
func methodes(cfg Config) ([]gossh.AuthMethod, error) {
	var auths []gossh.AuthMethod
	if len(cfg.ClePrivee) > 0 {
		var signer gossh.Signer
		var err error
		if len(cfg.Passphrase) > 0 {
			signer, err = gossh.ParsePrivateKeyWithPassphrase(cfg.ClePrivee, cfg.Passphrase)
		} else {
			signer, err = gossh.ParsePrivateKey(cfg.ClePrivee)
		}
		if err != nil {
			return nil, fmt.Errorf("clé privée illisible : %w", err)
		}
		auths = append(auths, gossh.PublicKeys(signer))
	}
	if cfg.MotDePasse != "" {
		auths = append(auths, gossh.Password(cfg.MotDePasse))
	}
	if len(auths) == 0 {
		return nil, errors.New("aucune méthode d'authentification SSH fournie")
	}
	return auths, nil
}

// ouvrirSession ouvre l'unique canal session, demande un pty puis le shell, et câble les tubes
// d'entrée/sortie du terminal. Aucun autre type de canal ni de requête n'est émis.
func ouvrirSession(client *gossh.Client, cfg Config) (*Client, error) {
	session, err := client.NewSession()
	if err != nil {
		return nil, fmt.Errorf("ouverture de la session SSH vers %s : %w", cfg.Nom, err)
	}

	cols, lignes := cfg.Colonnes, cfg.Lignes
	if cols <= 0 {
		cols = colonnesDefaut
	}
	if lignes <= 0 {
		lignes = lignesDefaut
	}
	modes := gossh.TerminalModes{
		gossh.ECHO:          1,
		gossh.TTY_OP_ISPEED: 14400,
		gossh.TTY_OP_OSPEED: 14400,
	}
	if err := session.RequestPty("xterm-256color", lignes, cols, modes); err != nil {
		session.Close()
		return nil, fmt.Errorf("pty-req vers %s : %w", cfg.Nom, err)
	}

	entree, err := session.StdinPipe()
	if err != nil {
		session.Close()
		return nil, fmt.Errorf("entrée de session vers %s : %w", cfg.Nom, err)
	}
	// Sortie et erreur fusionnées dans un seul flux terminal (comportement d'un pty), lisible par
	// la passerelle pour le relais et l'enregistrement.
	pr, pw := io.Pipe()
	session.Stdout = pw
	session.Stderr = pw

	if err := session.Shell(); err != nil {
		session.Close()
		pw.Close()
		return nil, fmt.Errorf("shell vers %s : %w", cfg.Nom, err)
	}
	// À la fin de la session (shell terminé ou canal fermé), on clôt le flux de sortie pour que
	// les lecteurs voient EOF.
	go func() {
		err := session.Wait()
		if err == nil {
			err = io.EOF
		}
		pw.CloseWithError(err)
	}()

	return &Client{Entree: entree, Sortie: pr, client: client, session: session, sortie: pw}, nil
}

// Redimensionner informe la cible de la nouvelle taille du terminal (évènement window-change
// relayé depuis le navigateur). Secondaire.
func (c *Client) Redimensionner(colonnes, lignes int) error {
	if colonnes <= 0 || lignes <= 0 {
		return fmt.Errorf("taille de terminal invalide : %d x %d", colonnes, lignes)
	}
	return c.session.WindowChange(lignes, colonnes)
}

// Fermer clôt la session et la connexion SSH (donc la connexion TCP sous-jacente), et débloque
// les lecteurs de Sortie.
func (c *Client) Fermer() error {
	if c.session != nil {
		c.session.Close()
	}
	if c.sortie != nil {
		c.sortie.Close()
	}
	return c.client.Close()
}
