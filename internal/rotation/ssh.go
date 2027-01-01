// Pousseur SSH : changer le mot de passe d'un compte de service sur une cible SSH, et vérifier le
// résultat. Il RÉUTILISE la vérification de clé d'hôte du paquet internal/ssh (ssh.VerifierCle,
// ssh.Store), jamais ssh.InsecureIgnoreHostKey, et durcit le transport comme internal/ssh.upstream
// (aucun canal n'est accepté du serveur : NewClient sans gestionnaire de canal).
//
// Pourquoi ne pas utiliser directement internal/ssh.Connecter ? Son Client n'expose qu'un relais de
// terminal (pty + shell, octets dans les deux sens) : il ne sait pas exécuter UNE commande et en
// lire le CODE DE SORTIE. Or vérifier le succès d'un changement de mot de passe exige précisément
// ce code de sortie (session.Run), pas l'analyse fragile d'un flux de pty. On ouvre donc ici une
// session « exec » dédiée, en gardant la brique de sécurité critique (l'épinglage de clé d'hôte).
package rotation

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"
	"unicode"

	gossh "golang.org/x/crypto/ssh"

	bssh "github.com/vigilium-project/vigilium/internal/ssh"
)

// Connecteur fournit une connexion TCP DÉJÀ établie et validée (anti-SSRF) vers la cible. Le
// paquet rotation ne résout et ne compose JAMAIS d'adresse : l'appelant (la passerelle) ouvre la
// connexion avec son propre dialPort/InNetworks, exactement comme pour internal/ssh.Connecter.
//
// Une rotation a besoin de PLUSIEURS connexions successives (appliquer, puis vérifier, puis
// éventuel retour arrière) : chaque poignée de main SSH consomme sa connexion. On reçoit donc une
// fabrique de connexions, et non une connexion unique ; toute la logique anti-SSRF reste chez
// l'appelant, qui décide, à chaque appel, s'il fournit encore une connexion.
type Connecteur func(ctx context.Context) (net.Conn, error)

// CommandeChangement décrit COMMENT changer le mot de passe sur la cible. Elle dépend de l'OS
// cible : d'où son caractère paramétrable. Le secret n'apparaît JAMAIS sur la ligne de commande
// (visible dans la liste des processus de la cible) : il est fourni sur l'entrée standard.
type CommandeChangement struct {
	// Ligne est la commande exécutée sur la cible (ex. « chpasswd », « passwd --stdin » précédé du
	// nom d'utilisateur selon l'OS). Elle ne contient jamais de secret.
	Ligne string
	// Entree construit ce qui est écrit sur l'entrée standard de la commande à partir du nom
	// d'utilisateur et du nouveau secret (ex. « user:nouveau\n » pour chpasswd). Obligatoire.
	Entree func(user string, nouveau Secret) []byte
}

// Chpasswd est la CommandeChangement classique sous Linux : « chpasswd » lit « user:motdepasse »
// sur son entrée standard. Il demande les droits de root. Un autre compte passe donc par
// « sudo -n », qui échoue au lieu de demander un mot de passe : c'est à l'administrateur de la cible
// d'accorder cette commande.
func Chpasswd(user string) CommandeChangement {
	ligne := "chpasswd"
	if user != "root" {
		ligne = "sudo -n chpasswd"
	}
	return CommandeChangement{
		Ligne: ligne,
		Entree: func(user string, nouveau Secret) []byte {
			b := make([]byte, 0, len(user)+1+len(nouveau)+1)
			b = append(b, user...)
			b = append(b, ':')
			b = append(b, nouveau...)
			b = append(b, '\n')
			return b
		},
	}
}

// ErrIssueInconnue signale que la commande a pu partir vers la cible sans que son code de sortie soit
// revenu (coupure, délai dépassé). Le changement a peut-être eu lieu, ou aura lieu juste après :
// l'appelant ne doit pas oublier le nouveau secret.
var ErrIssueInconnue = errors.New("issue du changement inconnue")

// OptionsSSH configure un PousseurSSH. L'appelant renseigne la cible, la fabrique de connexions
// validées, la méthode d'épinglage de clé d'hôte et la commande de changement.
type OptionsSSH struct {
	Connecteur Connecteur // fabrique de connexions validées (anti-SSRF) ; obligatoire
	Adresse    string     // étiquette « host:port » pour la poignée de main (jamais re-résolue)
	Nom        string     // nom de la cible (journal)
	MachineID  int64      // identité de la cible pour l'épinglage de clé d'hôte
	Anciens    bool       // accepter aussi les algorithmes SHA-1 : réglage de l'équipement
	Store      bssh.Store // magasin de clés d'hôte connues (réutilise l'épinglage existant)
	User       string     // compte de service dont on change le secret
	Commande   CommandeChangement
	Audit      func(event, detail string) // journalisation best-effort (peut être nil)
	Delai      time.Duration              // délai de poignée de main (0 => ssh.DelaiHandshake)
}

// PousseurSSH applique et vérifie un secret sur une cible SSH.
type PousseurSSH struct{ o OptionsSSH }

// NouveauPousseurSSH valide les options et construit le pousseur.
func NouveauPousseurSSH(o OptionsSSH) (*PousseurSSH, error) {
	switch {
	case o.Connecteur == nil:
		return nil, errors.New("pousseur SSH : connecteur manquant")
	case o.Store == nil:
		return nil, errors.New("pousseur SSH : magasin de clés d'hôte manquant")
	case o.User == "":
		return nil, errors.New("pousseur SSH : utilisateur cible manquant")
	case strings.ContainsFunc(o.User, func(r rune) bool { return r == ':' || unicode.IsControl(r) }):
		// chpasswd lit une ligne « user:secret » : ces caractères viseraient un autre compte.
		return nil, errors.New("pousseur SSH : identifiant cible avec « : » ou un caractère de contrôle")
	case o.Commande.Ligne == "" || o.Commande.Entree == nil:
		return nil, errors.New("pousseur SSH : commande de changement incomplète")
	}
	return &PousseurSSH{o: o}, nil
}

func (p *PousseurSSH) Protocole() string { return "ssh" }

// clientCfg construit la configuration SSH cliente durcie pour s'authentifier par mot de passe,
// avec l'épinglage de clé d'hôte du paquet internal/ssh. Jamais d'InsecureIgnoreHostKey.
func (p *PousseurSSH) clientCfg(ctx context.Context, secret Secret) *gossh.ClientConfig {
	cfg := &gossh.ClientConfig{
		User:            p.o.User,
		Auth:            []gossh.AuthMethod{gossh.Password(string(secret))},
		HostKeyCallback: bssh.VerifierCle(ctx, p.o.Store, p.o.MachineID, p.o.Nom, p.o.Audit),
		BannerCallback:  func(string) error { return nil }, // bannière ignorée
	}
	bssh.Regler(cfg, p.o.Anciens)
	return cfg
}

// ouvrir établit la connexion SSH (poignée de main + authentification) sur une connexion fraîche
// fournie par le connecteur, en vérifiant la clé d'hôte. Le client rendu possède la connexion :
// son Close ferme tout. En cas d'échec, rien n'est laissé ouvert.
func (p *PousseurSSH) ouvrir(ctx context.Context, secret Secret) (*gossh.Client, error) {
	conn, err := p.o.Connecteur(ctx)
	if err != nil {
		return nil, fmt.Errorf("connexion à %s : %w", p.o.Nom, err)
	}
	delai := p.o.Delai
	if delai <= 0 {
		delai = bssh.DelaiHandshake
	}
	// Borne la poignée de main : NewClientConn n'honore pas ClientConfig.Timeout.
	conn.SetDeadline(time.Now().Add(delai))
	c, chans, reqs, err := gossh.NewClientConn(conn, p.o.Adresse, p.clientCfg(ctx, secret))
	if err != nil {
		conn.Close()
		// L'erreur de x/crypto/ssh est générique (« unable to authenticate ») : pas de secret.
		return nil, fmt.Errorf("authentification SSH sur %s : %w", p.o.Nom, err)
	}
	conn.SetDeadline(time.Time{})
	// NewClient installe le multiplexage SANS gestionnaire de canal : tout canal ouvert par le
	// serveur est refusé d'office. On ne demande ni redirection, ni agent, ni X11.
	return gossh.NewClient(c, chans, reqs), nil
}

// Verifier teste qu'un secret permet de s'authentifier sur la cible : on ouvre la connexion SSH
// (poignée + authentification) puis on la referme aussitôt. Succès de l'authentification = secret
// valide. Aucune commande n'est exécutée, aucun shell n'est ouvert.
func (p *PousseurSSH) Verifier(ctx context.Context, secret Secret) error {
	cli, err := p.ouvrir(ctx, secret)
	if err != nil {
		return err
	}
	return cli.Close()
}

// Appliquer change le secret de la cible : connexion authentifiée avec l'ancien secret, puis une
// unique session « exec » qui lance la commande de changement en lui passant le nouveau secret sur
// l'entrée standard (jamais sur la ligne de commande). Le succès est confirmé par le CODE DE SORTIE
// de la commande (session.Run). Sans code de sortie, l'erreur enveloppe ErrIssueInconnue. Le tampon
// d'entrée est effacé après usage.
func (p *PousseurSSH) Appliquer(ctx context.Context, ancien, nouveau Secret) error {
	cli, err := p.ouvrir(ctx, ancien)
	if err != nil {
		return err
	}
	defer cli.Close()
	// Une cible muette bloquerait sans fin l'ouverture de session ou la commande : à l'échéance, la
	// fermeture de la connexion les débloque toutes les deux.
	defer context.AfterFunc(ctx, func() { cli.Close() })()

	sess, err := cli.NewSession()
	if err != nil {
		return fmt.Errorf("ouverture de session sur %s : %w", p.o.Nom, errors.Join(err, ctx.Err()))
	}
	defer sess.Close()

	entree := p.o.Commande.Entree(p.o.User, nouveau)
	sess.Stdin = bytes.NewReader(entree)
	var sortie bytes.Buffer
	lim := &limiteur{W: &sortie, reste: 4096}
	sess.Stdout, sess.Stderr = lim, lim

	// Run ne rend la main qu'une fois l'entrée lue ou la connexion fermée : le tampon peut alors être
	// effacé sans que personne ne le lise encore.
	err = sess.Run(p.o.Commande.Ligne)
	clear(entree)
	if err == nil {
		return nil
	}
	// Un code de sortie est une réponse de la cible. Tout le reste (coupure, délai, commande tuée)
	// laisse un doute sur ce qu'elle a fait.
	var code *gossh.ExitError
	if !errors.As(err, &code) || code.Signal() != "" {
		return fmt.Errorf("changement de secret sur %s : %w : %w", p.o.Nom, ErrIssueInconnue, errors.Join(err, ctx.Err()))
	}
	// Le message de la cible aide au dépannage ; il est borné, et le secret y est masqué si la cible
	// l'a répété.
	msg := bytes.TrimSpace(bytes.ReplaceAll(sortie.Bytes(), nouveau, []byte("[secret masqué]")))
	if len(msg) > 0 {
		return fmt.Errorf("changement de secret sur %s : %w (%s)", p.o.Nom, err, msg)
	}
	return fmt.Errorf("changement de secret sur %s : %w", p.o.Nom, err)
}

// limiteur borne ce qui est copié vers W (sortie de la cible), pour ne pas journaliser sans fin.
// Les deux sorties de la commande y écrivent en parallèle.
type limiteur struct {
	mu    sync.Mutex
	W     *bytes.Buffer
	reste int
}

func (l *limiteur) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.reste > 0 {
		n := min(l.reste, len(p))
		l.W.Write(p[:n])
		l.reste -= n
	}
	return len(p), nil // on « absorbe » le reste sans le garder
}
