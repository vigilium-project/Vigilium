package rotation

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	gossh "golang.org/x/crypto/ssh"

	bssh "github.com/vigilium-project/vigilium/internal/ssh"
)

// --- Magasin de clés d'hôte en mémoire (implémente bssh.Store) ----------------------------

type memStore struct {
	mu sync.Mutex
	m  map[int64][]byte
}

func nouveauMemStore() *memStore { return &memStore{m: map[int64][]byte{}} }

func (s *memStore) Known(_ context.Context, id int64) ([]byte, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k, ok := s.m[id]
	return k, ok, nil
}

func (s *memStore) Pin(_ context.Context, id int64, _ string, key []byte, _ string, _ time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.m[id]; ok {
		return bssh.ErrDejaEpinglee
	}
	s.m[id] = key
	return nil
}

// --- Fausse cible SSH en mémoire ----------------------------------------------------------

// serveurSSH simule une cible SSH : clé d'hôte éphémère, authentification par mot de passe courant
// (mutable), une session « exec » qui lit « user:motdepasse » sur l'entrée standard et change le
// mot de passe courant, en renvoyant un code de sortie. echouer force un code de sortie non nul.
type serveurSSH struct {
	mu      sync.Mutex
	pass    string
	echouer bool
	muet    chan struct{} // non nil : la commande ne rend jamais la main avant sa fermeture
	canal   bool          // avec muet : ne répond même pas à l'ouverture de session
	cfg     *gossh.ServerConfig
	port    int
}

func (s *serveurSSH) motDePasse() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pass
}

func demarrerServeurSSH(t *testing.T, user, pass string) *serveurSSH {
	t.Helper()
	srv := &serveurSSH{pass: pass}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := gossh.NewSignerFromSigner(priv)
	if err != nil {
		t.Fatal(err)
	}
	srv.cfg = &gossh.ServerConfig{
		PasswordCallback: func(c gossh.ConnMetadata, p []byte) (*gossh.Permissions, error) {
			if c.User() == user && string(p) == srv.motDePasse() {
				return nil, nil
			}
			return nil, errors.New("identifiants refusés")
		},
	}
	srv.cfg.AddHostKey(signer)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	srv.port = l.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go srv.servir(c)
		}
	}()
	return srv
}

func (s *serveurSSH) servir(nConn net.Conn) {
	defer nConn.Close()
	conn, chans, reqs, err := gossh.NewServerConn(nConn, s.cfg)
	if err != nil {
		return
	}
	defer conn.Close()
	go gossh.DiscardRequests(reqs)
	for nc := range chans {
		if nc.ChannelType() != "session" {
			nc.Reject(gossh.UnknownChannelType, "seul le canal session est accepté")
			continue
		}
		if s.canal {
			<-s.muet
			return
		}
		ch, requests, err := nc.Accept()
		if err != nil {
			return
		}
		go s.servirSession(ch, requests)
	}
}

func (s *serveurSSH) servirSession(ch gossh.Channel, requests <-chan *gossh.Request) {
	for req := range requests {
		if req.Type != "exec" {
			req.Reply(false, nil)
			continue
		}
		var charge struct{ Commande string }
		gossh.Unmarshal(req.Payload, &charge)
		req.Reply(true, nil)
		entree, _ := io.ReadAll(ch) // « user:motdepasse\n »
		if s.muet != nil {
			<-s.muet
			return
		}
		code := s.traiter(charge.Commande, entree)
		ch.SendRequest("exit-status", false, gossh.Marshal(struct{ Code uint32 }{code}))
		ch.Close()
		return
	}
}

// traiter applique la commande de changement et renvoie un code de sortie (0 = succès).
func (s *serveurSSH) traiter(commande string, entree []byte) uint32 {
	if commande != "chpasswd" && commande != "sudo -n chpasswd" {
		return 127 // commande inconnue
	}
	if s.echouer {
		return 1 // échec simulé, sans rien changer
	}
	// entree = « user:motdepasse\n »
	ligne := strings.TrimRight(string(entree), "\n")
	i := strings.IndexByte(ligne, ':')
	if i < 0 {
		return 1
	}
	s.mu.Lock()
	s.pass = ligne[i+1:]
	s.mu.Unlock()
	return 0
}

// --- Aides de test ------------------------------------------------------------------------

func pousseurSSHTest(t *testing.T, srv *serveurSSH, store bssh.Store, user string, audit func(string, string)) *PousseurSSH {
	t.Helper()
	adr := net.JoinHostPort("127.0.0.1", itoa(srv.port))
	p, err := NouveauPousseurSSH(OptionsSSH{
		Connecteur: func(ctx context.Context) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", adr) // l'appelant (le test) fournit la connexion
		},
		Adresse:   adr,
		Nom:       "cible-test",
		MachineID: 1,
		Store:     store,
		User:      user,
		Commande:  Chpasswd(user),
		Audit:     audit,
		Delai:     5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [12]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

// --- Tests du pousseur SSH ----------------------------------------------------------------

func TestPousseurSSHAppliquerEtVerifier(t *testing.T) {
	srv := demarrerServeurSSH(t, "svc", "vieux")
	store := nouveauMemStore()
	p := pousseurSSHTest(t, srv, store, "svc", nil)
	ctx := context.Background()

	// Avant : l'ancien vaut, le nouveau non.
	if err := p.Verifier(ctx, Secret("vieux")); err != nil {
		t.Fatalf("l'ancien secret devrait être valide : %v", err)
	}
	if err := p.Verifier(ctx, Secret("neuf")); err == nil {
		t.Fatal("le nouveau secret ne devrait pas encore être valide")
	}

	// Appliquer le changement.
	if err := p.Appliquer(ctx, Secret("vieux"), Secret("neuf")); err != nil {
		t.Fatalf("Appliquer : %v", err)
	}
	if got := srv.motDePasse(); got != "neuf" {
		t.Fatalf("mot de passe de la cible = %q, attendu « neuf »", got)
	}

	// Après : le nouveau vaut, l'ancien non.
	if err := p.Verifier(ctx, Secret("neuf")); err != nil {
		t.Fatalf("le nouveau secret devrait être valide : %v", err)
	}
	if err := p.Verifier(ctx, Secret("vieux")); err == nil {
		t.Fatal("l'ancien secret ne devrait plus être valide")
	}

	// La clé d'hôte a été épinglée à la première connexion (TOFU-then-pin réutilisé).
	if _, ok, _ := store.Known(ctx, 1); !ok {
		t.Fatal("la clé d'hôte n'a pas été épinglée")
	}
}

func TestPousseurSSHAppliquerEchec(t *testing.T) {
	srv := demarrerServeurSSH(t, "svc", "vieux")
	srv.echouer = true // chpasswd renvoie un code non nul
	p := pousseurSSHTest(t, srv, nouveauMemStore(), "svc", nil)

	err := p.Appliquer(context.Background(), Secret("vieux"), Secret("neuf"))
	if err == nil {
		t.Fatal("Appliquer devrait échouer quand la commande renvoie un code non nul")
	}
	if strings.Contains(err.Error(), "neuf") {
		t.Fatalf("l'erreur laisse fuir le secret : %q", err.Error())
	}
	if got := srv.motDePasse(); got != "vieux" {
		t.Fatalf("le mot de passe a changé malgré l'échec : %q", got)
	}
}

func TestPousseurSSHMauvaisAncien(t *testing.T) {
	srv := demarrerServeurSSH(t, "svc", "vieux")
	p := pousseurSSHTest(t, srv, nouveauMemStore(), "svc", nil)
	err := p.Appliquer(context.Background(), Secret("faux"), Secret("neuf"))
	if err == nil {
		t.Fatal("Appliquer devrait échouer avec un ancien secret erroné")
	}
	if got := srv.motDePasse(); got != "vieux" {
		t.Fatalf("le mot de passe a changé : %q", got)
	}
}

// TestPousseurSSHCleHoteChangee prouve que la vérification de clé d'hôte reste active (pas
// d'InsecureIgnoreHostKey) : une clé épinglée différente de celle de la cible refuse la connexion.
func TestPousseurSSHCleHoteChangee(t *testing.T) {
	srv := demarrerServeurSSH(t, "svc", "vieux")
	store := nouveauMemStore()
	// On épingle d'avance une clé bidon pour la machine 1.
	if err := store.Pin(context.Background(), 1, "ssh-ed25519", []byte("clé-qui-ne-correspond-pas"), "fp", time.Now()); err != nil {
		t.Fatal(err)
	}
	p := pousseurSSHTest(t, srv, store, "svc", nil)
	err := p.Verifier(context.Background(), Secret("vieux"))
	if err == nil {
		t.Fatal("la connexion aurait dû être refusée (clé d'hôte différente)")
	}
}

// TestTournerSSHSuccesSansFuite : rotation complète de bout en bout sur SSH, et aucun secret en
// clair dans le journal d'audit, l'erreur ou la raison du résultat.
func TestTournerSSHSuccesSansFuite(t *testing.T) {
	srv := demarrerServeurSSH(t, "svc", "vieux")
	var journal []string
	var mu sync.Mutex
	audit := func(ev, det string) {
		mu.Lock()
		journal = append(journal, ev+" "+det)
		mu.Unlock()
	}
	p := pousseurSSHTest(t, srv, nouveauMemStore(), "svc", audit)

	const neuf = "SECRET-NOUVEAU-xyz987"
	r, err := Tourner(context.Background(), p, Demande{Ancien: Secret("vieux"), Nouveau: Secret(neuf), Motif: "rotation planifiée"})
	if err != nil {
		t.Fatal(err)
	}
	if !r.Etat.Reussi() {
		t.Fatalf("état %v, attendu succès ; raison : %s", r.Etat, r.Raison)
	}
	if string(r.SecretActif) != neuf {
		t.Fatalf("secret actif inattendu")
	}
	if got := srv.motDePasse(); got != neuf {
		t.Fatalf("la cible n'a pas le nouveau secret : %q", got)
	}

	// Aucune fuite de secret.
	if strings.Contains(r.Raison, neuf) || strings.Contains(r.Raison, "vieux") {
		t.Fatalf("la raison laisse fuir un secret : %q", r.Raison)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, l := range journal {
		if strings.Contains(l, neuf) || strings.Contains(l, "vieux") {
			t.Fatalf("le journal laisse fuir un secret : %q", l)
		}
	}
}

// Une cible qui ne répond plus est abandonnée à l'échéance, que ce soit à l'ouverture de la session
// ou pendant la commande. Seul le second cas laisse un doute : la commande est partie.
func TestAppliquerCibleMuette(t *testing.T) {
	for _, c := range []struct {
		nom    string
		canal  bool
		incert bool
	}{{"session jamais ouverte", true, false}, {"commande sans fin", false, true}} {
		t.Run(c.nom, func(t *testing.T) {
			srv := demarrerServeurSSH(t, "svc", "ancien")
			srv.muet, srv.canal = make(chan struct{}), c.canal
			t.Cleanup(func() { close(srv.muet) })
			p := pousseurSSHTest(t, srv, nouveauMemStore(), "svc", nil)
			ctx, annuler := context.WithTimeout(context.Background(), 500*time.Millisecond)
			defer annuler()
			fin := make(chan error, 1)
			go func() { fin <- p.Appliquer(ctx, Secret("ancien"), Secret("nouveau")) }()
			select {
			case err := <-fin:
				if err == nil || errors.Is(err, ErrIssueInconnue) != c.incert {
					t.Fatalf("erreur inattendue : %v", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("Appliquer ne rend pas la main après l'échéance")
			}
		})
	}
}

// L'identifiant est écrit sur l'entrée de chpasswd : une ligne de plus viserait un autre compte.
func TestPousseurRefuseIdentifiantAmbigu(t *testing.T) {
	for _, u := range []string{"svc:x", "svc:x\nroot", "svc\r", "a\x00b"} {
		_, err := NouveauPousseurSSH(OptionsSSH{Connecteur: func(context.Context) (net.Conn, error) { return nil, nil },
			Store: nouveauMemStore(), User: u, Commande: Chpasswd(u)})
		if err == nil {
			t.Errorf("identifiant %q accepté", u)
		}
	}
}

// root lance chpasswd directement ; tout autre compte passe par sudo, sans invite.
func TestChpasswdSelonLeCompte(t *testing.T) {
	if l := Chpasswd("root").Ligne; l != "chpasswd" {
		t.Errorf("root : %q", l)
	}
	if l := Chpasswd("svc").Ligne; l != "sudo -n chpasswd" {
		t.Errorf("svc : %q", l)
	}
}
