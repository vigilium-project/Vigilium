package webproxy

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/vigilium-project/vigilium/internal/confiance"
)

// hoteTest est le nom d'hôte joint dans les tests : une IP de bouclage, car la passerelle se
// connecte à l'adresse résolue et vérifiée (anti-SSRF), jamais à un nom arbitraire.
const hoteTest = "127.0.0.1"

// paireAutoSignee fabrique un certificat auto-signé jetable (comme ceux des BMC) et la paire TLS
// que le serveur présentera. ips porte le SAN ; laissé vide, le certificat n'a pas de SAN correct,
// ce qui est justement le cas fréquent des BMC.
func paireAutoSignee(t *testing.T, cn string, ips []net.IP) (tls.Certificate, *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, leaf
}

// acEtFeuille fabrique une AC de test et une feuille signée par elle, avec un SAN valide pour ips.
// C'est le cas d'une cible dont le certificat est émis par l'AC INTERNE de l'entreprise : validation
// par chaîne, sans épinglage.
func acEtFeuille(t *testing.T, ips []net.IP) (*x509.CertPool, tls.Certificate) {
	t.Helper()
	acKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	acTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "AC interne de test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	acDER, err := x509.CreateCertificate(rand.Reader, acTmpl, acTmpl, &acKey.PublicKey, acKey)
	if err != nil {
		t.Fatal(err)
	}
	acCert, err := x509.ParseCertificate(acDER)
	if err != nil {
		t.Fatal(err)
	}

	feuilleKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	feuilleTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "cible interne"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  ips,
	}
	feuilleDER, err := x509.CreateCertificate(rand.Reader, feuilleTmpl, acCert, &feuilleKey.PublicKey, acKey)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(acCert)
	// La feuille présente sa propre chaîne (feuille + AC) pour que le serveur l'envoie entière.
	return pool, tls.Certificate{Certificate: [][]byte{feuilleDER, acDER}, PrivateKey: feuilleKey}
}

// serveurTLS démarre un serveur TLS jetable qui présente les certificats donnés et déroule le
// handshake puis ferme. Il rend l'adresse d'écoute.
func serveurTLS(t *testing.T, certs ...tls.Certificate) string {
	t.Helper()
	ln, err := net.Listen("tcp", hoteTest+":0")
	if err != nil {
		t.Fatal(err)
	}
	tln := tls.NewListener(ln, &tls.Config{Certificates: certs, MinVersion: tls.VersionTLS12})
	t.Cleanup(func() { tln.Close() })
	go func() {
		for {
			c, err := tln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				if tc, ok := c.(*tls.Conn); ok {
					_ = tc.Handshake() // l'échec côté client est ce que le test observe
				}
			}(c)
		}
	}()
	return tln.Addr().String()
}

// composer joue le rôle de la passerelle : elle ouvre la connexion TLS sortante avec le tls.Config
// construit par le point de passage obligé, et rend l'erreur de handshake (nil = accepté).
func composer(t *testing.T, addr string, cfg *tls.Config) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	d := &tls.Dialer{Config: cfg}
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	c.Close()
	return nil
}

// TestEpinglageFeuilleAccepte : l'empreinte exacte de la feuille présentée est épinglée => le
// handshake aboutit, sans dépendre du SAN ni de la date (ici le certificat n'a pas de SAN).
func TestEpinglageFeuilleAccepte(t *testing.T) {
	paire, feuille := paireAutoSignee(t, "bmc", nil)
	addr := serveurTLS(t, paire)

	cfg, err := ConfigTLS(hoteTest, confiance.New(confiance.Calculer(feuille)), nil)
	if err != nil {
		t.Fatalf("ConfigTLS : %v", err)
	}
	if err := composer(t, addr, cfg); err != nil {
		t.Fatalf("handshake refusé alors que l'empreinte est épinglée : %v", err)
	}
}

// TestEpinglageAutreCertificatRefuse : le serveur présente un autre certificat que celui épinglé
// => le handshake est refusé (empreinte inconnue).
func TestEpinglageAutreCertificatRefuse(t *testing.T) {
	_, feuilleEpinglee := paireAutoSignee(t, "attendu", nil)
	paireServie, _ := paireAutoSignee(t, "servi", nil)
	addr := serveurTLS(t, paireServie)

	cfg, err := ConfigTLS(hoteTest, confiance.New(confiance.Calculer(feuilleEpinglee)), nil)
	if err != nil {
		t.Fatalf("ConfigTLS : %v", err)
	}
	err = composer(t, addr, cfg)
	if err == nil {
		t.Fatal("handshake accepté alors que le certificat présenté n'est pas épinglé")
	}
	if !errors.Is(err, confiance.ErrInconnu) {
		t.Fatalf("erreur = %v, attendu une empreinte non reconnue (ErrInconnu)", err)
	}
}

// TestMagasinVideRefuse : aucune empreinte épinglée => refus par défaut, même si la cible présente
// un certificat parfaitement formé. Le défaut n'accepte jamais.
func TestMagasinVideRefuse(t *testing.T) {
	paire, _ := paireAutoSignee(t, "bmc", nil)
	addr := serveurTLS(t, paire)

	cfg, err := ConfigTLS(hoteTest, confiance.New(), nil)
	if err != nil {
		t.Fatalf("ConfigTLS : %v", err)
	}
	err = composer(t, addr, cfg)
	if err == nil {
		t.Fatal("handshake accepté avec un magasin vide")
	}
	if !errors.Is(err, confiance.ErrVide) {
		t.Fatalf("erreur = %v, attendu un magasin vide (ErrVide)", err)
	}
}

// TestACInterneAccepteSansEpinglage : la feuille est signée par l'AC interne fournie et son SAN
// correspond à l'hôte joint => validation par chaîne, sans épinglage ni InsecureSkipVerify.
func TestACInterneAccepteSansEpinglage(t *testing.T) {
	ip := net.ParseIP(hoteTest)
	pool, paire := acEtFeuille(t, []net.IP{ip})
	addr := serveurTLS(t, paire)

	// Magasin vide fourni exprès : l'AC interne doit primer et accepter sans aucune empreinte.
	cfg, err := ConfigTLS(hoteTest, confiance.New(), pool)
	if err != nil {
		t.Fatalf("ConfigTLS : %v", err)
	}
	if cfg.InsecureSkipVerify {
		t.Fatal("validation par AC interne : InsecureSkipVerify ne doit jamais être activé")
	}
	if cfg.RootCAs == nil {
		t.Fatal("validation par AC interne : RootCAs doit porter l'AC fournie")
	}
	if err := composer(t, addr, cfg); err != nil {
		t.Fatalf("handshake refusé alors que la feuille est signée par l'AC interne : %v", err)
	}
}

// TestACInterneRejetteCertificatHorsChaine : avec l'AC interne, un certificat auto-signé qui n'en
// descend pas est refusé (pas de repli silencieux sur l'épinglage).
func TestACInterneRejetteCertificatHorsChaine(t *testing.T) {
	ip := net.ParseIP(hoteTest)
	pool, _ := acEtFeuille(t, []net.IP{ip})
	paireIntruse, feuilleIntruse := paireAutoSignee(t, "intrus", []net.IP{ip})
	addr := serveurTLS(t, paireIntruse)

	// Même en épinglant l'intrus dans le magasin, l'AC interne prime et la chaîne doit échouer.
	cfg, err := ConfigTLS(hoteTest, confiance.New(confiance.Calculer(feuilleIntruse)), pool)
	if err != nil {
		t.Fatalf("ConfigTLS : %v", err)
	}
	if err := composer(t, addr, cfg); err == nil {
		t.Fatal("handshake accepté alors que la feuille ne descend pas de l'AC interne")
	}
}

// TestSansConfiance : ni AC interne ni magasin d'empreintes => la fonction refuse de bâtir un
// tls.Config (on ne produit jamais une configuration qui accepte tout).
func TestSansConfiance(t *testing.T) {
	if _, err := ConfigTLS(hoteTest, nil, nil); !errors.Is(err, ErrSansConfiance) {
		t.Fatalf("erreur = %v, attendu ErrSansConfiance", err)
	}
	// Un pool fourni mais vide ne vaut pas confiance : c'est comme s'il n'y avait pas d'AC.
	if _, err := ConfigTLS(hoteTest, nil, x509.NewCertPool()); !errors.Is(err, ErrSansConfiance) {
		t.Fatalf("pool vide : erreur = %v, attendu ErrSansConfiance", err)
	}
}

// TestACInterneSansHote : la validation par chaîne exige le nom d'hôte attendu ; le point de
// passage obligé refuse de bâtir un tls.Config d'AC interne sans lui (sinon la vérification du SAN
// n'aurait pas d'ancre).
func TestACInterneSansHote(t *testing.T) {
	pool, _ := acEtFeuille(t, []net.IP{net.ParseIP(hoteTest)})
	if _, err := ConfigTLS("", confiance.New(), pool); !errors.Is(err, ErrSansHote) {
		t.Fatalf("erreur = %v, attendu ErrSansHote", err)
	}
}

// TestConfigEpinglageAForme : le tls.Config d'épinglage a exactement la forme verrouillée :
// InsecureSkipVerify=true TOUJOURS accompagné d'un VerifyConnection, et une version TLS minimale
// saine. Le drapeau n'est jamais seul.
func TestConfigEpinglageAForme(t *testing.T) {
	_, feuille := paireAutoSignee(t, "bmc", nil)
	cfg, err := ConfigTLS(hoteTest, confiance.New(confiance.Calculer(feuille)), nil)
	if err != nil {
		t.Fatalf("ConfigTLS : %v", err)
	}
	if !cfg.InsecureSkipVerify {
		t.Fatal("épinglage : InsecureSkipVerify devrait être true (remplacé par VerifyConnection)")
	}
	if cfg.VerifyConnection == nil {
		t.Fatal("épinglage : VerifyConnection manquant alors que InsecureSkipVerify est true")
	}
	if cfg.MinVersion < tls.VersionTLS12 {
		t.Fatalf("version TLS minimale trop basse : %#x", cfg.MinVersion)
	}
}

// TestInspectionCaptureEtRefuse : la configuration d'inspection lit bien le certificat feuille de
// la cible (pour montrer son empreinte à l'administrateur), mais refuse TOUJOURS le handshake
// (ErrInspection) : aucune connexion de données n'en sort, même face à un certificat valide.
func TestInspectionCaptureEtRefuse(t *testing.T) {
	paire, feuille := paireAutoSignee(t, "bmc", nil)
	addr := serveurTLS(t, paire)

	cfg, insp := ConfigInspection(hoteTest)
	if !cfg.InsecureSkipVerify || cfg.VerifyConnection == nil {
		t.Fatal("inspection : InsecureSkipVerify doit être accompagné d'un VerifyConnection")
	}
	err := composer(t, addr, cfg)
	if !errors.Is(err, ErrInspection) {
		t.Fatalf("handshake d'inspection : erreur = %v, attendu ErrInspection (jamais accepté)", err)
	}
	if insp.Feuille == nil {
		t.Fatal("inspection : le certificat feuille n'a pas été capturé")
	}
	// L'empreinte capturée est exactement celle de la feuille présentée : c'est ce qu'on épinglera.
	if confiance.Calculer(insp.Feuille) != confiance.Calculer(feuille) {
		t.Fatal("inspection : empreinte capturée différente du certificat présenté")
	}
}

// TestVerrouRefuseSkipSansVerif est le cœur de l'incrément : le point de passage obligé ne doit
// JAMAIS laisser sortir un tls.Config avec InsecureSkipVerify=true sans VerifyConnection. On le
// prouve en soumettant directement au verrou une configuration dangereuse.
func TestVerrouRefuseSkipSansVerif(t *testing.T) {
	// InsecureSkipVerify seul (sans VerifyConnection) : refusé.
	dangereux := &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true}
	if err := verrou(dangereux); !errors.Is(err, ErrSkipSansVerif) {
		t.Fatalf("verrou = %v, attendu ErrSkipSansVerif", err)
	}
	// InsecureSkipVerify accompagné d'un VerifyConnection : accepté par le verrou.
	sain := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true,
		VerifyConnection:   func(tls.ConnectionState) error { return nil },
	}
	if err := verrou(sain); err != nil {
		t.Fatalf("verrou a refusé une configuration saine : %v", err)
	}
	// Version TLS trop basse : refusée.
	faible := &tls.Config{MinVersion: tls.VersionTLS11}
	if err := verrou(faible); !errors.Is(err, ErrTLSFaible) {
		t.Fatalf("verrou = %v, attendu ErrTLSFaible", err)
	}
}
