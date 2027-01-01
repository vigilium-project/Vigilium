// Package courriel envoie des messages par e-mail via SMTP sur TLS et fournit les
// primitives du code à usage unique transmis par e-mail (deuxième facteur de connexion).
//
// Invariants respectés : la connexion sort toujours chiffrée (STARTTLS imposé ou TLS
// direct) ; la vérification du certificat du serveur n'est jamais désactivée ;
// l'authentification SMTP n'est tentée qu'une fois le canal TLS établi. Le mot de passe du
// serveur est fourni en clair à l'appel (déscellé du coffre par la passerelle juste avant
// l'envoi) ; ce paquet ne le journalise ni ne le conserve, et le portail ne l'appelle jamais.
package courriel

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"mime"
	"net"
	"net/smtp"
	"strings"
	"sync"
	"time"

	"github.com/vigilium-project/vigilium/internal/echange"
)

// Securite indique comment la connexion vers le serveur SMTP est chiffrée.
type Securite int

const (
	// STARTTLS ouvre une connexion en clair puis EXIGE le passage en TLS avant tout envoi.
	STARTTLS Securite = iota
	// TLSDirect ouvre directement une connexion TLS (port « SMTPS », souvent 465).
	TLSDirect
)

// Envoyeur transmet un message à une adresse. Une implémentation réelle (SMTP) et une
// implémentation de test (Memoire) sont fournies, pour que la logique appelante se teste
// sans serveur de messagerie.
type Envoyeur interface {
	Envoyer(ctx context.Context, dest, sujet, corps string) error
}

// SMTP décrit le serveur d'envoi et réalise l'envoi effectif.
type SMTP struct {
	Hote        string        // nom d'hôte du serveur (sert aussi de nom vérifié dans le certificat)
	Port        int           // port TCP (p. ex. 587 pour STARTTLS, 465 pour TLS direct)
	Securite    Securite      // STARTTLS ou TLSDirect
	Expediteur  string        // adresse d'expéditeur (en-tête From et enveloppe MAIL FROM)
	Utilisateur string        // identifiant SMTP ; vide = pas d'authentification
	MotDePasse  string        // mot de passe SMTP ; employé seulement une fois le TLS établi
	Delai       time.Duration // délai d'ouverture et d'échange ; défaut 10 s
	// RacinesDeConfiance remplace les autorités système pour vérifier le certificat du serveur.
	// Utile quand le relais SMTP interne présente un certificat signé par une autorité privée.
	// nil = autorités système. La vérification du certificat n'est JAMAIS désactivée.
	RacinesDeConfiance *x509.CertPool
	// Echange reçoit l'échange de clés TLS obtenu avec le serveur (peut être nil).
	Echange func(string)
}

// Envoyer transmet un message à une seule adresse. dest et sujet ne doivent pas contenir de
// saut de ligne (protection contre l'injection d'en-têtes). L'envoi échoue sans rien
// transmettre si le canal ne peut pas être chiffré.
func (s SMTP) Envoyer(ctx context.Context, dest, sujet, corps string) error {
	msg, err := construireMessage(s.Expediteur, dest, sujet, corps, time.Now())
	if err != nil {
		return err
	}
	delai := s.Delai
	if delai <= 0 {
		delai = 10 * time.Second
	}
	adr := net.JoinHostPort(s.Hote, fmt.Sprint(s.Port))
	d := &net.Dialer{Timeout: delai}
	conn, err := d.DialContext(ctx, "tcp", adr)
	if err != nil {
		return fmt.Errorf("connexion SMTP : %w", err)
	}
	if date, ok := ctx.Deadline(); ok {
		conn.SetDeadline(date)
	} else {
		conn.SetDeadline(time.Now().Add(delai))
	}
	conf := &tls.Config{ServerName: s.Hote, RootCAs: s.RacinesDeConfiance, MinVersion: tls.VersionTLS12}
	if s.Securite == TLSDirect {
		tc := tls.Client(conn, conf)
		if err := tc.HandshakeContext(ctx); err != nil {
			conn.Close()
			return fmt.Errorf("handshake TLS : %w", err)
		}
		conn = tc
	}
	c, err := smtp.NewClient(conn, s.Hote)
	if err != nil {
		conn.Close()
		return fmt.Errorf("client SMTP : %w", err)
	}
	defer c.Close()
	if s.Securite == STARTTLS {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return errors.New("le serveur SMTP ne propose pas STARTTLS ; envoi refusé (jamais en clair)")
		}
		if err := c.StartTLS(conf); err != nil {
			return fmt.Errorf("STARTTLS : %w", err)
		}
	}
	// Garde-fou : ne rien envoyer si le canal n'est pas effectivement chiffré.
	if st, ok := c.TLSConnectionState(); !ok || !st.HandshakeComplete {
		return errors.New("canal SMTP non chiffré ; envoi refusé")
	}
	if st, _ := c.TLSConnectionState(); s.Echange != nil {
		s.Echange(echange.TLS(st))
	}
	if s.Utilisateur != "" {
		if err := c.Auth(smtp.PlainAuth("", s.Utilisateur, s.MotDePasse, s.Hote)); err != nil {
			return fmt.Errorf("authentification SMTP : %w", err)
		}
	}
	if err := c.Mail(s.Expediteur); err != nil {
		return fmt.Errorf("MAIL FROM : %w", err)
	}
	if err := c.Rcpt(dest); err != nil {
		return fmt.Errorf("RCPT TO : %w", err)
	}
	w, err := c.Data()
	if err != nil {
		return fmt.Errorf("DATA : %w", err)
	}
	if _, err := w.Write(msg); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}

// construireMessage assemble un message RFC 5322 simple (texte UTF-8). Il refuse tout saut de
// ligne dans l'expéditeur, le destinataire ou le sujet, ce qui fermerait la porte à l'injection
// d'en-têtes.
func construireMessage(from, dest, sujet, corps string, maintenant time.Time) ([]byte, error) {
	for _, v := range []string{from, dest, sujet} {
		if strings.ContainsAny(v, "\r\n") {
			return nil, errors.New("saut de ligne interdit dans l'adresse ou le sujet")
		}
	}
	if from == "" || dest == "" {
		return nil, errors.New("expéditeur et destinataire requis")
	}
	corps = strings.ReplaceAll(corps, "\r\n", "\n")
	corps = strings.ReplaceAll(corps, "\n", "\r\n")
	var b strings.Builder
	fmt.Fprintf(&b, "From: %s\r\n", from)
	fmt.Fprintf(&b, "To: %s\r\n", dest)
	fmt.Fprintf(&b, "Subject: %s\r\n", mime.QEncoding.Encode("UTF-8", sujet))
	fmt.Fprintf(&b, "Date: %s\r\n", maintenant.Format(time.RFC1123Z))
	b.WriteString("MIME-Version: 1.0\r\n")
	b.WriteString("Content-Type: text/plain; charset=UTF-8\r\n")
	b.WriteString("Content-Transfer-Encoding: 8bit\r\n")
	b.WriteString("\r\n")
	b.WriteString(corps)
	if !strings.HasSuffix(b.String(), "\r\n") {
		b.WriteString("\r\n")
	}
	return []byte(b.String()), nil
}

// GenererCode tire un code numérique de n chiffres (n entre 4 et 10) au hasard
// cryptographique. Chaque chiffre est tiré uniformément, sans biais modulo.
func GenererCode(n int) (string, error) {
	if n < 4 || n > 10 {
		return "", fmt.Errorf("longueur de code invalide : %d", n)
	}
	var b strings.Builder
	for i := 0; i < n; i++ {
		d, err := rand.Int(rand.Reader, big.NewInt(10))
		if err != nil {
			return "", err
		}
		b.WriteByte(byte('0' + d.Int64())) //#nosec G115 -- chiffre aleatoire entre 0 et 9
	}
	return b.String(), nil
}

// Hacher renvoie l'empreinte SHA-256 (hexadécimale) d'un code. Le code en clair n'est jamais
// stocké : seule son empreinte l'est, et la validité est bornée dans le temps.
func Hacher(code string) string {
	somme := sha256.Sum256([]byte(code))
	return hex.EncodeToString(somme[:])
}

// Correspond compare, en temps constant, un code candidat à une empreinte stockée.
func Correspond(empreinte, code string) bool {
	attendu, err := hex.DecodeString(empreinte)
	if err != nil {
		return false
	}
	somme := sha256.Sum256([]byte(code))
	return subtle.ConstantTimeCompare(attendu, somme[:]) == 1
}

// Message est un e-mail conservé par Memoire.
type Message struct {
	Dest, Sujet, Corps string
}

// Memoire est un Envoyeur de test : il conserve les messages au lieu de les transmettre.
type Memoire struct {
	mu       sync.Mutex
	Messages []Message
	Erreur   error // si non nil, Envoyer le renvoie (pour simuler une panne d'envoi)
}

// Envoyer conserve le message, ou renvoie Erreur si elle est fixée.
func (m *Memoire) Envoyer(_ context.Context, dest, sujet, corps string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.Erreur != nil {
		return m.Erreur
	}
	m.Messages = append(m.Messages, Message{dest, sujet, corps})
	return nil
}

// Dernier renvoie le dernier message conservé, et false s'il n'y en a aucun.
func (m *Memoire) Dernier() (Message, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.Messages) == 0 {
		return Message{}, false
	}
	return m.Messages[len(m.Messages)-1], true
}
