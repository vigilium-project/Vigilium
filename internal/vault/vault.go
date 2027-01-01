// Package vault chiffre les secrets et les enregistrements. Seule la passerelle charge la clé.
package vault

import (
	"bufio"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"strings"

	"golang.org/x/crypto/chacha20poly1305"
)

type Vault struct{ aead cipher.AEAD }

func NewKey() string {
	k := make([]byte, chacha20poly1305.KeySize)
	rand.Read(k)
	return base64.StdEncoding.EncodeToString(k)
}

func Load(path string) (*Vault, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return FromKey(string(b))
}

func FromKey(s string) (*Vault, error) {
	k, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil || len(k) != chacha20poly1305.KeySize {
		return nil, errors.New("clé du coffre invalide")
	}
	a, err := chacha20poly1305.NewX(k)
	return &Vault{a}, err
}

// Seal lie le secret à son contexte : recopié ailleurs, il devient illisible.
func (v *Vault) Seal(context string, plain []byte) []byte {
	// Tranche du nonce seul ; Seal y ajoute le chiffré et agrandit au besoin. Pas de calcul de
	// capacité (somme d'entiers) qui puisse théoriquement déborder : sortie identique, nonce || chiffré.
	n := make([]byte, v.aead.NonceSize())
	rand.Read(n)
	return v.aead.Seal(n, n, plain, []byte(context))
}

func (v *Vault) Open(context string, box []byte) ([]byte, error) {
	n := v.aead.NonceSize()
	if len(box) < n {
		return nil, errors.New("secret absent ou tronqué")
	}
	p, err := v.aead.Open(nil, box[:n], box[n:], []byte(context))
	if err != nil {
		return nil, errors.New("secret illisible : clé différente ou fiche modifiée depuis la saisie")
	}
	return p, nil
}

// AccountContext inclut les réseaux autorisés : un portail compromis ne peut pas les élargir
// pour faire envoyer le secret à une machine de l'attaquant.
func AccountContext(id int64, username, networks string) string {
	return fmt.Sprintf("account|%d|%q|%q", id, username, networks)
}

func TOTPContext(uid int64) string { return fmt.Sprintf("totp|%d", uid) }

// SMTPContext lie le mot de passe SMTP au serveur et à l'identifiant pour lesquels il a été saisi : un portail
// compromis ne peut pas le faire envoyer à un autre serveur en changeant les réglages dans la base.
func SMTPContext(hote string, port int, securite, utilisateur string) string {
	return fmt.Sprintf("smtp|%q|%d|%q|%q", hote, port, securite, utilisateur)
}

// SMTPContextAncien est celui d'avant la v0.14.0, relu une seule fois pour relier le mot de passe à son serveur.
func SMTPContextAncien() string { return "smtp|mot-de-passe" }

// ReperesContext est celui du fichier des repères de la passerelle.
func ReperesContext() string { return "reperes|passerelle" }

// CoffreContext lie le mot de passe et la clé d'API du bastion dans TeamPass à la destination choisie, et au
// choix de s'en servir ou non : TeamPass désactivé ne se réactive pas depuis la base.
func CoffreContext(actif bool, url, empreinte, reseaux, login string) string {
	return PreuveContext("coffre", actif, url, empreinte, reseaux, login)
}

// LienCoffreContext lie un compte cible à une fiche d'un TeamPass précis, pour cet identifiant et ces réseaux
// seulement : dans un autre TeamPass, le même numéro désigne un autre mot de passe.
func LienCoffreContext(url string, compte int64, login, reseaux string, fiche int64) string {
	return PreuveContext("coffre-lien", url, compte, login, reseaux, fiche)
}

// PlageContext lie la plage des équipements à un contexte fixe : aucun autre secret du coffre ne peut
// en tenir lieu, et elle ne peut tenir lieu d'aucun autre.
func PlageContext() string { return "plage|equipements" }

// PreuveContext lie une décision de la passerelle (ticket, passage, console, déblocage) à tout ce qui la
// définit : genre, empreinte du jeton, session, cible... Changer une seule valeur la rend fausse.
func PreuveContext(genre string, champs ...any) string {
	return "preuve|" + genre + "|" + fmt.Sprintf(strings.Repeat("%#v|", len(champs)), champs...)
}

// CleSSHContext lie la validation d'une clé d'hôte SSH à sa cible, à la clé et à la personne.
func CleSSHContext(machine int64, cle []byte, par string, le int64) string {
	return fmt.Sprintf("cle-ssh|%d|%x|%q|%d", machine, cle, par, le)
}

// Recorder écrit un flux chiffré par blocs numérotés : [longueur][bloc]. Le dernier bloc est
// marqué, ce qui permet de détecter un fichier tronqué.
type Recorder struct {
	v    *Vault
	name string
	w    io.WriteCloser
	n    uint64
	h    hash.Hash
}

func (v *Vault) NewRecorder(name string, w io.WriteCloser) *Recorder {
	return &Recorder{v: v, name: name, w: w, h: sha256.New()}
}

// Sum rend l'empreinte SHA-256 de tout ce qui a été écrit dans le fichier, une fois
// l'enregistrement fermé. Émise dans le journal, elle permet de repérer hors du serveur
// un fichier d'enregistrement remplacé ou supprimé.
func (r *Recorder) Sum() string { return hex.EncodeToString(r.h.Sum(nil)) }

func recCtx(name string, n uint64, last bool) string {
	return fmt.Sprintf("rec|%s|%d|%t", name, n, last)
}

func (r *Recorder) block(p []byte, last bool) error {
	b := r.v.Seal(recCtx(r.name, r.n, last), p)
	r.n++
	var h [4]byte
	binary.BigEndian.PutUint32(h[:], uint32(len(b))) //#nosec G115 -- longueur d une trame en memoire bornee
	frame := append(h[:], b...)
	if _, err := r.w.Write(frame); err != nil {
		return err
	}
	r.h.Write(frame) // empreinte du fichier tel qu'écrit
	return nil
}

func (r *Recorder) Write(p []byte) (int, error) {
	if err := r.block(p, false); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (r *Recorder) Close() error { return errors.Join(r.block(nil, true), r.w.Close()) }

// Replay rend chaque bloc dans l'ordre et échoue si le fichier est modifié ou tronqué.
func (v *Vault) Replay(name string, rd io.Reader, fn func([]byte) error) error {
	br := bufio.NewReader(rd)
	for n := uint64(0); ; n++ {
		var h [4]byte
		if _, err := io.ReadFull(br, h[:]); err != nil {
			return errors.New("enregistrement tronqué")
		}
		l := binary.BigEndian.Uint32(h[:])
		if l > 1<<20 {
			return errors.New("enregistrement corrompu")
		}
		b := make([]byte, l)
		if _, err := io.ReadFull(br, b); err != nil {
			return errors.New("enregistrement tronqué")
		}
		if p, err := v.Open(recCtx(name, n, false), b); err == nil {
			if err := fn(p); err != nil {
				return err
			}
			continue
		}
		if _, err := v.Open(recCtx(name, n, true), b); err != nil {
			return errors.New("enregistrement modifié")
		}
		return nil
	}
}
