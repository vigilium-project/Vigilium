// Package rotation fait tourner le secret d'un compte CIBLE (changer le mot de passe d'un
// compte de service sur une machine administrée) de façon SÛRE et explicite.
//
// Principes de sûreté :
//
//   - DÉSACTIVÉ PAR DÉFAUT. Le paquet est une bibliothèque inerte : aucun minuteur, aucune
//     goroutine, aucun déclenchement automatique. Rien ne tourne tant qu'un appelant ne le
//     demande pas explicitement, avec un motif (Demande.Motif). Le gating réel (validation
//     humaine, droit d'accès dédié) est posé au branchement par l'appelant ; l'API est faite
//     pour rendre ce gating facile et ne jamais le contourner.
//   - JAMAIS de faux succès. Une rotation n'est « réussie » que si le nouveau secret a été
//     VÉRIFIÉ par une reconnexion de test. Sinon le résultat dit clairement l'échec et quel
//     secret reste actif.
//   - JAMAIS de secret en clair dans un log ni dans une erreur. Le type Secret masque son
//     rendu texte quel que soit le verbe de formatage, et expose Effacer() pour remettre ses
//     octets à zéro après usage.
//   - PAS d'accès réseau direct. Le paquet ne résout ni ne compose aucune adresse : il reçoit
//     de l'appelant une connexion déjà validée (anti-SSRF), comme le fait internal/ssh.Connecter.
package rotation

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
)

// Alphabets sans caractères ambigus (ni 0/O/o, ni 1/l/I). On les sépare pour que l'appelant
// compose l'alphabet qu'il veut ; AlphabetDefaut est le choix sûr par défaut.
const (
	MinusculesSansAmbigu = "abcdefghijkmnpqrstuvwxyz" // sans « l » ni « o »
	MajusculesSansAmbigu = "ABCDEFGHJKLMNPQRSTUVWXYZ" // sans « I » ni « O »
	ChiffresSansAmbigu   = "23456789"                 // sans « 0 » ni « 1 »
	// SymbolesSurs est volontairement restreint à des symboles acceptés par la plupart des
	// cibles ; il n'entre PAS dans l'alphabet par défaut (certaines cibles refusent les symboles).
	SymbolesSurs = "!@#%^&*-_=+?"
)

// AlphabetDefaut : lettres et chiffres sans caractères ambigus, sans symbole. 58 symboles,
// soit environ 5,86 bits d'entropie par caractère.
const AlphabetDefaut = MinusculesSansAmbigu + MajusculesSansAmbigu + ChiffresSansAmbigu

// LongueurDefaut est la longueur d'un secret généré quand l'appelant n'en fixe pas.
const LongueurDefaut = 24

// Secret est un secret en clair détenu en mémoire. Son rendu texte est TOUJOURS masqué, quel
// que soit le verbe (%v, %s, %q, %x…), pour qu'un log ou une erreur ne le divulgue jamais par
// accident. Effacer() remet ses octets à zéro ; l'appelant appelle Effacer() dès qu'il n'a plus
// besoin du secret.
type Secret []byte

// Format implémente fmt.Formatter et masque le secret pour TOUS les verbes de formatage.
func (s Secret) Format(f fmt.State, _ rune) { io.WriteString(f, "[secret masqué]") }

// GoString masque aussi le rendu %#v.
func (s Secret) GoString() string { return "[secret masqué]" }

// Effacer remet les octets du secret à zéro. Idempotent et sûr sur un Secret nil.
func (s Secret) Effacer() { clear(s) }

// cloner recopie un secret pour en rendre une copie que l'appelant possède et pourra effacer
// indépendamment des tampons internes de l'orchestration.
func cloner(s Secret) Secret {
	if len(s) == 0 {
		return nil
	}
	c := make(Secret, len(s))
	copy(c, s)
	return c
}

// OptionsSecret paramètre la génération. Les deux champs sont facultatifs.
type OptionsSecret struct {
	Longueur int    // nombre de caractères ; <= 0 => LongueurDefaut
	Alphabet string // alphabet à utiliser ; vide => AlphabetDefaut
}

// GenererSecret tire un secret fort à partir de l'aléa cryptographique (crypto/rand), uniformément
// sur l'alphabet (échantillonnage avec rejet, donc sans biais de modulo). L'appelant efface le
// secret dès qu'il n'en a plus besoin.
func GenererSecret(o OptionsSecret) (Secret, error) {
	longueur := o.Longueur
	if longueur <= 0 {
		longueur = LongueurDefaut
	}
	alphabet := o.Alphabet
	if alphabet == "" {
		alphabet = AlphabetDefaut
	}
	n := len(alphabet)
	if n < 2 {
		return nil, errors.New("alphabet trop court : au moins deux caractères")
	}
	if n > 256 {
		// L'échantillonnage octet par octet ne couvre que 256 valeurs.
		return nil, errors.New("alphabet trop grand : au plus 256 caractères")
	}
	// Seuil de rejet : on ne garde que les octets < plafond, multiple de n, pour une loi uniforme.
	plafond := 256 - (256 % n)
	out := make(Secret, longueur)
	buf := make([]byte, 1)
	for i := 0; i < longueur; {
		if _, err := rand.Read(buf); err != nil {
			out.Effacer()
			return nil, fmt.Errorf("aléa indisponible : %w", err)
		}
		if int(buf[0]) >= plafond {
			continue // rejet : éviterait le biais de modulo
		}
		out[i] = alphabet[int(buf[0])%n]
		i++
	}
	return out, nil
}

// ErrNonSupporte signale qu'une rotation à distance n'est pas réalisable par le protocole d'accès
// de la cible (VNC/VncAuth, certaines consoles web). À faire manuellement. Jamais de faux succès.
var ErrNonSupporte = errors.New("rotation sur la cible non supportée pour ce protocole, à faire manuellement")

// Pousseur applique un nouveau secret SUR une cible et sait vérifier qu'un secret y fonctionne.
// Une implémentation ne journalise JAMAIS de secret en clair et ne compose aucune adresse
// elle-même : elle agit sur une connexion fournie par l'appelant (anti-SSRF en amont).
type Pousseur interface {
	// Appliquer change le secret de la cible : s'authentifie avec ancien et installe nouveau.
	// Retourne nil UNIQUEMENT si la cible a signalé le succès du changement (ex. code de sortie
	// 0 d'une commande). Une erreur n'expose jamais le secret.
	Appliquer(ctx context.Context, ancien, nouveau Secret) error
	// Verifier teste qu'un secret permet de s'authentifier sur la cible (reconnexion de test).
	// Retourne nil si le secret est valide, une erreur sinon. N'expose jamais le secret.
	Verifier(ctx context.Context, secret Secret) error
	// Protocole est une étiquette pour le journal (ex. « ssh »). Jamais de secret.
	Protocole() string
}

// NonSupporte est un Pousseur explicite pour les protocoles où le changement de secret n'est pas
// réalisable à distance par le protocole d'accès (ex. VNC/VncAuth, certaines consoles web). Il
// renvoie TOUJOURS une erreur claire, jamais un faux succès, pour que l'orchestration ne valide
// jamais une rotation qui n'a pas eu lieu.
type NonSupporte struct {
	Proto string // nom du protocole, pour le message (ex. « vnc »)
}

func (ns NonSupporte) erreur() error {
	return fmt.Errorf("protocole %q : %w", ns.Proto, ErrNonSupporte)
}

func (ns NonSupporte) Appliquer(context.Context, Secret, Secret) error { return ns.erreur() }
func (ns NonSupporte) Verifier(context.Context, Secret) error          { return ns.erreur() }
func (ns NonSupporte) Protocole() string                               { return ns.Proto }

// Etat résume l'issue d'une rotation.
type Etat int

const (
	EtatInconnu            Etat = iota
	Succes                      // le nouveau secret est actif ET vérifié par reconnexion
	EchecApplication            // le changement n'a pas abouti ; l'ancien secret reste valide
	EchecVerifRetourAncien      // le nouveau n'a pas été vérifié ; retour à l'ancien, qui reste valide
	EchecSansReponse            // commande envoyée sans réponse ; l'ancien secret ouvre encore, sans garantie qu'il dure
	EchecIncertain              // ni l'ancien ni le nouveau vérifiés : intervention manuelle requise
)

func (e Etat) String() string {
	switch e {
	case Succes:
		return "succès"
	case EchecApplication:
		return "échec d'application (ancien secret valide)"
	case EchecVerifRetourAncien:
		return "échec de vérification (retour à l'ancien secret)"
	case EchecSansReponse:
		return "sans réponse de la cible (ancien secret encore valide, à relancer)"
	case EchecIncertain:
		return "état incertain (intervention manuelle requise)"
	default:
		return "inconnu"
	}
}

// Reussi dit si la rotation a installé et vérifié le nouveau secret.
func (e Etat) Reussi() bool { return e == Succes }

// GarderNouveau dit que la cible a peut-être pris, ou prendra peut-être, le nouveau secret :
// l'appelant ne doit pas l'oublier avant d'avoir tranché par un nouvel essai.
func (e Etat) GarderNouveau() bool { return e == EchecSansReponse || e == EchecIncertain }

// Resultat décrit l'issue d'une rotation, sans jamais contenir de secret en clair.
type Resultat struct {
	Etat   Etat
	Raison string // explication lisible, sans secret
	// SecretActif est le secret que l'appelant doit désormais conserver (re-sceller au coffre) :
	//   - Succes                 : le nouveau secret ;
	//   - EchecApplication        : l'ancien secret (inchangé sur la cible) ;
	//   - EchecVerifRetourAncien  : l'ancien secret (rétabli ou jamais changé) ;
	//   - EchecSansReponse        : l'ancien secret (qui ouvrait encore juste après l'envoi) ;
	//   - EchecIncertain          : nil (l'appelant ne peut rien garantir).
	// C'est une copie : l'appelant l'efface après l'avoir scellée.
	SecretActif Secret
}

// Effacer remet à zéro le secret porté par le résultat. À appeler après traitement.
func (r *Resultat) Effacer() { r.SecretActif.Effacer() }

// Demande porte une rotation explicite. Motif est OBLIGATOIRE : une Demande sans motif est
// refusée, pour qu'aucune rotation ne parte « en silence ». Le gating humain (validation,
// droit d'accès) est posé par l'appelant AVANT d'appeler Tourner ; Motif alimente le journal.
type Demande struct {
	Ancien  Secret // secret actuel de la cible (pour s'authentifier)
	Nouveau Secret // secret à installer
	Motif   string // raison explicite de la rotation (journal) ; vide => refus
}

// Tourner orchestre une rotation SÛRE sur p :
//
//  1. applique le nouveau secret (authentifié avec l'ancien) ;
//  2. VÉRIFIE que le nouveau secret fonctionne (reconnexion de test) ;
//  3. si la vérification échoue, ne valide pas et tente le retour à l'ancien ;
//  4. renvoie un Resultat explicite (état + raison + secret à conserver).
//
// Tourner ne déclenche rien de lui-même : il n'agit que lorsqu'un appelant l'invoque avec une
// Demande portant un motif. Il n'efface pas les secrets de la Demande (l'appelant les possède) ;
// il efface ses propres tampons et renvoie une COPIE du secret à conserver.
func Tourner(ctx context.Context, p Pousseur, d Demande) (Resultat, error) {
	if p == nil {
		return Resultat{Etat: EtatInconnu}, errors.New("rotation refusée : aucun pousseur")
	}
	if d.Motif == "" {
		return Resultat{Etat: EtatInconnu}, errors.New("rotation refusée : motif explicite requis (pas de rotation implicite)")
	}
	if len(d.Nouveau) == 0 {
		return Resultat{Etat: EtatInconnu}, errors.New("rotation refusée : nouveau secret vide")
	}
	if len(d.Ancien) == 0 {
		return Resultat{Etat: EtatInconnu}, errors.New("rotation refusée : ancien secret vide")
	}

	// 1. Appliquer le nouveau secret.
	if err := p.Appliquer(ctx, d.Ancien, d.Nouveau); errors.Is(err, ErrIssueInconnue) {
		// La commande est partie sans que la réponse revienne : on regarde ce que la cible accepte.
		if p.Verifier(ctx, d.Nouveau) == nil {
			return Resultat{
				Etat:        Succes,
				Raison:      "réponse de la cible perdue, mais nouveau secret vérifié",
				SecretActif: cloner(d.Nouveau),
			}, nil
		}
		if verr := p.Verifier(ctx, d.Ancien); verr != nil {
			return Resultat{
				Etat:   EchecIncertain,
				Raison: "réponse de la cible perdue, et ni l'ancien ni le nouveau secret vérifiés : " + errors.Join(err, verr).Error(),
			}, nil
		}
		return Resultat{
			Etat:        EchecSansReponse,
			Raison:      "la commande est partie sans réponse de la cible : " + err.Error(),
			SecretActif: cloner(d.Ancien),
		}, nil
	} else if err != nil {
		// Le changement n'a pas abouti. L'ancien secret devrait toujours valoir : on le vérifie.
		if verr := p.Verifier(ctx, d.Ancien); verr == nil {
			return Resultat{
				Etat:        EchecApplication,
				Raison:      "changement refusé par la cible ; ancien secret toujours valide : " + err.Error(),
				SecretActif: cloner(d.Ancien),
			}, nil
		} else {
			return Resultat{
				Etat:   EchecIncertain,
				Raison: "changement échoué et ancien secret non vérifiable ; intervention manuelle requise : " + errors.Join(err, verr).Error(),
			}, nil
		}
	}

	// 2. Vérifier le nouveau secret par une reconnexion de test.
	if err := p.Verifier(ctx, d.Nouveau); err == nil {
		return Resultat{
			Etat:        Succes,
			Raison:      "nouveau secret installé et vérifié",
			SecretActif: cloner(d.Nouveau),
		}, nil
	}

	// 3. Le nouveau secret ne se vérifie pas : on NE valide PAS et on tente le retour à l'ancien.
	// 3a. L'ancien fonctionne-t-il encore ? (le changement n'a peut-être rien fait d'effectif)
	if verr := p.Verifier(ctx, d.Ancien); verr == nil {
		return Resultat{
			Etat:        EchecVerifRetourAncien,
			Raison:      "nouveau secret non vérifié ; ancien secret toujours valide, aucune bascule",
			SecretActif: cloner(d.Ancien),
		}, nil
	}
	// 3b. Retour actif : réappliquer l'ancien en s'authentifiant avec le nouveau, puis re-vérifier.
	if err := p.Appliquer(ctx, d.Nouveau, d.Ancien); err == nil {
		if verr := p.Verifier(ctx, d.Ancien); verr == nil {
			return Resultat{
				Etat:        EchecVerifRetourAncien,
				Raison:      "nouveau secret non vérifié ; retour à l'ancien secret réussi",
				SecretActif: cloner(d.Ancien),
			}, nil
		}
	}

	// 3c. Ni l'ancien ni le nouveau ne se vérifient : on ne peut rien garantir.
	return Resultat{
		Etat:   EchecIncertain,
		Raison: "ni l'ancien ni le nouveau secret vérifiés ; intervention manuelle requise",
	}, nil
}
