package gateway

// Messages destinés à la personne quand une console web ou une action de la passerelle échoue. La liste
// est fermée : la passerelle envoie le code, le portail affiche le texte lié à ce code et rien d'autre.
// Une erreur technique (chemin, erreur Go, secret) ne peut donc pas arriver jusqu'au navigateur ; elle
// reste dans le journal du service.

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"syscall"

	"github.com/vigilium-project/vigilium/internal/confiance"
	"github.com/vigilium-project/vigilium/internal/rfb"
)

// Raison est le code d'un message. Error rend le texte : une Raison est aussi une erreur.
type Raison string

const (
	RaisonPlageVide     Raison = "plage_vide"
	RaisonPlageAlteree  Raison = "plage_alteree"
	RaisonHorsPlage     Raison = "hors_plage"
	RaisonHorsCompte    Raison = "hors_compte"
	RaisonInterdite     Raison = "adresse_interdite"
	RaisonNom           Raison = "nom_introuvable"
	RaisonDelai         Raison = "delai"
	RaisonRefusee       Raison = "connexion_refusee"
	RaisonInjoignable   Raison = "injoignable"
	RaisonSansEpingle   Raison = "certificat_non_epingle"
	RaisonAutreCert     Raison = "certificat_change"
	RaisonSansCert      Raison = "sans_certificat"
	RaisonPasTLS        Raison = "pas_https"
	RaisonTLS           Raison = "https_refuse"
	RaisonCoupee        Raison = "connexion_coupee"
	RaisonParNom        Raison = "declarer_par_nom"
	RaisonAutreConsole  Raison = "autre_console"
	RaisonAutreSite     Raison = "autre_site"
	RaisonIncomprise    Raison = "reponse_incomprise"
	RaisonEnvoiCourriel Raison = "envoi_courriel"
)

var raisons = map[Raison]string{
	RaisonPlageVide:     "Aucune plage d'adresses n'est autorisée pour les consoles web : un administrateur complet la définit dans les Paramètres.",
	RaisonPlageAlteree:  "La plage des équipements a été modifiée hors du bastion : les consoles web sont bloquées. Un administrateur complet doit l'enregistrer à nouveau dans les Paramètres.",
	RaisonHorsPlage:     "L'adresse de cet équipement est hors de la plage autorisée pour les consoles web : un administrateur complet peut l'ajouter dans les Paramètres.",
	RaisonHorsCompte:    "L'adresse de cet équipement est hors des réseaux du compte lié à l'autorisation.",
	RaisonInterdite:     "Cette adresse n'est jamais joignable depuis le bastion (boucle locale, lien local ou adresse réservée).",
	RaisonNom:           "Le nom de cet équipement est introuvable : vérifier l'adresse sur la fiche de la cible et le DNS du serveur.",
	RaisonDelai:         "L'équipement ne répond pas dans le délai prévu : vérifier l'adresse, le port et le pare-feu.",
	RaisonRefusee:       "L'équipement refuse la connexion sur ce port : vérifier le port sur la fiche de la cible.",
	RaisonInjoignable:   "L'équipement est injoignable depuis le bastion : vérifier l'adresse et le réseau.",
	RaisonSansEpingle:   "Le certificat de cet équipement n'est pas encore épinglé : fiche de la cible, « Inspecter le certificat ».",
	RaisonAutreCert:     "L'équipement présente un autre certificat que celui épinglé. À vérifier auprès de son responsable avant de l'épingler.",
	RaisonSansCert:      "L'équipement n'a présenté aucun certificat.",
	RaisonPasTLS:        "L'équipement ne répond pas en HTTPS sur ce port : vérifier le port, ou déclarer la cible en HTTP.",
	RaisonTLS:           "L'équipement refuse la liaison HTTPS proposée. Le bastion exige TLS 1.2 au minimum.",
	RaisonCoupee:        "L'équipement a fermé la connexion sans répondre : vérifier HTTP ou HTTPS et le port, puis réessayer.",
	RaisonParNom:        "L'équipement refuse l'adresse employée (réponse 421) : déclarer la cible par son nom, celui que l'équipement attend, et non par son adresse IP.",
	RaisonAutreConsole:  "Cette adresse est celle d'un autre équipement : ouvrir la console depuis « Mes accès ».",
	RaisonAutreSite:     "Requête partie d'une autre page que cette console : elle n'a pas été transmise à l'équipement.",
	RaisonIncomprise:    "L'équipement ne répond pas comme prévu : vérifier HTTP ou HTTPS, et le port.",
	RaisonEnvoiCourriel: "L'envoi du code par e-mail a échoué : prévenir l'administrateur.",
}

// Texte rend le message d'un code connu, vide sinon.
func (r Raison) Texte() string { return raisons[r] }
func (r Raison) Error() string { return raisons[r] }

// repondreRaison répond au portail par un message de la liste.
func repondreRaison(w http.ResponseWriter, code int, r Raison) {
	reply(w, code, map[string]string{"error": r.Texte(), "raison": string(r)})
}

// refusCible garde, à côté du message court affiché pour une session VNC ou SSH, la raison détaillée
// employée par les consoles web.
type refusCible struct {
	rfb.Refused
	raison Raison
}

func (e refusCible) Unwrap() error { return e.Refused }

// raisonConnexion classe l'échec d'une connexion TCP.
func raisonConnexion(err error) Raison {
	var n net.Error
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return RaisonRefusee
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &n) && n.Timeout():
		return RaisonDelai
	}
	return RaisonInjoignable
}

// connexionCoupee dit si l'autre bout a raccroché.
func connexionCoupee(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE)
}

// raisonWeb classe l'échec d'un échange avec une console web.
func raisonWeb(err error) Raison {
	var r Raison
	var cible refusCible
	var entete tls.RecordHeaderError
	var op *net.OpError
	var n net.Error
	switch {
	case errors.As(err, &r):
		return r
	case errors.As(err, &cible):
		return cible.raison
	case errors.Is(err, confiance.ErrVide):
		return RaisonSansEpingle
	case errors.Is(err, confiance.ErrInconnu):
		return RaisonAutreCert
	case errors.Is(err, confiance.ErrSansCert):
		return RaisonSansCert
	case errors.As(err, &entete):
		return RaisonPasTLS
	case errors.As(err, &op) && op.Op == "remote error": // alerte TLS envoyée par l'équipement
		return RaisonTLS
	case connexionCoupee(err):
		return RaisonCoupee
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &n) && n.Timeout():
		return RaisonDelai
	}
	return RaisonIncomprise
}

// messageWeb rend le texte à montrer quand une requête de console échoue.
func messageWeb(err error) string {
	var ailleurs renvoi
	if errors.As(err, &ailleurs) {
		return string(ailleurs)
	}
	return raisonWeb(err).Texte()
}

// direWeb répond au navigateur, dans la console, par un texte simple jamais gardé en cache.
func direWeb(w http.ResponseWriter, code int, texte string) {
	w.Header().Set("Cache-Control", "no-store")
	http.Error(w, texte, code)
}
