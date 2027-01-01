// Négociation VeNCrypt (type de sécurité RFB 19) : met la connexion vers la cible à niveau en
// TLS, de façon facultative, avant l'authentification VNC. Écrit à partir de la spécification
// VeNCrypt (berrange.com/~dan/vencrypt.txt) et de rfbproto.rst §6.2.19 ; aucun code tiers repris.
//
// Sécurité : seuls les sous-types X509 sont acceptés, car la cible y présente un vrai certificat
// X.509 que l'appelant épingle via Options.TLS. Les sous-types « TLS » (certificat anonyme, cible
// non authentifiée) et « Plain » (sans chiffrement) sont refusés : sans authentification de la
// cible, le tunnel resterait vulnérable à un homme du milieu (invariant 2 de sécurité : épinglage
// d'empreinte, refus par défaut).
package rfb

import (
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"slices"
)

const (
	secVeNCrypt = 19

	// Sous-types VeNCrypt 0.2 (valeurs U32). On n'accepte que les deux sous-types X509, où la
	// cible prouve son identité par un certificat que l'appelant épingle.
	vncryptX509None = 260
	vncryptX509Vnc  = 261
)

// negocierVeNCrypt exécute le sous-protocole VeNCrypt 0.2 après que la passerelle a retenu le
// type de sécurité 19. Elle rend la connexion TLS à utiliser pour toute la suite et le type de
// sécurité VNC interne (secNone ou secVNC) que l'appelant doit ensuite traiter. o.TLS porte la
// politique d'épinglage du certificat de la cible et ne doit pas être nil.
func negocierVeNCrypt(c net.Conn, o Options) (net.Conn, byte, error) {
	// 1. Version : le serveur propose sa version maximale (major, minor).
	var v [2]byte
	if _, err := io.ReadFull(c, v[:]); err != nil {
		return nil, 0, err
	}
	if v[0] != 0 || v[1] < 2 {
		c.Write([]byte{0, 0}) // 0.0 = abandon
		return nil, 0, Refused{"le poste propose une version VeNCrypt non gérée"}
	}
	// 2. On choisit la version 0.2.
	if _, err := c.Write([]byte{0, 2}); err != nil {
		return nil, 0, err
	}
	// 3. Acquittement de version : 0 = accepté.
	var b [1]byte
	if _, err := io.ReadFull(c, b[:]); err != nil {
		return nil, 0, err
	}
	if b[0] != 0 {
		return nil, 0, Refused{"le poste a refusé la version VeNCrypt"}
	}
	// 4. Liste des sous-types : un octet de compte, puis autant d'entiers U32 big-endian.
	if _, err := io.ReadFull(c, b[:]); err != nil {
		return nil, 0, err
	}
	if b[0] == 0 {
		return nil, 0, Refused{"le poste ne propose aucun sous-type VeNCrypt"}
	}
	liste := make([]byte, int(b[0])*4)
	if _, err := io.ReadFull(c, liste); err != nil {
		return nil, 0, err
	}
	dispo := make(map[uint32]bool, b[0])
	for i := 0; i < int(b[0]); i++ {
		dispo[binary.BigEndian.Uint32(liste[i*4:])] = true
	}
	// 5. Choix : uniquement un sous-type X509 (certificat épinglé). On préfère X509Vnc quand un
	// mot de passe est disponible, sinon X509None.
	var choix uint32
	var interne byte
	switch {
	case o.Password != "" && dispo[vncryptX509Vnc]:
		choix, interne = vncryptX509Vnc, secVNC
	case dispo[vncryptX509None]:
		choix, interne = vncryptX509None, secNone
	case dispo[vncryptX509Vnc]:
		choix, interne = vncryptX509Vnc, secVNC
	default:
		return nil, 0, Refused{"le poste ne propose pas de chiffrement VeNCrypt avec certificat (X509) ; les modes sans authentification de la cible sont refusés"}
	}
	if err := binary.Write(c, binary.BigEndian, choix); err != nil {
		return nil, 0, err
	}
	// 6. Acquittement du sous-type (présent pour les sous-types TLS et X509) : non nul = continuer.
	if _, err := io.ReadFull(c, b[:]); err != nil {
		return nil, 0, err
	}
	if b[0] == 0 {
		return nil, 0, Refused{"le poste a refusé le chiffrement VeNCrypt demandé"}
	}
	// 7. Poignée de main TLS : o.TLS authentifie la cible par son certificat épinglé. Tout le
	// trafic qui suit passe par ce canal chiffré.
	tc := tls.Client(c, o.TLS)
	if err := tc.Handshake(); err != nil {
		return nil, 0, err
	}
	return tc, interne, nil
}

// InspecterVeNCrypt exécute la poignée RFB puis le sous-protocole VeNCrypt d'une cible VNC jusqu'à
// la poignée de main TLS, en utilisant la configuration tlsCfg fournie par l'appelant, sans
// poursuivre la session VNC. Elle sert à l'inspection du certificat avant épinglage (confiance à la
// première vue) : l'appelant passe une configuration d'inspection (qui capture le certificat
// présenté puis interrompt la poignée) et récupère le certificat par son propre rappel de capture.
// La politique TLS (y compris l'acceptation d'un certificat encore inconnu) reste donc entièrement
// du ressort de l'appelant ; ce paquet ne fixe aucune politique. La connexion c n'est pas fermée.
func InspecterVeNCrypt(c net.Conn, tlsCfg *tls.Config) error {
	var ver [12]byte
	if _, err := io.ReadFull(c, ver[:]); err != nil {
		return err
	}
	var major, minor int
	if n, _ := fmt.Sscanf(string(ver[:]), "RFB %03d.%03d\n", &major, &minor); n != 2 || major != 3 || minor < 7 {
		return Refused{"le serveur VNC utilise une version de protocole trop ancienne"}
	}
	if minor > 8 {
		minor = 8
	}
	if _, err := fmt.Fprintf(c, "RFB 003.%03d\n", minor); err != nil {
		return err
	}
	var n [1]byte
	if _, err := io.ReadFull(c, n[:]); err != nil {
		return err
	}
	if n[0] == 0 {
		return Refused{"connexion refusée par le poste : " + readReason(c)}
	}
	types := make([]byte, n[0])
	if _, err := io.ReadFull(c, types); err != nil {
		return err
	}
	if !slices.Contains(types, secVeNCrypt) {
		return Refused{"le poste ne propose pas le chiffrement VeNCrypt"}
	}
	if _, err := c.Write([]byte{secVeNCrypt}); err != nil {
		return err
	}
	_, _, err := negocierVeNCrypt(c, Options{TLS: tlsCfg})
	return err
}
