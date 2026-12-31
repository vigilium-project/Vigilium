// Package ssh porte la vérification de la clé d'hôte des cibles SSH, par magasin de clés
// connues PAR machine. C'est la première brique de l'accès SSH à travers le bastion ; le
// client SSH et le relais du terminal viendront ensuite (voir plan-ssh-cibles.md).
//
// La vérification de la clé d'hôte est TOUJOURS active : sur un bastion, c'est la seule
// barrière contre l'usurpation de la cible (homme du milieu sur le réseau cible). On
// n'utilise JAMAIS ssh.InsecureIgnoreHostKey.
package ssh

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	gossh "golang.org/x/crypto/ssh"
)

var (
	// ErrCleChangee : la clé d'hôte présentée ne correspond pas à la clé épinglée pour cette
	// machine. La connexion est refusée (soupçon d'homme du milieu ou de réinstallation de la
	// cible) ; l'administrateur ré-épingle explicitement après vérification.
	ErrCleChangee = errors.New("clé d'hôte différente de la clé épinglée pour cette machine")
	// ErrDejaEpinglee : une clé est déjà épinglée pour cette machine (course entre deux
	// premières connexions). L'appelant relit la clé épinglée et la compare.
	ErrDejaEpinglee = errors.New("clé d'hôte déjà épinglée")
)

// Store conserve une clé d'hôte SSH épinglée par machine : confiance à la première connexion
// puis épinglage (TOFU-then-pin), ou clé épinglée d'avance.
type Store interface {
	// Known rend la clé épinglée (format wire SSH, PublicKey.Marshal) pour une machine, ou
	// ok=false si aucune clé n'est encore épinglée.
	Known(ctx context.Context, machineID int64) (key []byte, ok bool, err error)
	// Pin épingle la clé à la première connexion. Il n'écrase JAMAIS une clé déjà épinglée :
	// si une clé existe déjà (course entre deux connexions), il rend ErrDejaEpinglee.
	Pin(ctx context.Context, machineID int64, algo string, key []byte, fp string, now time.Time) error
}

// VerifierCle rend un ssh.HostKeyCallback qui épingle la clé d'hôte à la première connexion
// vers machineID (TOFU) puis exige qu'elle corresponde exactement, octet pour octet, à chaque
// connexion suivante. Toute différence refuse la connexion (ErrCleChangee). En cas d'erreur du
// magasin, la connexion est refusée : jamais d'acceptation par défaut. audit journalise
// (best-effort) l'épinglage et les refus ; il peut être nil.
func VerifierCle(ctx context.Context, store Store, machineID int64, nom string, audit func(event, detail string)) gossh.HostKeyCallback {
	if audit == nil {
		audit = func(string, string) {}
	}
	return func(_ string, _ net.Addr, key gossh.PublicKey) error {
		presente := key.Marshal()
		fp := gossh.FingerprintSHA256(key)
		connue, ok, err := store.Known(ctx, machineID)
		if err != nil {
			return fmt.Errorf("vérification de la clé d'hôte de %s : %w", nom, err)
		}
		if !ok {
			// TOFU : première connexion, on épingle.
			switch err := store.Pin(ctx, machineID, key.Type(), presente, fp, time.Now()); {
			case err == nil:
				audit("ssh.cle_epinglee", fmt.Sprintf("%s : clé d'hôte épinglée (%s)", nom, fp))
				return nil
			case !errors.Is(err, ErrDejaEpinglee):
				return fmt.Errorf("épinglage de la clé d'hôte de %s : %w", nom, err)
			}
			// Course : une autre connexion a épinglé entre-temps. On relit et on compare.
			if connue, ok, err = store.Known(ctx, machineID); err != nil {
				return fmt.Errorf("vérification de la clé d'hôte de %s : %w", nom, err)
			}
			if !ok {
				return fmt.Errorf("clé d'hôte de %s introuvable après épinglage", nom)
			}
		}
		if subtle.ConstantTimeCompare(presente, connue) != 1 {
			audit("ssh.cle_refusee", fmt.Sprintf("%s : clé d'hôte présentée %s différente de la clé épinglée", nom, fp))
			return ErrCleChangee
		}
		return nil
	}
}

// DBStore est un Store sur la table ssh_host_keys (une clé épinglée par machine).
type DBStore struct{ DB *sql.DB }

func (s DBStore) Known(ctx context.Context, machineID int64) ([]byte, bool, error) {
	var key []byte
	err := s.DB.QueryRowContext(ctx, `SELECT key FROM ssh_host_keys WHERE machine_id=?`, machineID).Scan(&key)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return key, true, nil
}

func (s DBStore) Pin(ctx context.Context, machineID int64, algo string, key []byte, fp string, now time.Time) error {
	_, err := s.DB.ExecContext(ctx, `INSERT INTO ssh_host_keys(machine_id,algo,key,fingerprint,first_seen) VALUES(?,?,?,?,?)`,
		machineID, algo, key, fp, now.Unix())
	// machine_id est clé primaire : une clé déjà épinglée fait échouer la contrainte.
	if err != nil && strings.Contains(err.Error(), "constraint failed") {
		return ErrDejaEpinglee
	}
	return err
}

// LireCle rend la clé d'hôte que présente la cible, puis raccroche : aucun identifiant n'est envoyé, et la clé
// n'est ni acceptée ni retenue. conn est fermée dans tous les cas. Les algorithmes sont ceux d'une session,
// pour que ce soit la clé qu'une session verrait.
func LireCle(conn net.Conn, adresse string, anciens bool) (gossh.PublicKey, error) {
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(DelaiHandshake))
	var lue gossh.PublicKey
	cfg := &gossh.ClientConfig{HostKeyCallback: func(_ string, _ net.Addr, k gossh.PublicKey) error {
		lue = k
		return errors.New("clé lue")
	}}
	Regler(cfg, anciens)
	_, _, _, err := gossh.NewClientConn(conn, adresse, cfg)
	if lue == nil {
		return nil, fmt.Errorf("clé d'hôte non reçue : %w", err)
	}
	return lue, nil
}
