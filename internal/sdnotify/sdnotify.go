// Package sdnotify parle au gestionnaire systemd par sa socket d'avertissement.
//
// Sans systemd (variable NOTIFY_SOCKET absente), chaque appel ne fait rien : les
// tests, le mode essai et les commandes de console ne sont pas touchés. Aucune
// dépendance externe : une simple socket Unix datagramme suffit.
package sdnotify

import (
	"context"
	"net"
	"os"
	"strconv"
	"time"
)

// notify envoie un état à systemd. Renvoie false si rien n'a pu être envoyé.
func notify(state string) bool {
	addr := os.Getenv("NOTIFY_SOCKET")
	if addr == "" {
		return false
	}
	if addr[0] == '@' { // espace de noms abstrait : octet nul en tête
		addr = "\x00" + addr[1:]
	}
	c, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: addr, Net: "unixgram"})
	if err != nil {
		return false
	}
	defer c.Close()
	_, err = c.Write([]byte(state))
	return err == nil
}

// Ready annonce que le service est opérationnel. Utile si l'unité passe un jour
// en Type=notify ; ignoré sans effet par les autres types.
func Ready() { notify("READY=1\nSTATUS=prêt") }

// Watchdog bat la montre du chien de garde tant que le contexte vit, à la moitié
// du délai fixé par systemd (WATCHDOG_USEC). Si aucun chien de garde n'est
// configuré, la fonction se retire aussitôt sans rien émettre.
func Watchdog(ctx context.Context) {
	usec, _ := strconv.Atoi(os.Getenv("WATCHDOG_USEC"))
	if usec <= 0 {
		return
	}
	every := time.Duration(usec) * time.Microsecond / 2
	if every < time.Second {
		every = time.Second
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			notify("WATCHDOG=1")
		}
	}
}
