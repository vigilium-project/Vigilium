// Faux serveur SSH des captures d'écran et du parcours d'essai : il affiche une invite et des réponses
// écrites d'avance, et sert les fichiers d'un dossier d'essai par SFTP s'il est donné. Il n'exécute aucune
// commande et n'entre pas dans le binaire livré. usage : ssh ADRESSE MOT_DE_PASSE [DOSSIER]
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"log"
	"net"
	"os"
	"strings"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

const invite = "\x1b[1;32madmin@srv-fichiers-01\x1b[0m:\x1b[1;34m~\x1b[0m$ "

var reponses = map[string]string{
	"uptime": " 09:42:17 up 41 days,  2:11,  1 user,  load average: 0,08, 0,12, 0,09\n",
	"systemctl status smbd --no-pager": "\x1b[1;32m●\x1b[0m smbd.service - Samba SMB Daemon\n" +
		"     Loaded: loaded (/usr/lib/systemd/system/smbd.service; enabled; preset: enabled)\n" +
		"     Active: \x1b[1;32mactive (running)\x1b[0m since Sat 2026-11-14 07:30:51 CET; 1 month 10 days ago\n" +
		"   Main PID: 1184 (smbd)\n     Status: \"smbd: ready to serve connections...\"\n      Tasks: 9 (limit: 9430)\n     Memory: 38.2M\n",
	"df -h /srv /var": "Sys. de fichiers       Taille Utilisé Dispo Uti% Monté sur\n" +
		"/dev/mapper/vg0-srv      1,8T    1,1T  640G  64% /srv\n/dev/mapper/vg0-var       48G     11G   35G  24% /var\n",
}

func main() {
	if len(os.Args) != 3 && len(os.Args) != 4 {
		log.Fatal("usage : ssh ADRESSE MOT_DE_PASSE [DOSSIER]")
	}
	_, cle, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	hote, err := ssh.NewSignerFromSigner(cle)
	if err != nil {
		log.Fatal(err)
	}
	cfg := &ssh.ServerConfig{PasswordCallback: func(_ ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
		if string(p) != os.Args[2] {
			return nil, errors.New("refusé")
		}
		return nil, nil
	}}
	cfg.AddHostKey(hote)
	l, err := net.Listen("tcp", os.Args[1])
	if err != nil {
		log.Fatal(err)
	}
	for {
		c, err := l.Accept()
		if err != nil {
			log.Fatal(err)
		}
		go servir(c, cfg)
	}
}

func servir(c net.Conn, cfg *ssh.ServerConfig) {
	defer c.Close()
	_, canaux, demandes, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		log.Print(err)
		return
	}
	go ssh.DiscardRequests(demandes)
	for n := range canaux {
		canal, dem, err := n.Accept()
		if err != nil {
			return
		}
		go func() {
			for d := range dem {
				fichiers := d.Type == "subsystem" && string(d.Payload[4:]) == "sftp" && len(os.Args) == 4
				_ = d.Reply(d.Type == "pty-req" || d.Type == "shell" || d.Type == "window-change" || fichiers, nil)
				switch {
				case d.Type == "shell":
					go terminal(canal)
				case fichiers:
					go servirFichiers(canal, os.Args[3])
				}
			}
		}()
	}
}

func servirFichiers(c ssh.Channel, dossier string) {
	defer c.Close()
	s, err := sftp.NewServer(c, sftp.WithServerWorkingDirectory(dossier))
	if err != nil {
		log.Print(err)
		return
	}
	_ = s.Serve()
}

func terminal(c ssh.Channel) {
	defer c.Close()
	ecrire := func(s string) { _, _ = c.Write([]byte(strings.ReplaceAll(s, "\n", "\r\n"))) }
	ecrire("Bienvenue sur srv-fichiers-01\n\n" + invite)
	var ligne string
	b := make([]byte, 256)
	for {
		n, err := c.Read(b)
		if err != nil {
			return
		}
		for _, x := range string(b[:n]) {
			if x != '\r' {
				ligne += string(x)
				ecrire(string(x))
				continue
			}
			ecrire("\n" + reponses[ligne] + invite)
			ligne = ""
		}
	}
}
