package portal

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/vigilium-project/vigilium/internal/echange"
)

// verif est un point contrôlé, affiché sur la page « Mise à jour ». Etat vaut ok, info, attention (à
// surveiller) ou defaut (à corriger) ; Faire dit quoi faire quand ce n'est pas bon.
type verif struct {
	Etat    string `json:"etat"`
	Nom     string `json:"nom"`
	Constat string `json:"constat"`
	Faire   string `json:"faire"`
}

// verifsServeur est le résultat de deploy/scripts/verifier-bastion.sh, écrit en root par
// bastion-verifs.service. Le portail n'a pas le droit de contrôler le système : il ne fait que lire.
type verifsServeur struct {
	Calcule int64   `json:"calcule"`
	Points  []verif `json:"points"`
}

// Un vieux résultat ne prouve plus rien : trois passages manqués de chaque minuteur, et il est ignoré.
const (
	verifsPerimees    = 45 * time.Minute
	correctifsPerimes = 3 * 24 * time.Hour
)

// verifsServeur rend nil si le résultat est absent, illisible ou trop vieux.
func (p *Portal) verifsServeur() *verifsServeur {
	b, err := os.ReadFile(p.Verifs)
	if err != nil {
		return nil
	}
	var v verifsServeur
	if json.Unmarshal(b, &v) != nil || len(v.Points) == 0 || time.Since(time.Unix(v.Calcule, 0)) > verifsPerimees {
		return nil
	}
	return &v
}

// verifs réunit ce que le portail constate lui-même et ce que le serveur a contrôlé. Un contrôle
// impossible est signalé, jamais passé sous silence.
func (p *Portal) verifs(c *req) ([]verif, error) {
	var l []verif
	ajouter := func(etat, nom, constat, faire string) { l = append(l, verif{etat, nom, constat, faire}) }

	serveur := p.verifsServeur()
	if serveur != nil {
		l = append(l, serveur.Points...)
	} else {
		ajouter("attention", "Contrôle du serveur", "aucun résultat récent : heure, services, sauvegarde et dépendances ne sont pas vérifiés",
			"Sur le serveur : sudo systemctl enable --now bastion-verifs.timer && sudo systemctl start bastion-verifs")
	}

	affaibli := echange.Affaibli(os.Getenv("GODEBUG"))
	if code, out, err := c.call("/stockage", map[string]any{}); err != nil || code != 200 {
		ajouter("defaut", "Passerelle", "elle ne répond pas au portail", "Sur le serveur : sudo systemctl status bastion-gateway")
	} else {
		ajouter("ok", "Passerelle", "elle répond au portail", "")
		if a, _ := out["affaibli"].(string); a != "" && !strings.Contains(affaibli, a) {
			affaibli = strings.TrimPrefix(affaibli+", "+a, ", ")
		}
	}
	if affaibli != "" {
		ajouter("defaut", "Réglage du chiffrement", "la variable GODEBUG affaiblit TLS : "+affaibli, "La retirer des services bastion-gateway et bastion-portal, puis les redémarrer")
	}
	if c.r.TLS != nil {
		ajouter("info", "Chiffrement de votre connexion", echange.Phrase(echange.TLS(*c.r.TLS)), "")
	}

	switch ch := p.state(); {
	case ch.At.IsZero():
		ajouter("info", "Journal d'audit", "contrôle en cours", "")
	case !ch.OK:
		ajouter("defaut", "Journal d'audit", "la chaîne est rompue : une ligne a été modifiée ou retirée", "Traiter comme un incident de sécurité : ne rien effacer, prévenir le responsable")
	default:
		ajouter("ok", "Journal d'audit", "intact", "")
	}

	if p.CertExpiry != nil {
		web, err := c.one(`SELECT count(*) AS n FROM machines WHERE kind='web'`)
		if err != nil {
			return nil, err
		}
		l = append(l, p.verifCertificat(web["n"] != int64(0)))
		if web["n"] != int64(0) {
			pourquoi, err := c.etatAdresses()
			if err != nil {
				return nil, err
			}
			if pourquoi == "" {
				ajouter("ok", "Adresses des consoles web", "une par équipement", "")
			} else {
				ajouter("info", "Adresses des consoles web", "une seule pour tous les équipements, donc une console ouverte à la fois : "+pourquoi, "Détail : page Paramètres")
			}
		}
	}

	// Comptes dont le code e-mail est le SEUL 2e facteur : sans serveur d'envoi utilisable, ils ne
	// peuvent plus se connecter. On ne le signale que s'il existe de tels comptes.
	seul, err := c.one(`SELECT count(*) AS n FROM users WHERE mfa_kind='email'`)
	if err != nil {
		return nil, err
	}
	if n, _ := seul["n"].(int64); n > 0 {
		s, err := c.one(`SELECT enabled,host,sender FROM smtp WHERE id=1`)
		if err != nil {
			return nil, err
		}
		en, _ := s["enabled"].(int64)
		host, _ := s["host"].(string)
		sender, _ := s["sender"].(string)
		if en == 1 && host != "" && sender != "" {
			ajouter("ok", "Serveur de courriel", fmt.Sprintf("configuré : les %d compte(s) à code e-mail peuvent recevoir leur code", n), "")
		} else {
			ajouter("defaut", "Serveur de courriel",
				fmt.Sprintf("%d compte(s) n'ont que le code e-mail comme 2e facteur, mais le serveur d'envoi n'est pas configuré : ces personnes ne peuvent plus se connecter", n),
				"Configurer l'envoi sur la page Réglages SMTP, ou donner un autre 2e facteur à ces comptes")
		}
	}

	if m := p.majSysteme(); m == nil || time.Since(time.Unix(m.Calcule, 0)) > correctifsPerimes {
		ajouter("attention", "Correctifs Ubuntu", "aucun décompte récent",
			"Sur le serveur : sudo systemctl enable --now bastion-maj.timer && sudo systemctl start bastion-maj")
	} else if m.Securite > 0 {
		ajouter("attention", "Correctifs Ubuntu", fmt.Sprintf("%d de sécurité en attente", m.Securite), "Les installer : sudo apt update && sudo apt full-upgrade")
	} else {
		ajouter("ok", "Correctifs Ubuntu", "aucun correctif de sécurité en attente", "")
	}

	for i := range l {
		if v := l[i].Etat; v != "ok" && v != "info" && v != "defaut" {
			l[i].Etat = "attention"
		}
	}
	return l, nil
}

// verifCertificat contrôle la date et les noms du certificat servi. Sans le nom de la console, une
// console web s'ouvre sur un avertissement du navigateur.
func (p *Portal) verifCertificat(consoles bool) verif {
	const nom = "Certificat du portail"
	exp := p.CertExpiry()
	jours := int(time.Until(exp).Hours() / 24)
	renouveler := "Le renouveler, puis : sudo systemctl restart bastion-portal"
	switch {
	case exp.IsZero():
		return verif{"attention", nom, "date d'expiration inconnue", ""}
	case time.Now().After(exp):
		return verif{"defaut", nom, "expiré depuis le " + exp.Format("02/01/2006"), renouveler}
	}
	if p.CertCouvre != nil {
		noms := []string{p.host}
		if consoles {
			noms = append(noms, p.consoleHost)
		}
		for _, n := range noms {
			if !p.CertCouvre(n) {
				return verif{"defaut", nom, "il ne couvre pas le nom " + n, "Demander un certificat qui contient tous les noms du bastion"}
			}
		}
	}
	if jours < 30 {
		return verif{"attention", nom, fmt.Sprintf("expire dans %d jours", jours), renouveler}
	}
	return verif{"ok", nom, "valable jusqu'au " + exp.Format("02/01/2006"), ""}
}

// alerteVerifs rend la phrase du bandeau pour les points à corriger sur le serveur, ou rien.
func (p *Portal) alerteVerifs() string {
	v := p.verifsServeur()
	if v == nil {
		return ""
	}
	var noms []string
	for _, x := range v.Points {
		if x.Etat == "defaut" {
			noms = append(noms, x.Nom)
		}
	}
	if len(noms) == 0 {
		return ""
	}
	return "À corriger sur le serveur : " + strings.Join(noms, ", ") + " (détail : page Mise à jour)."
}
