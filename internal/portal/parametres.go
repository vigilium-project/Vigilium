package portal

import (
	"fmt"
	"log/slog"
	"net/http"
)

// parametresPage affiche les réglages réservés à l'administrateur complet. La plage en vigueur est
// demandée à la passerelle : elle seule connaît BASTION_RESEAUX et peut vérifier le sceau.
func (p *Portal) parametresPage(c *req) error { return c.parametres(nil) }

// parametres affiche la page. lu porte l'adresse et le certificat de TeamPass qui viennent d'être lus, à
// comparer avant de les enregistrer.
func (c *req) parametres(lu map[string]any) error {
	fr, err := c.frais()
	if err != nil {
		return err
	}
	code, plage, err := c.call("/plage", map[string]any{})
	if err != nil {
		slog.Error("lecture de la plage des équipements", "err", err)
	}
	if err != nil || code != http.StatusOK {
		plage = nil
	}
	lue := plage != nil
	d := map[string]any{"reseaux": "", "interface": false, "alteree": false, "totale": false}
	for k := range d {
		if v, ok := plage[k]; ok {
			d[k] = v
		}
	}
	code, t, err := c.call("/coffre", map[string]any{})
	if err != nil {
		slog.Error("lecture des réglages de TeamPass", "err", err)
	}
	if err != nil || code != http.StatusOK {
		t = nil
	}
	coffre := map[string]any{"actif": false, "url": "", "empreinte": "", "reseaux": "", "login": "", "regle": false, "altere": false, "lu": false, "expire": int64(0)}
	for _, source := range []map[string]any{t, lu} {
		for k := range coffre {
			if v, ok := source[k]; ok {
				coffre[k] = v
			}
		}
	}
	pourquoi, err := c.etatAdresses()
	if err != nil {
		return err
	}
	// Réglages du collecteur syslog distant (non secrets : état, hôte, port, certificat, curseur). La
	// passerelle seule les écrit ; ici, simple lecture pour afficher la section « Journal distant ».
	s, err := c.one(`SELECT enabled,host,port,ca_cert,envoye FROM syslog WHERE id=1`)
	if err != nil {
		return err
	}
	return c.render("parametres", "parametres", "Paramètres", "Réglages du bastion.", map[string]any{"Plage": d, "Lue": lue, "Frais": fr,
		"Commune": pourquoi, "Consoles": c.p.consoleHost, "Coffre": coffre, "CoffreLu": t != nil, "S": s})
}

// plagePost relaie la plage des équipements à la passerelle, qui seule la valide, exige le facteur
// frais, la scelle et l'écrit.
func (p *Portal) plagePost(c *req) error {
	code, out, err := c.call("/plage/save", map[string]any{"Reseaux": c.f("reseaux"), "Code": c.f("code"), "Facteur": c.f("facteur")})
	if err != nil {
		return err
	}
	switch reseaux, _ := out["reseaux"].(string); {
	case code != http.StatusOK:
		c.say(fmt.Sprintf("Plage non enregistrée : %v.", out["error"]), true)
	case reseaux == "":
		c.say("Plage vidée : les consoles web sont refusées.", false)
	default:
		c.say("Plage des équipements enregistrée : "+reseaux+".", false)
	}
	http.Redirect(c.w, c.r, "/parametres", http.StatusSeeOther)
	return nil
}

// raison rend la cause donnée par la passerelle, ou un texte général.
func raison(out map[string]any, defaut string) string {
	if e, _ := out["error"].(string); e != "" {
		return e
	}
	return defaut
}

// coffrePost lit le certificat de TeamPass pour le montrer, ou relaie les réglages à la passerelle : elle seule
// les contrôle, exige le facteur frais, scelle le mot de passe et la clé d'API, et les écrit.
func (p *Portal) coffrePost(c *req) error {
	if c.f("do") == "inspecter" {
		code, out, err := c.call("/coffre/inspecter", map[string]any{"URL": c.f("url"), "Reseaux": c.f("reseaux")})
		if err != nil {
			return err
		}
		if code != http.StatusOK {
			c.say("Certificat non lu : "+raison(out, "TeamPass ne répond pas")+".", true)
			http.Redirect(c.w, c.r, "/parametres#coffre", http.StatusSeeOther)
			return nil
		}
		expire, _ := out["expire"].(float64)
		return c.parametres(map[string]any{"lu": true, "url": out["url"], "reseaux": out["reseaux"], "empreinte": out["empreinte"],
			"expire": int64(expire), "login": c.f("login"), "actif": c.on("actif")})
	}
	code, out, err := c.call("/coffre/save", map[string]any{"Actif": c.on("actif"), "URL": c.f("url"), "Reseaux": c.f("reseaux"),
		"Empreinte": c.f("empreinte"), "Login": c.f("login"), "MotDePasse": c.r.PostFormValue("motdepasse"), "Cle": c.r.PostFormValue("cle"),
		"Code": c.f("code"), "Facteur": c.f("facteur")})
	if err != nil {
		return err
	}
	if code != http.StatusOK {
		c.say("Réglages de TeamPass non enregistrés : "+raison(out, "refusés")+".", true)
	} else if n, _ := out["liens"].(float64); n > 0 {
		c.say(fmt.Sprintf("Réglages de TeamPass enregistrés. L'adresse a changé : %d équipement(s) à relier de nouveau à leur fiche, leur accès est refusé d'ici là.", int(n)), true)
	} else {
		c.say("Réglages de TeamPass enregistrés. Lancez l'essai pour les vérifier.", false)
	}
	http.Redirect(c.w, c.r, "/parametres#coffre", http.StatusSeeOther)
	return nil
}

// coffreTester lance un essai réel et dit ce qui a été obtenu. Un mot de passe lu n'est jamais rendu.
func (p *Portal) coffreTester(c *req) error {
	code, out, err := c.call("/coffre/tester", map[string]any{"Fiche": c.num("fiche"), "Code": c.f("code"), "Facteur": c.f("facteur")})
	if err != nil {
		return err
	}
	if code != http.StatusOK {
		c.say("Essai de TeamPass en échec : "+raison(out, "TeamPass ne répond pas")+".", true)
	} else if c.num("fiche") > 0 {
		c.say(fmt.Sprintf("TeamPass répond (%v). Fiche lue : « %v », identifiant « %v ».", out["echange"], out["fiche"], out["login"]), false)
	} else {
		c.say(fmt.Sprintf("TeamPass %v répond et accepte le compte du bastion (%v).", out["version"], out["echange"]), false)
	}
	http.Redirect(c.w, c.r, "/parametres#coffre", http.StatusSeeOther)
	return nil
}
