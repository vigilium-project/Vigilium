package portal

import (
	"fmt"
	"log/slog"
	"net/http"
)

// parametresPage affiche les réglages réservés à l'administrateur complet. La plage en vigueur est
// demandée à la passerelle : elle seule connaît BASTION_RESEAUX et peut vérifier le sceau.
func (p *Portal) parametresPage(c *req) error {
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
	pourquoi, err := c.etatAdresses()
	if err != nil {
		return err
	}
	return c.render("parametres", "parametres", "Paramètres", "Réglages du bastion.", map[string]any{"Plage": d, "Lue": lue, "Frais": fr,
		"Commune": pourquoi, "Consoles": p.consoleHost})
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
		c.say("Plage vidée : les consoles web sans compte sont refusées.", false)
	default:
		c.say("Plage des équipements enregistrée : "+reseaux+".", false)
	}
	http.Redirect(c.w, c.r, "/parametres", http.StatusSeeOther)
	return nil
}
