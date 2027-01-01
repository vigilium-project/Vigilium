package portal

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"fmt"
	"time"
)

// Rapport de conformité : sur une période, un récapitulatif des accès, refus, connexions, codes
// d'authentification et déblocages, ventilé par personne. Seuls des événements réels du journal sont
// comptés, aucun inventé. La table d'audit n'a pas de colonne « cible » (le nom de l'équipement est noyé
// dans le détail), donc la ventilation se fait par personne (colonne actor), pas par équipement.
//
// Ces fragments SQL, sans aucune donnée venue de la personne, nomment les événements une seule fois pour
// que la page et l'export comptent exactement la même chose.
const (
	confConnOK    = `event='connexion.ouverte'`
	confConnKO    = `event='connexion.refusee'`
	confMFA       = `event='connexion.code_envoye'`
	confSessions  = `event IN ('session.ouverte','session.ssh.ouverte','session.web.ouverte')`
	confRefus     = `event IN ('acces.refuse','session.refusee','session.ssh.refusee','session.web.refusee','session.echec','session.ssh.echec')`
	confDeblocage = `event='acces.debloque'`
)

// periodesConf : les fenêtres proposées. Le trimestre est le défaut, au pas de la revue trimestrielle.
var periodesConf = []choixJournal{
	{cle: "30j", nom: "30 jours", duree: 30 * 24 * time.Hour},
	{cle: "3m", nom: "3 mois", duree: 91 * 24 * time.Hour},
	{cle: "12m", nom: "12 mois", duree: 365 * 24 * time.Hour},
}

func periodeConf(cle string) choixJournal {
	for _, x := range periodesConf {
		if x.cle == cle {
			return x
		}
	}
	return periodesConf[1] // défaut : le trimestre
}

// recapConf rend le récapitulatif global et la ventilation par personne, sur la période depuis -> maintenant.
// Le premier numéro de la période, lu dans l'index des dates, évite de remonter tout le journal.
func (p *Portal) recapConf(c *req, depuis int64) (global row, parPersonne []row, err error) {
	cond := `+ts>=? AND id>=(SELECT min(+id) FROM audit WHERE ts>=?)`
	a := []any{depuis, depuis}
	compte := func(e string) string { return "coalesce(sum(CASE WHEN " + e + " THEN 1 ELSE 0 END),0)" }
	global, err = c.one(`SELECT `+compte(confConnOK)+` AS conn_ok,`+compte(confConnKO)+` AS conn_ko,`+
		compte(confMFA)+` AS mfa,`+compte(confSessions)+` AS sessions,`+compte(confRefus)+` AS refus,`+
		compte(confDeblocage)+` AS deblocages FROM audit WHERE `+cond, a...)
	if err != nil {
		return nil, nil, err
	}
	gens, err := c.rows(`SELECT actor,`+compte(confSessions)+` AS sessions,`+compte(confRefus)+` AS refus,`+
		compte(confDeblocage)+` AS deblocages FROM audit WHERE `+cond+
		` GROUP BY actor ORDER BY sessions DESC, refus DESC, actor LIMIT 1000`, a...)
	if err != nil {
		return nil, nil, err
	}
	// On ne garde que les personnes ayant au moins un accès, refus ou déblocage : celles qui n'ont produit
	// que des connexions n'ont rien à montrer dans un tableau d'accès.
	for _, r := range gens {
		if r["sessions"].(int64)+r["refus"].(int64)+r["deblocages"].(int64) > 0 {
			parPersonne = append(parPersonne, r)
		}
	}
	return global, parPersonne, nil
}

func (p *Portal) conformitePage(c *req) error {
	per := periodeConf(c.r.URL.Query().Get("periode"))
	depuis := time.Now().Add(-per.duree).Unix()
	global, gens, err := p.recapConf(c, depuis)
	if err != nil {
		return err
	}
	var puces []puce
	for _, x := range periodesConf {
		puces = append(puces, puce{x.nom, "/conformite?periode=" + x.cle, x.cle == per.cle})
	}
	return c.render("conformite", "conformite", "Rapport de conformité",
		"Sur la période choisie : accès, refus, authentification et déblocages, par personne.",
		map[string]any{
			"Recap": global, "Gens": gens, "Periode": per.nom, "PeriodeCle": per.cle,
			"Periodes": puces, "Depuis": time.Unix(depuis, 0).Format("02/01/2006"),
		})
}

// conformiteExport envoie le rapport en CSV. Le fichier, petit, est construit une fois : son empreinte
// SHA-256 est inscrite au journal avant l'envoi, sans quoi rien ne part. Point-virgule et marque UTF-8 :
// ce qu'un tableur en français ouvre sans réglage.
func (p *Portal) conformiteExport(c *req) error {
	per := periodeConf(c.f("periode"))
	depuis := time.Now().Add(-per.duree).Unix()
	global, gens, err := p.recapConf(c, depuis)
	if err != nil {
		return err
	}
	var buf bytes.Buffer
	b := bufio.NewWriter(&buf)
	b.WriteString("\ufeff")
	fmt.Fprintf(b, "Rapport de conformité Vigilium\r\nPériode;%s (depuis le %s)\r\nGénéré le (UTC);%s\r\n\r\n",
		per.nom, time.Unix(depuis, 0).Format("02/01/2006"), time.Now().UTC().Format(time.RFC3339))
	b.WriteString("Récapitulatif;Nombre\r\n")
	for _, x := range []struct {
		nom string
		n   any
	}{
		{"Connexions au portail réussies", global["conn_ok"]},
		{"Connexions au portail refusées", global["conn_ko"]},
		{"Codes d'authentification e-mail envoyés", global["mfa"]},
		{"Sessions ouvertes (VNC, SSH, console web)", global["sessions"]},
		{"Accès aux cibles refusés", global["refus"]},
		{"Déblocages exceptionnels hors plage", global["deblocages"]},
	} {
		fmt.Fprintf(b, "%s;%d\r\n", x.nom, x.n)
	}
	b.WriteString("\r\nPersonne;Sessions ouvertes;Accès refusés;Déblocages hors plage\r\n")
	for _, r := range gens {
		fmt.Fprintf(b, "%s;%d;%d;%d\r\n", celluleCSV(r["actor"].(string)), r["sessions"], r["refus"], r["deblocages"])
	}
	if err := b.Flush(); err != nil {
		return err
	}
	data := buf.Bytes()
	if err := c.audit("conformite.exporte", fmt.Sprintf("période %s, %d personnes, SHA-256 %x", per.nom, len(gens), sha256.Sum256(data))); err != nil {
		return err
	}
	e := c.w.Header()
	e.Set("Content-Type", "text/csv; charset=utf-8")
	e.Set("Content-Disposition", `attachment; filename="conformite-`+time.Now().Format("20060102-150405")+`.csv"`)
	e.Set("Content-Length", fmt.Sprint(len(data)))
	_, _ = c.w.Write(data)
	return nil
}
