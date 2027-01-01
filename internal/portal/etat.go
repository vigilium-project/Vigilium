package portal

// Mesures de l'état du bastion : passerelle, base, stockage, contrôle du serveur, certificats, chaîne du
// journal. Rien n'est supposé bon : un état sans contrôle réel et daté est dit inconnu.

import (
	"context"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"time"

	"github.com/vigilium-project/vigilium/internal/access"
	"github.com/vigilium-project/vigilium/internal/audit"
)

const (
	delaiMesure   = 2 * time.Second  // au-delà, la passerelle est dite indisponible : une page n'attend pas
	mesureVie     = 30 * time.Second // une mesure sert à tous ceux qui ont le droit de la lire
	echecVie      = 5 * time.Second  // une panne se recontrôle vite
	mesureCloche  = 10 * time.Minute // la cloche compte d'après la dernière mesure, sans jamais en déclencher une
	seuilCert     = 30 * 24 * time.Hour
	disqueAttente = 85 // % utilisés : à surveiller
	disqueDefaut  = 95 // % utilisés : à corriger
	disqueReserve = 2 << 30
)

// stockage est la réponse de la passerelle sur les enregistrements.
type stockage struct {
	Quand                 time.Time
	Octets, Libres, Total uint64
	Nombre, Manquants     int
	Jours                 int
	Sessions              []int64 // quelques sessions dont l'enregistrement manque
}

func (s *stockage) Utilise() int {
	if s.Total == 0 {
		return 0
	}
	return int(math.Round(float64(s.Total-min(s.Libres, s.Total)) * 100 / float64(s.Total)))
}

func (s *stockage) Etat() string {
	switch u := s.Utilise(); {
	case u >= disqueDefaut:
		return "bad"
	case u >= disqueAttente || s.Libres < disqueReserve:
		return "warn"
	}
	return "ok"
}

// mesure est un contrôle réel de la passerelle et de la base, à un instant. Stock vaut nil si la passerelle
// n'a pas donné ses chiffres : une ancienne valeur n'est jamais montrée à la place.
type mesure struct {
	Quand            time.Time
	Passerelle, Base bool
	Stock            *stockage
}

// lisSante dit si la personne peut lire la page Santé : tout ce qui vient d'une mesure le demande.
func (c *req) lisSante() bool {
	return c.perms["sessions"] >= access.View || c.perms["recordings"] >= access.View
}

// mesurer rend une mesure de moins de trente secondes. Une seule est prise à la fois, quel que soit le
// nombre de tableaux de bord ouverts. À n'appeler que pour une personne qui a lisSante.
func (c *req) mesurer() mesure {
	p := c.p
	p.mesureMu.Lock()
	defer p.mesureMu.Unlock()
	m := p.derniereMesure()
	vie := mesureVie
	if !m.Passerelle || !m.Base {
		vie = echecVie
	}
	if !m.Quand.IsZero() && time.Since(m.Quand) < vie {
		return m
	}
	// Une page fermée pendant la mesure ne doit pas la faire passer pour une panne auprès des autres.
	seul := *c
	seul.r = c.r.WithContext(context.WithoutCancel(c.ctx()))
	m = mesure{Quand: time.Now()}
	code, out, err := seul.callDelai("/stockage", map[string]any{}, delaiMesure)
	switch {
	case err != nil:
		slog.Warn("passerelle indisponible", "err", err)
	case code == http.StatusUnauthorized || code == http.StatusForbidden:
		m.Passerelle = true // elle répond ; ce refus ne vaut que pour cette personne, il n'est pas gardé
		m.Base = p.baseRepond(seul.ctx())
		return m
	case code != http.StatusOK:
		m.Passerelle = true
	default:
		m.Passerelle = true
		s := &stockage{Quand: time.Unix(int64(jnum(out["releve"])), 0), Octets: uint64(jnum(out["octets"])), Libres: uint64(jnum(out["libres"])),
			Total: uint64(jnum(out["total"])), Nombre: int(jnum(out["nombre"])), Manquants: int(jnum(out["manquants"])), Jours: int(jnum(out["jours"]))}
		if l, ok := out["sessions_manquantes"].([]any); ok {
			for _, v := range l {
				s.Sessions = append(s.Sessions, int64(jnum(v)))
			}
		}
		m.Stock = s
	}
	m.Base = p.baseRepond(seul.ctx())
	p.mu.Lock()
	p.mesure = m
	p.mu.Unlock()
	return m
}

func (p *Portal) baseRepond(ctx context.Context) bool {
	ctx, fin := context.WithTimeout(ctx, delaiMesure)
	defer fin()
	return p.baseEcrit(ctx)
}

// derniereMesure rend la dernière mesure sans rien contrôler.
func (p *Portal) derniereMesure() mesure {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.mesure
}

// point est une ligne d'état : Etat vaut ok, warn, bad, ou rien quand il n'y a pas de jugement à porter.
type point struct{ Cle, Nom, Etat, Texte, Note string }

func heure(t time.Time) string { return t.Format("15:04") }

// moment date un contrôle : l'heure s'il est d'aujourd'hui, le jour avec.
func moment(t time.Time) string {
	if t.Format("20060102") == time.Now().Format("20060102") {
		return "à " + heure(t)
	}
	return "le " + t.Format("02/01/2006 à 15:04")
}

// points rend l'état du bastion, chaque ligne avec la date de son contrôle.
func (c *req) points(m mesure) []point {
	p := c.p
	controle := "contrôlée " + moment(m.Quand)
	l := []point{{"portail", "Portail", "ok", "Opérationnel", "il a répondu " + moment(time.Now())}}

	if m.Passerelle {
		l = append(l, point{"passerelle", "Passerelle", "ok", "Opérationnelle", controle})
	} else {
		l = append(l, point{"passerelle", "Passerelle", "bad", "Injoignable", controle})
	}

	if m.Base {
		taille := ""
		if t, err := c.one(`SELECT page_count*page_size AS n FROM pragma_page_count(),pragma_page_size()`); err == nil {
			n, _ := t["n"].(int64)
			taille = humanBytes(uint64(n)) + ", " //#nosec G115 -- compteur d octets positif lu en base
		}
		l = append(l, point{"base", "Base de données", "ok", "Opérationnelle", "lecture et écriture, " + taille + controle})
	} else {
		l = append(l, point{"base", "Base de données", "bad", "En défaut", controle})
	}

	if s := m.Stock; s != nil {
		l = append(l, point{"stockage", "Stockage", s.Etat(), fmt.Sprintf("%d %% utilisé", s.Utilise()), "reste " + humanBytes(s.Libres) + ", relevé " + moment(s.Quand)})
	} else {
		l = append(l, point{"stockage", "Stockage", "warn", "Indisponible", "la passerelle n'a pas répondu " + moment(m.Quand)})
	}

	for _, x := range [][3]string{{"heure", "Heure du serveur", "Heure du serveur"}, {"services", "Services", "Services du serveur"}} {
		pt := point{x[0], x[2], "warn", "Non contrôlé", "aucun contrôle récent, état inconnu"}
		if v := p.verifsServeur(); v != nil {
			for _, y := range v.Points {
				if y.Nom == x[1] {
					quand := "contrôle " + moment(time.Unix(v.Calcule, 0))
					switch y.Etat {
					case "ok", "info":
						pt = point{x[0], x[2], "ok", "Bon", quand}
					case "defaut":
						pt = point{x[0], x[2], "bad", "En défaut", "à corriger, " + quand}
					default:
						pt = point{x[0], x[2], "warn", "À surveiller", quand}
					}
				}
			}
		}
		l = append(l, pt)
	}

	l = append(l, p.pointCertificat())

	j := point{"journal", "Intégrité du journal", "", "Contrôle en cours", "aucun résultat pour l'instant"}
	if ch := p.state(); !ch.At.IsZero() {
		if ch.OK {
			j.Etat, j.Texte, j.Note = "ok", "Chaîne intacte", fmt.Sprintf("%s lignes, vérifiée %s", milliers(ch.Lines), moment(ch.At))
		} else {
			j.Etat, j.Texte, j.Note = "bad", "Journal modifié", fmt.Sprintf("rupture à la ligne %s, contrôle %s", milliers(ch.Lines), moment(ch.At))
		}
	}
	return append(l, j)
}

func (p *Portal) pointCertificat() point {
	pt := point{"certificat", "Certificat TLS", "", "Non connu", "date d'expiration inconnue"}
	if p.CertExpiry == nil || p.CertExpiry().IsZero() {
		return pt
	}
	exp := p.CertExpiry()
	pt.Note = "expire le " + exp.Format("02/01/2006")
	jours := int(time.Until(exp).Hours() / 24)
	switch {
	case time.Now().After(exp):
		pt.Etat, pt.Texte, pt.Note = "bad", "Expiré", "depuis le "+exp.Format("02/01/2006")
	case time.Until(exp) < seuilCert:
		pt.Etat, pt.Texte = "warn", fmt.Sprintf("Expire dans %d j", jours)
	default:
		pt.Etat, pt.Texte = "ok", fmt.Sprintf("%d jours restants", jours)
	}
	return pt
}

// bilan compte les états : « 5 bons, 2 à surveiller ».
func bilan(l []point) string {
	bons, autres := 0, 0
	for _, x := range l {
		switch x.Etat {
		case "ok":
			bons++
		case "":
		default:
			autres++
		}
	}
	return fmt.Sprintf("%d OK · %d à surveiller", bons, autres)
}

// milliers écrit un nombre avec une espace insécable par millier.
func milliers(n int64) string {
	s := fmt.Sprint(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "\u00a0" + s[i:]
	}
	return s
}

// accord écrit un nombre et son nom, au singulier ou au pluriel : « 0 groupe », « 2 groupes ».
func accord(n any, un, plusieurs string) string {
	if v, _ := n.(int64); v > 1 {
		return milliers(v) + " " + plusieurs
	}
	return fmt.Sprint(n, " ", un)
}

// certsProches liste les certificats d'équipements épinglés qui expirent bientôt, ou déjà expirés.
func (c *req) certsProches() ([]row, error) {
	return c.rows(`SELECT m.id AS id,m.name AS machine,c.fingerprint AS fingerprint,c.cert_expires AS expire
FROM machine_certs c JOIN machines m ON m.id=c.machine_id WHERE c.cert_expires>0 AND c.cert_expires<? ORDER BY c.cert_expires`, time.Now().Add(seuilCert).Unix())
}

// supervision montre l'état du bastion. Le dossier des enregistrements n'est lisible que par la passerelle
// (0700) : le portail l'interroge par la socket. Si elle ne répond pas, la page s'affiche sans ses chiffres.
func (p *Portal) supervision(c *req) error {
	if !c.lisSante() {
		return errForbidden
	}
	m := c.mesurer()
	points := map[string]point{}
	for _, x := range c.points(m) {
		points[x.Cle] = x
	}
	d := map[string]any{"P": points, "Stock": m.Stock, "Chain": p.state(), "Taille": "", "Libre": "", "Total": "",
		"Version": "", "Installe": int64(0), "Controle": int64(0), "Verdict": "",
		"MajConnu": false, "MajSecurite": 0, "MajTotal": 0, "MajCalcule": int64(0),
		"Serveur": []verif{}, "ServeurAt": int64(0), "CertBastion": int64(0), "Premiere": int64(0), "Empreinte": ""}
	d["Err"] = "Information de stockage indisponible."
	if !m.Passerelle {
		d["Err"] = "Passerelle injoignable : information de stockage momentanément indisponible."
	}
	if s := m.Stock; s != nil {
		d["Taille"], d["Libre"], d["Total"] = humanBytes(s.Octets), humanBytes(s.Libres), humanBytes(s.Total)
	}
	// Services et heure du système : contrôlés en root sur le serveur, le portail ne fait que lire. Le
	// constat nomme des services et des sources de temps, donc la page ne le montre qu'à l'administrateur
	// complet ; les autres ne voient que l'état.
	if v := p.verifsServeur(); v != nil {
		var l []verif
		for _, x := range v.Points {
			if x.Nom == "Services" || x.Nom == "Heure du serveur" {
				l = append(l, x)
			}
		}
		d["Serveur"], d["ServeurAt"] = l, v.Calcule
	}
	d["Version"], d["Installe"] = p.installee()
	if e := p.etat(); e != nil {
		d["Controle"], d["Verdict"] = e.Controle, e.Verdict
	}
	if m := p.majSysteme(); m != nil {
		d["MajConnu"], d["MajSecurite"], d["MajTotal"], d["MajCalcule"] = true, m.Securite, m.Total, m.Calcule
	}
	if p.CertExpiry != nil && !p.CertExpiry().IsZero() {
		d["CertBastion"] = p.CertExpiry().Unix()
	}
	expirants, err := c.certsProches()
	if err != nil {
		return err
	}
	d["CertsExpirants"] = expirants
	if err := c.bornesJournal(d); err != nil {
		return err
	}
	return c.render("supervision", "supervision", "Santé du bastion", "Services, stockage, certificats, heure et journal, chacun avec la date de son contrôle.", d)
}

// bornesJournal ajoute la date de la première ligne et l'empreinte de la dernière, à qui lit le journal.
func (c *req) bornesJournal(d map[string]any) error {
	if c.perms["audit"] < access.View {
		return nil
	}
	l, err := c.rows(`SELECT (SELECT ts FROM audit ORDER BY id LIMIT 1) AS premiere,(SELECT hash FROM audit ORDER BY id DESC LIMIT 1) AS empreinte`)
	if err != nil {
		return err
	}
	if t, ok := l[0]["premiere"].(int64); ok {
		d["Premiere"] = t
	}
	if h, ok := l[0]["empreinte"].(string); ok {
		d["Empreinte"] = h
	}
	return nil
}

// ---- Chaîne du journal

// controlerChaine relit toute la chaîne et retient le résultat. Un contrôle interrompu ne dit rien sur le
// journal : il ne remplace pas le précédent. verifMu garantit une seule relecture à la fois.
func (p *Portal) controlerChaine(ctx context.Context) error {
	n, err := audit.Verify(ctx, p.db)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		slog.Error("journal", "err", err)
	}
	p.mu.Lock()
	p.chain = chainState{err == nil, n, time.Now()}
	p.mu.Unlock()
	return nil
}

const (
	pauseVerif   = time.Minute
	attenteVerif = 10 * time.Second // au-delà, la page rend la main et le contrôle se termine seul
	dureeVerif   = 10 * time.Minute
)

// verifierJournal lance tout de suite le contrôle de la chaîne : la même relecture que le contrôle
// périodique, une seule à la fois et une par minute au plus. Elle ne fait que lire.
func (p *Portal) verifierJournal(c *req) error {
	retour := "/supervision"
	for _, x := range []string{"/dashboard", "/alertes", "/audit"} {
		if c.f("retour") == x {
			retour = x
		}
	}
	dire := func(texte string, mauvais bool) error {
		c.say(texte, mauvais)
		http.Redirect(c.w, c.r, retour, http.StatusSeeOther)
		return nil
	}
	if !p.verifMu.TryLock() {
		return dire("Un contrôle du journal est déjà en cours. Son résultat s'affichera ici.", true)
	}
	if time.Since(p.verifLe) < pauseVerif {
		p.verifMu.Unlock()
		return dire("Le journal vient d'être contrôlé. Un contrôle par minute au plus.", true)
	}
	p.verifLe = time.Now()
	fait := make(chan error, 1)
	go func() {
		defer p.verifMu.Unlock()
		ctx, fin := context.WithTimeout(context.Background(), dureeVerif)
		defer fin()
		fait <- p.controlerChaine(ctx)
	}()
	select {
	case err := <-fait:
		if err != nil {
			return dire("Le contrôle du journal n'a pas abouti. Le résultat précédent reste affiché.", true)
		}
		ch := p.state()
		if !ch.OK {
			return dire(fmt.Sprintf("Journal modifié : la chaîne est rompue à la ligne %s (contrôle à %s). Ne rien effacer, prévenir le responsable.", milliers(ch.Lines), heure(ch.At)), true)
		}
		return dire(fmt.Sprintf("Chaîne intacte : %s lignes vérifiées à %s.", milliers(ch.Lines), heure(ch.At)), false)
	case <-time.After(attenteVerif):
		return dire("Contrôle lancé. Le journal est long : le résultat s'affichera dans quelques instants.", false)
	}
}
