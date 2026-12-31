package portal

// Liste des sessions, fiche d'une session et confirmation avant de couper.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/vigilium-project/vigilium/internal/access"
)

const sessionsParPage = 50

func (p *Portal) sessionsPage(c *req) error {
	if !c.lisSante() { // sessions ou enregistrements, en lecture
		return errForbidden
	}
	q := c.r.URL.Query()
	f, e, texte := q.Get("f"), q.Get("e"), borne(q.Get("q"))
	protos := []struct{ cle, nom string }{{"", "Tous"}, {"ssh", "SSH"}, {"vnc", "VNC"}, {"web", "Web"}, {"inconnu", "Non connu"}}
	etats := []struct{ cle, nom string }{{"", "Toutes"}, {"encours", "En cours"}, {"terminees", "Terminées"}}
	connu := func(l []struct{ cle, nom string }, v string) string {
		for _, x := range l {
			if x.cle == v {
				return v
			}
		}
		return ""
	}
	f, e = connu(protos, f), connu(etats, e)
	cond, args := filtreSessions(f, texte)
	ordre := `ended IS NOT NULL,id DESC` // les sessions en cours d'abord, où qu'elles soient dans la suite
	switch e {
	case "encours":
		cond, ordre = cond+` AND ended IS NULL`, `id DESC`
	case "terminees":
		cond, ordre = cond+` AND ended IS NOT NULL`, `id DESC`
	}
	n, err := c.one(`SELECT count(*) AS n FROM vnc_sessions WHERE `+cond, args...)
	if err != nil {
		return err
	}
	pg := paginer("/sessions", q, int(n["n"].(int64)), sessionsParPage)
	pg.F, pg.E, pg.Q = f, e, texte
	liens := func(l []struct{ cle, nom string }, param, choix string) (out []lien) {
		for _, x := range l {
			out = append(out, lien{x.nom, versAvec("/sessions", q, param, x.cle, "page", ""), x.cle == choix})
		}
		return
	}
	pg.Filtres = liens(protos, "f", f)
	// Les numéros d'abord : trier des lignes entières coûterait dix fois plus sur un long historique.
	l, err := c.rows(sessionSQL+` WHERE id IN(SELECT id FROM vnc_sessions WHERE `+cond+` ORDER BY `+ordre+` LIMIT ? OFFSET ?) ORDER BY `+ordre, append(args, pg.Par, pg.saut())...)
	if err != nil {
		return err
	}
	return c.render("sessions", "sessions", "Sessions", "Les sessions en cours, puis les plus récentes.",
		map[string]any{"Rows": l, "Page": pg, "Etats": liens(etats, "e", e)})
}

// etape est une ligne de la chronologie d'une session.
type etape struct {
	Quand         int64
	Titre, Detail string
	Etat          string
}

// evenementsSession nomme les événements dont la ligne commence par le numéro de la session (« n° 12, … »).
// Eux seuls lui sont rattachés avec certitude : ni une connexion au portail ni un code redemandé n'ont de
// numéro, ils ne sont donc pas montrés ici.
var evenementsSession = map[string][2]string{
	"session.ouverte": {"Session VNC ouverte", "ok"}, "session.ssh.ouverte": {"Session SSH ouverte", "ok"}, "session.web.ouverte": {"Console web ouverte", "ok"},
	"session.fermee": {"Session fermée", ""}, "session.ssh.fermee": {"Session fermée", ""}, "session.web.fermee": {"Console web fermée", ""},
	"session.coupee": {"Coupure demandée par un administrateur", "warn"}, "session.web.fermeture_demandee": {"Fermeture demandée", ""},
	"session.enregistrement": {"Enregistrement clos", ""}, "enregistrement.espace_insuffisant": {"Enregistrement refusé, disque plein", "bad"},
	"session.chat": {"Message de chat", ""}, "session.fichiers_ouverts": {"Explorateur de fichiers ouvert", ""},
	"session.fichier": {"Fichier transféré", "acc"}, "session.fichier_dossier": {"Dossier créé", "acc"},
	"session.fichier_echec": {"Transfert échoué", "bad"}, "session.fichier_refuse": {"Transfert refusé", "bad"},
	"session.web.lecture_seule": {"Action refusée, lecture seule", "bad"},
}

const (
	chronologieMax = 200
	// Les dernières lignes d'une session s'écrivent juste après sa fin (audit.Log attend six secondes au plus).
	margeFin = 60
)

// chronologieSQL lit le journal entre deux dates seulement, par l'index audit_ts.
const chronologieSQL = `SELECT id,ts,actor,event,substr(detail,length(?1)+3) AS detail FROM audit
WHERE ts BETWEEN ?2 AND ?3 AND event IN(SELECT value FROM json_each(?4)) AND (detail=?1 OR substr(detail,1,length(?1)+2)=?1||', ') ORDER BY id LIMIT ?5`

// chronologie rend les événements d'une session, dans l'ordre. Le détail d'une ligne est le texte du
// journal : sans le droit de lire le journal, il reste vide.
func (c *req) chronologie(id, debut int64, fin any) ([]etape, bool, error) {
	jusqua := time.Now().Unix()
	if f, ok := fin.(int64); ok {
		jusqua = f + margeFin
	}
	noms := make([]string, 0, len(evenementsSession))
	for k := range evenementsSession {
		noms = append(noms, k)
	}
	liste, err := json.Marshal(noms)
	if err != nil {
		return nil, false, err
	}
	l, err := c.rows(chronologieSQL, fmt.Sprintf("n° %d", id), debut, jusqua, string(liste), chronologieMax+1)
	if err != nil {
		return nil, false, err
	}
	suite := len(l) > chronologieMax
	if suite {
		l = l[:chronologieMax]
	}
	out := []etape{}
	for _, r := range l {
		x := evenementsSession[r["event"].(string)]
		e := etape{Quand: r["ts"].(int64), Titre: x[0], Etat: x[1]}
		if c.perms["audit"] >= access.View {
			e.Detail, _ = r["detail"].(string)
			if r["event"] == "session.coupee" {
				e.Detail = fmt.Sprintf("par %v", r["actor"])
			}
		}
		out = append(out, e)
	}
	return out, suite, nil
}

// uneSession lit une session par son numéro et prépare ce que la fiche et la confirmation affichent.
func (c *req) uneSession() (row, error) {
	s, err := c.one(sessionSQL+` WHERE id=?`, c.id())
	if err != nil {
		return nil, err
	}
	proto := s["protocole"].(string)
	if s["web"] == int64(1) {
		proto = "web"
	}
	s["proto"], s["protonom"] = proto, nomProtocole(proto)
	fin := time.Now().Unix()
	if f, ok := s["ended"].(int64); ok {
		fin = f
	}
	s["duree"] = duree(fin - s["started"].(int64))
	return s, nil
}

func (p *Portal) sessionPage(c *req) error {
	if !c.lisSante() {
		return errForbidden
	}
	s, err := c.uneSession()
	if err != nil {
		return err
	}
	id := s["id"].(int64)
	d := map[string]any{"S": s, "Chrono": []etape(nil), "Suite": false, "VoitChrono": false, "Taille": "", "Manque": false, "Journal": "",
		"Geler": c.perms["sessions"] >= access.Edit || c.perms["recordings"] >= access.Edit, "Mesure": heure(time.Now())}
	if c.perms["audit"] >= access.View || c.perms["recordings"] >= access.View {
		l, suite, err := c.chronologie(id, s["started"].(int64), s["ended"])
		if err != nil {
			return err
		}
		d["Chrono"], d["Suite"], d["VoitChrono"] = l, suite, true
	}
	if c.perms["audit"] >= access.View {
		d["Journal"] = "/audit?" + url.Values{"q": {fmt.Sprintf("n° %d", id)}}.Encode()
	}
	if s["recording"] != "" {
		d["Taille"] = "taille indisponible, la passerelle n'a pas répondu"
		if code, out, err := c.callDelai("/stockage", map[string]any{"Sessions": []int64{id}}, delaiMesure); err == nil && code == http.StatusOK {
			tailles, _ := out["tailles"].(map[string]any)
			if o, ok := tailles[fmt.Sprint(id)]; ok {
				d["Taille"] = humanBytes(uint64(jnum(o)))
			} else if s["ended"] != nil {
				d["Taille"], d["Manque"] = "fichier absent du dossier", true
			} else {
				d["Taille"] = "en cours d'écriture"
			}
		}
	}
	return c.render("session", "sessions", fmt.Sprintf("Session n° %d · %v", id, s["machine_name"]),
		fmt.Sprintf("%v · %v · ouverte le %s", s["protonom"], s["user_name"], time.Unix(s["started"].(int64), 0).Format("02/01/2006 à 15:04:05")), d)
}

// couperPage demande de confirmer. Elle ne change rien : la coupure reste l'envoi de POST /sessions, avec le
// même droit et la même trace.
func (p *Portal) couperPage(c *req) error {
	s, err := c.uneSession()
	if err != nil {
		return err
	}
	return c.render("couper", "sessions", fmt.Sprintf("Couper la session n° %d", s["id"]), "Vérifiez de quelle session il s'agit.", map[string]any{"S": s})
}
