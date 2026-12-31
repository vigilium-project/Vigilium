package gateway

// Adresse et isolation des consoles web. Chaque équipement a la sienne, « cN.console.NOM » (N = numéro de
// la cible), pour que plusieurs consoles ouvertes ne partagent ni cookies ni stockage. Le portail se
// replie sur l'adresse commune « console.NOM » quand le certificat ou le DNS ne suivent pas.
//
// Ces adresses restent du même site pour le navigateur : SameSite n'empêche pas la page d'un équipement
// d'appeler la console d'un autre. C'est la passerelle qui refuse, à chaque requête (memeConsole).

import (
	"net"
	"net/http"
	"strconv"
	"strings"
)

// HoteConsole lit un nom d'hôte de console : la cible pour « cN.console.NOM », 0 pour l'adresse commune
// « console.NOM ». Tout autre nom n'est pas une console.
func HoteConsole(hote string) (cible int64, ok bool) {
	if h, _, err := net.SplitHostPort(hote); err == nil {
		hote = h
	}
	hote = strings.ToLower(hote)
	if strings.HasPrefix(hote, "console.") {
		return 0, true
	}
	tete, suite, _ := strings.Cut(hote, ".")
	chiffres, c := strings.CutPrefix(tete, "c")
	n, err := strconv.ParseInt(chiffres, 10, 64)
	if !c || err != nil || n < 1 || strconv.FormatInt(n, 10) != chiffres || !strings.HasPrefix(suite, "console.") {
		return 0, false
	}
	return n, true
}

// PrefixeJeton lie un jeton de console à l'adresse où il a été posé : un jeton de l'adresse commune ne
// vaut pas sur celle d'un équipement, ni l'inverse.
func PrefixeJeton(cible int64) string {
	if cible == 0 {
		return ""
	}
	return "c" + strconv.FormatInt(cible, 10) + "."
}

// jetonDeLHote dit si le jeton a été posé sur l'adresse demandée, et rend la cible qu'elle impose
// (0 : adresse commune, sans contrainte).
func jetonDeLHote(hote, jeton string) (cible int64, ok bool) {
	cible, ok = HoteConsole(hote)
	if !ok {
		return 0, false
	}
	avant, _, lie := strings.Cut(jeton, ".")
	if !lie {
		return cible, cible == 0
	}
	return cible, cible != 0 && avant+"." == PrefixeJeton(cible)
}

// memeConsole dit si une requête vient de la console elle-même. Refusés : ce que le navigateur annonce
// comme parti d'une autre adresse (Sec-Fetch-Site), le portail et les autres consoles compris, et tout
// envoi ou connexion continue dont l'Origin n'est pas exactement l'adresse de la console. L'ouverture
// n'a pas besoin d'exception : elle passe par le portail (/web/_ouvrir), et la page d'accueil est ensuite
// demandée depuis l'adresse de la console.
func memeConsole(r *http.Request) bool {
	switch r.Header.Get("Sec-Fetch-Site") {
	case "", "none", "same-origin": // absent : navigateur ancien ; none : adresse saisie ou favori
	default:
		return false
	}
	lecture := r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions
	if lecture && r.Header.Get("Upgrade") == "" {
		return true
	}
	return strings.EqualFold(r.Header.Get("Origin"), "https://"+r.Host) && len(r.Header.Values("Origin")) == 1
}
