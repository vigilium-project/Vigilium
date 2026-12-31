// Package coffre lit un mot de passe dans un coffre TeamPass 3, par son API officielle
// (https://documentation.teampass.net, « API ») : POST authorize, puis GET item/get. Lecture seule : aucune
// autre route n'est appelée, rien n'est jamais écrit dans TeamPass.
//
// Ce paquet ne choisit pas la connexion : l'appelant fournit un transport qui contrôle l'adresse et épingle le
// certificat. Les identifiants partent dans le corps de la requête, jamais dans l'adresse, qu'un serveur
// inscrirait dans ses journaux. Aucune erreur rendue ici ne contient un secret ou une réponse du serveur.
package coffre

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

const maxReponse = 1 << 20

// Causes montrables telles quelles. Toute autre erreur est une panne de connexion.
var (
	ErrIdentifiants = errors.New("TeamPass refuse le compte ou la clé d'API du bastion")
	ErrDesactivee   = errors.New("l'API de TeamPass est désactivée")
	ErrAbsente      = errors.New("fiche TeamPass absente, ou non partagée avec le compte du bastion")
	ErrInterdite    = errors.New("TeamPass refuse cette fiche au compte du bastion")
	ErrSansSecret   = errors.New("la fiche TeamPass n'a pas de mot de passe")
	ErrReponse      = errors.New("réponse inattendue de TeamPass : adresse ou version à vérifier")
)

// Client décrit le compte de service du bastion dans TeamPass.
type Client struct {
	URL                    string // adresse de TeamPass, sans « /api »
	Login, MotDePasse, Cle string
	Transport              http.RoundTripper
}

// Fiche est ce que le bastion retient d'une fiche.
type Fiche struct {
	Nom, Login, Dossier string
	MotDePasse          []byte
}

// Adresse contrôle l'adresse de TeamPass et la rend sous sa forme normale.
func Adresse(s string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimRight(strings.TrimSpace(s), "/"))
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return nil, errors.New("adresse de TeamPass invalide : elle commence par https://")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" || strings.Contains(u.Path, "..") {
		return nil, errors.New("adresse de TeamPass invalide : ni identifiant, ni paramètre")
	}
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
			return nil, errors.New("adresse de TeamPass invalide : port")
		}
	}
	for _, fin := range []string{"/index.php", "/api"} {
		u.Path = strings.TrimSuffix(u.Path, fin)
	}
	return u, nil
}

func (c *Client) demander(ctx context.Context, methode, chemin, jeton string, corps any) (int, []byte, error) {
	var b io.Reader
	if corps != nil {
		j, err := json.Marshal(corps)
		if err != nil {
			return 0, nil, err
		}
		defer clear(j)
		b = bytes.NewReader(j)
	}
	r, err := http.NewRequestWithContext(ctx, methode, strings.TrimRight(c.URL, "/")+"/api/index.php/"+chemin, b)
	if err != nil {
		return 0, nil, err
	}
	r.Header.Set("Accept", "application/json")
	if corps != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	if jeton != "" {
		r.Header.Set("Authorization", "Bearer "+jeton)
	}
	// Une redirection enverrait les identifiants ailleurs : elle n'est jamais suivie.
	h := http.Client{Transport: c.Transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	rep, err := h.Do(r)
	if err != nil {
		return 0, nil, err
	}
	defer rep.Body.Close()
	l, err := io.ReadAll(io.LimitReader(rep.Body, maxReponse+1))
	if err != nil {
		return 0, nil, err
	}
	if len(l) > maxReponse {
		return 0, nil, ErrReponse
	}
	return rep.StatusCode, l, nil
}

// Ouvrir prouve l'identité du bastion et rend un jeton de courte durée, avec la version de TeamPass.
func (c *Client) Ouvrir(ctx context.Context) (jeton, version string, err error) {
	code, l, err := c.demander(ctx, http.MethodPost, "authorize", "", map[string]string{"apikey": c.Cle, "login": c.Login, "password": c.MotDePasse})
	if err != nil {
		return "", "", err
	}
	defer clear(l)
	switch code {
	case http.StatusOK:
	case http.StatusUnauthorized, http.StatusForbidden:
		return "", "", ErrIdentifiants
	case http.StatusServiceUnavailable:
		return "", "", ErrDesactivee
	default:
		return "", "", fmt.Errorf("%w (code %d à la connexion)", ErrReponse, code)
	}
	var r struct {
		Token   string `json:"token"`
		Version string `json:"teampass_version"`
	}
	if json.Unmarshal(l, &r) != nil || r.Token == "" || strings.ContainsAny(r.Token, "\r\n") {
		return "", "", ErrReponse
	}
	return r.Token, r.Version, nil
}

// Lire rend une fiche. Le jeton ne sert qu'une fois : rien n'est gardé entre deux lectures.
func (c *Client) Lire(ctx context.Context, fiche int64) (Fiche, error) {
	jeton, _, err := c.Ouvrir(ctx)
	if err != nil {
		return Fiche{}, err
	}
	code, l, err := c.demander(ctx, http.MethodGet, "item/get?id="+strconv.FormatInt(fiche, 10), jeton, nil)
	if err != nil {
		return Fiche{}, err
	}
	defer clear(l)
	switch code {
	case http.StatusOK:
	case http.StatusNotFound:
		return Fiche{}, ErrAbsente
	case http.StatusForbidden:
		return Fiche{}, ErrInterdite
	case http.StatusUnauthorized:
		return Fiche{}, ErrIdentifiants
	default:
		return Fiche{}, fmt.Errorf("%w (code %d à la lecture)", ErrReponse, code)
	}
	var r []struct {
		ID      json.RawMessage `json:"id"` // nombre ou texte, selon la version
		Nom     string          `json:"label"`
		Login   *string         `json:"login"`
		Pwd     *string         `json:"pwd"`
		Dossier *string         `json:"folder_label"`
	}
	if json.Unmarshal(l, &r) != nil {
		return Fiche{}, ErrReponse
	}
	switch {
	case len(r) == 0:
		return Fiche{}, ErrAbsente
	case len(r) != 1 || strings.Trim(string(r[0].ID), `"`) != strconv.FormatInt(fiche, 10):
		return Fiche{}, ErrReponse // une autre fiche que celle demandée : jamais utilisée
	case r[0].Pwd == nil || *r[0].Pwd == "":
		return Fiche{}, ErrSansSecret
	}
	f := Fiche{Nom: r[0].Nom, MotDePasse: []byte(*r[0].Pwd)}
	if r[0].Login != nil {
		f.Login = strings.TrimSpace(*r[0].Login)
	}
	if r[0].Dossier != nil {
		f.Dossier = *r[0].Dossier
	}
	return f, nil
}

// MemeLogin dit si l'identifiant d'une fiche est celui du compte. « DOMAINE\nom » et « nom » se valent, mais
// pas « A\nom » et « B\nom » ; un côté vide ne dit rien et est accepté.
func MemeLogin(fiche, compte string) bool {
	if strings.Contains(fiche, `\`) && strings.Contains(compte, `\`) {
		return strings.EqualFold(strings.TrimSpace(fiche), strings.TrimSpace(compte))
	}
	court := func(s string) string { return strings.TrimSpace(s[strings.LastIndexByte(s, '\\')+1:]) }
	a, b := court(fiche), court(compte)
	return a == "" || b == "" || strings.EqualFold(a, b)
}
