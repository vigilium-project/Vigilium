package gateway

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/vigilium-project/vigilium/internal/vault"
)

// SecretsRelus compte, pour une sorte de secret, ceux que la clé ouvre et dit lesquels elle n'ouvre pas.
type SecretsRelus struct {
	Nom       string
	Lisibles  int
	Illisible []int64 // numéros des fiches, jamais leur contenu
}

// ErrCoffreVide : la base ne contient aucun secret, on ne peut donc rien conclure sur la clé.
var ErrCoffreVide = errors.New("aucun secret dans cette sauvegarde : impossible de dire si la clé est la bonne")

// ControlerCoffre ouvre avec la clé donnée tout ce que le coffre a scellé dans une base, sans rien rendre du
// contenu. C'est ce qui prouve qu'une sauvegarde et la clé gardée hors ligne vont bien ensemble.
func ControlerCoffre(ctx context.Context, d *sql.DB, v *vault.Vault) ([]SecretsRelus, error) {
	var bilan []SecretsRelus
	// La requête rend le numéro de la fiche, puis ce que lire attend ; lire rend le contexte du secret, la
	// valeur scellée, et le contenu attendu s'il est écrit en clair à côté (sinon nil).
	relire := func(nom, requete string, lire func(*sql.Rows) (id int64, contexte string, boite []byte, attendu *string, err error)) error {
		lignes, err := d.QueryContext(ctx, requete)
		if err != nil {
			return fmt.Errorf("%s : %w", nom, err)
		}
		defer lignes.Close()
		s := SecretsRelus{Nom: nom}
		for lignes.Next() {
			id, contexte, boite, attendu, err := lire(lignes)
			if err != nil {
				return fmt.Errorf("%s : %w", nom, err)
			}
			if clair, err := v.Open(contexte, boite); err != nil || attendu != nil && string(clair) != *attendu {
				s.Illisible = append(s.Illisible, id)
			} else {
				s.Lisibles++
			}
		}
		bilan = append(bilan, s)
		return lignes.Err()
	}
	compte := func(l *sql.Rows) (id int64, contexte string, boite []byte, attendu *string, err error) {
		var login, reseaux string
		err = l.Scan(&id, &login, &reseaux, &boite)
		return id, vault.AccountContext(id, login, reseaux), boite, nil, err
	}
	if err := errors.Join(
		relire("mots de passe des comptes cibles", `SELECT id,username,networks,secret_enc FROM accounts WHERE length(secret_enc)>0 ORDER BY id`, compte),
		relire("mots de passe en cours de changement", `SELECT id,username,networks,secret_pending_enc FROM accounts WHERE length(secret_pending_enc)>0 ORDER BY id`, compte),
		relire("codes TOTP des utilisateurs", `SELECT id,totp_enc FROM users WHERE length(totp_enc)>0 ORDER BY id`,
			func(l *sql.Rows) (id int64, contexte string, boite []byte, attendu *string, err error) {
				err = l.Scan(&id, &boite)
				return id, vault.TOTPContext(id), boite, nil, err
			}),
		relire("mot de passe du serveur d'e-mail", `SELECT id,host,port,security,username,password_enc FROM smtp WHERE length(password_enc)>0`,
			func(l *sql.Rows) (id int64, contexte string, boite []byte, attendu *string, err error) {
				var hote, securite, login string
				var port int
				if err = l.Scan(&id, &hote, &port, &securite, &login, &boite); err != nil {
					return id, "", nil, nil, err
				}
				if _, e := v.Open(vault.SMTPContextAncien(), boite); e == nil { // sauvegarde d'avant la v0.14.0
					return id, vault.SMTPContextAncien(), boite, nil, nil
				}
				return id, vault.SMTPContext(hote, port, securite, login), boite, nil, nil
			}),
		relire("plage des équipements", `SELECT id,reseaux,sceau FROM plage_equipements WHERE length(sceau)>0`,
			func(l *sql.Rows) (id int64, contexte string, boite []byte, attendu *string, err error) {
				var reseaux string
				err = l.Scan(&id, &reseaux, &boite)
				return id, vault.PlageContext(), boite, &reseaux, err
			}),
		relire("compte du bastion dans TeamPass", `SELECT id,actif,url,empreinte,reseaux,login,secret_enc FROM coffre WHERE length(secret_enc)>0`,
			func(l *sql.Rows) (id int64, contexte string, boite []byte, attendu *string, err error) {
				var url, empreinte, reseaux, login string
				var actif bool
				err = l.Scan(&id, &actif, &url, &empreinte, &reseaux, &login, &boite)
				return id, vault.CoffreContext(actif, url, empreinte, reseaux, login), boite, nil, err
			}),
		relire("liens avec des fiches TeamPass", `SELECT id,(SELECT url FROM coffre WHERE id=1),username,networks,coffre_fiche,coffre_sceau FROM accounts WHERE coffre_fiche<>0 ORDER BY id`,
			func(l *sql.Rows) (id int64, contexte string, boite []byte, attendu *string, err error) {
				var url, login, reseaux string
				var fiche int64
				err = l.Scan(&id, &url, &login, &reseaux, &fiche, &boite)
				valeur := preuveValeur
				return id, vault.LienCoffreContext(url, id, login, reseaux, fiche), boite, &valeur, err
			}),
		relire("validations de clés SSH", `SELECT machine_id,key,valide_par,valide_le,sceau FROM ssh_host_keys WHERE length(sceau)>0 ORDER BY machine_id`,
			func(l *sql.Rows) (id int64, contexte string, boite []byte, attendu *string, err error) {
				var cle []byte
				var par string
				var le int64
				err = l.Scan(&id, &cle, &par, &le, &boite)
				valeur := preuveValeur
				return id, vault.CleSSHContext(id, cle, par, le), boite, &valeur, err
			}),
	); err != nil {
		return nil, err
	}
	lisibles, illisibles := 0, 0
	for _, s := range bilan {
		lisibles, illisibles = lisibles+s.Lisibles, illisibles+len(s.Illisible)
	}
	switch {
	case lisibles+illisibles == 0:
		return bilan, ErrCoffreVide
	case lisibles == 0:
		return bilan, errors.New("cette clé n'ouvre aucun secret de la sauvegarde : ce n'est pas la bonne clé")
	case illisibles != 0:
		return bilan, fmt.Errorf("%d secret(s) illisible(s) : la clé est la bonne, mais ces fiches ont été modifiées ou abîmées", illisibles)
	}
	return bilan, nil
}
