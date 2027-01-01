package gateway

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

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

// secretScelle décrit une sorte de données scellées par le coffre : comment les lire (requête puis scan du
// numéro de fiche, du contexte, de la valeur scellée et du contenu attendu en clair s'il est écrit à côté) et
// comment réécrire la valeur une fois re-scellée. Une SEULE liste (secretsScelles) fait foi, partagée par le
// contrôle de clé (ControlerCoffre) et la rotation de clé (RoterCle) : ni l'un ni l'autre ne peut oublier un
// secret que l'autre connaît. Ajouter une colonne scellée, c'est l'ajouter ici.
type secretScelle struct {
	nom      string
	requete  string
	scan     func(l *sql.Rows, lecteur *vault.Vault) (id int64, contexte string, boite []byte, attendu *string, err error)
	reecrire string // UPDATE ... SET colonne=? WHERE cle=? : la valeur re-scellée, puis le numéro rendu par scan
}

func scanCompte(l *sql.Rows, _ *vault.Vault) (id int64, contexte string, boite []byte, attendu *string, err error) {
	var login, reseaux string
	err = l.Scan(&id, &login, &reseaux, &boite)
	return id, vault.AccountContext(id, login, reseaux), boite, nil, err
}

func secretsScelles() []secretScelle {
	valeurPreuve := func() *string { v := preuveValeur; return &v }
	return []secretScelle{
		{"mots de passe des comptes cibles",
			`SELECT id,username,networks,secret_enc FROM accounts WHERE length(secret_enc)>0 ORDER BY id`,
			scanCompte, `UPDATE accounts SET secret_enc=? WHERE id=?`},
		{"mots de passe en cours de changement",
			`SELECT id,username,networks,secret_pending_enc FROM accounts WHERE length(secret_pending_enc)>0 ORDER BY id`,
			scanCompte, `UPDATE accounts SET secret_pending_enc=? WHERE id=?`},
		{"codes TOTP des utilisateurs",
			`SELECT id,totp_enc FROM users WHERE length(totp_enc)>0 ORDER BY id`,
			func(l *sql.Rows, _ *vault.Vault) (id int64, contexte string, boite []byte, attendu *string, err error) {
				err = l.Scan(&id, &boite)
				return id, vault.TOTPContext(id), boite, nil, err
			}, `UPDATE users SET totp_enc=? WHERE id=?`},
		{"mot de passe du serveur d'e-mail",
			`SELECT id,host,port,security,username,password_enc FROM smtp WHERE length(password_enc)>0`,
			func(l *sql.Rows, lecteur *vault.Vault) (id int64, contexte string, boite []byte, attendu *string, err error) {
				var hote, securite, login string
				var port int
				if err = l.Scan(&id, &hote, &port, &securite, &login, &boite); err != nil {
					return id, "", nil, nil, err
				}
				if _, e := lecteur.Open(vault.SMTPContextAncien(), boite); e == nil { // format d'avant la v0.14.0
					return id, vault.SMTPContextAncien(), boite, nil, nil
				}
				return id, vault.SMTPContext(hote, port, securite, login), boite, nil, nil
			}, `UPDATE smtp SET password_enc=? WHERE id=?`},
		{"plage des équipements",
			`SELECT id,reseaux,sceau FROM plage_equipements WHERE length(sceau)>0`,
			func(l *sql.Rows, _ *vault.Vault) (id int64, contexte string, boite []byte, attendu *string, err error) {
				var reseaux string
				err = l.Scan(&id, &reseaux, &boite)
				return id, vault.PlageContext(), boite, &reseaux, err
			}, `UPDATE plage_equipements SET sceau=? WHERE id=?`},
		{"compte du bastion dans TeamPass",
			`SELECT id,actif,url,empreinte,reseaux,login,secret_enc FROM coffre WHERE length(secret_enc)>0`,
			func(l *sql.Rows, _ *vault.Vault) (id int64, contexte string, boite []byte, attendu *string, err error) {
				var url, empreinte, reseaux, login string
				var actif bool
				err = l.Scan(&id, &actif, &url, &empreinte, &reseaux, &login, &boite)
				return id, vault.CoffreContext(actif, url, empreinte, reseaux, login), boite, nil, err
			}, `UPDATE coffre SET secret_enc=? WHERE id=?`},
		{"liens avec des fiches TeamPass",
			`SELECT id,(SELECT url FROM coffre WHERE id=1),username,networks,coffre_fiche,coffre_sceau FROM accounts WHERE coffre_fiche<>0 ORDER BY id`,
			func(l *sql.Rows, _ *vault.Vault) (id int64, contexte string, boite []byte, attendu *string, err error) {
				var url, login, reseaux string
				var fiche int64
				err = l.Scan(&id, &url, &login, &reseaux, &fiche, &boite)
				return id, vault.LienCoffreContext(url, id, login, reseaux, fiche), boite, valeurPreuve(), err
			}, `UPDATE accounts SET coffre_sceau=? WHERE id=?`},
		{"validations de clés SSH",
			`SELECT machine_id,key,valide_par,valide_le,sceau FROM ssh_host_keys WHERE length(sceau)>0 ORDER BY machine_id`,
			func(l *sql.Rows, _ *vault.Vault) (id int64, contexte string, boite []byte, attendu *string, err error) {
				var cle []byte
				var par string
				var le int64
				err = l.Scan(&id, &cle, &par, &le, &boite)
				return id, vault.CleSSHContext(id, cle, par, le), boite, valeurPreuve(), err
			}, `UPDATE ssh_host_keys SET sceau=? WHERE machine_id=?`},
	}
}

// ControlerCoffre ouvre avec la clé donnée tout ce que le coffre a scellé dans une base, sans rien rendre du
// contenu. C'est ce qui prouve qu'une sauvegarde et la clé gardée hors ligne vont bien ensemble.
func ControlerCoffre(ctx context.Context, d *sql.DB, v *vault.Vault) ([]SecretsRelus, error) {
	var bilan []SecretsRelus
	for _, s := range secretsScelles() {
		lignes, err := d.QueryContext(ctx, s.requete)
		if err != nil {
			return nil, fmt.Errorf("%s : %w", s.nom, err)
		}
		sr := SecretsRelus{Nom: s.nom}
		for lignes.Next() {
			id, contexte, boite, attendu, err := s.scan(lignes, v)
			if err != nil {
				lignes.Close()
				return nil, fmt.Errorf("%s : %w", s.nom, err)
			}
			if clair, err := v.Open(contexte, boite); err != nil || attendu != nil && string(clair) != *attendu {
				sr.Illisible = append(sr.Illisible, id)
			} else {
				sr.Lisibles++
			}
		}
		if err := lignes.Err(); err != nil {
			lignes.Close()
			return nil, fmt.Errorf("%s : %w", s.nom, err)
		}
		lignes.Close()
		bilan = append(bilan, sr)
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

// RoterCle rescelle sous la clé « nouveau » tout ce que la clé « ancien » a scellé dans la base : même
// contexte, seule la clé change. C'est la rotation de la clé du coffre. Le contenu en clair n'existe qu'un
// instant en mémoire, effacé aussitôt, et n'apparaît jamais ailleurs.
//
// Tout se fait dans une seule transaction : si une fiche n'est pas lisible avec l'ancienne clé (mauvaise clé
// ou fiche abîmée), rien n'est écrit et la base reste intacte. Les repères, qui gardent les empreintes des
// sceaux (plage, clés SSH), ne correspondraient plus aux sceaux refaits : ils sont effacés pour être
// reconstruits au prochain démarrage, comme après une restauration (signalé une fois au journal). La bascule
// du fichier de clé est faite par l'appelant APRÈS le succès de cette fonction.
//
// Ne touche pas aux preuves éphémères (consoles web, passages, déblocages, codes e-mail) : une rotation est
// un acte d'administration, leurs sessions se rouvrent. Ne touche pas au journal (chaîné par hachage, pas
// scellé). Rend le nombre de secrets re-scellés.
func RoterCle(ctx context.Context, d *sql.DB, ancien, nouveau *vault.Vault, recDir string) (int, error) {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback() //nolint:errcheck // sans effet après un Commit réussi
	total := 0
	for _, s := range secretsScelles() {
		lignes, err := tx.QueryContext(ctx, s.requete)
		if err != nil {
			return 0, fmt.Errorf("%s : %w", s.nom, err)
		}
		type maj struct {
			id    int64
			boite []byte
		}
		var majs []maj
		for lignes.Next() {
			id, contexte, boite, attendu, err := s.scan(lignes, ancien)
			if err != nil {
				lignes.Close()
				return 0, fmt.Errorf("%s : %w", s.nom, err)
			}
			clair, err := ancien.Open(contexte, boite)
			if err != nil || attendu != nil && string(clair) != *attendu {
				lignes.Close()
				return 0, fmt.Errorf("%s : fiche %d non lisible avec l'ancienne clé (mauvaise clé ou fiche modifiée) ; rien n'a été changé", s.nom, id)
			}
			majs = append(majs, maj{id, nouveau.Seal(contexte, clair)})
			for i := range clair {
				clair[i] = 0
			}
		}
		if err := lignes.Err(); err != nil {
			lignes.Close()
			return 0, fmt.Errorf("%s : %w", s.nom, err)
		}
		lignes.Close()
		for _, m := range majs {
			if _, err := tx.ExecContext(ctx, s.reecrire, m.boite, m.id); err != nil {
				return 0, fmt.Errorf("%s : %w", s.nom, err)
			}
			total++
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	// À partir d'ici la base est re-scellée : total>0 signale à l'appelant que la nouvelle clé est désormais
	// nécessaire, même si l'effacement des repères échoue.
	if recDir != "" {
		if err := os.Remove(filepath.Join(recDir, fichierReperes)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return total, fmt.Errorf("base re-scellée, mais repères non effacés : supprime « %s » à la main avant de redémarrer : %w", filepath.Join(recDir, fichierReperes), err)
		}
	}
	return total, nil
}
