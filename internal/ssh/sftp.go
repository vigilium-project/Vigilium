package ssh

import (
	"context"

	"github.com/pkg/sftp"
)

// ConnecterSFTP ouvre une connexion SSH pour le seul transfert de fichiers : même vérification de la clé d'hôte
// et même authentification qu'un terminal, puis le sous-système « sftp » du serveur. Aucun terminal, aucune
// commande, aucune redirection. La fonction rendue ferme tout.
func ConnecterSFTP(ctx context.Context, cfg Config) (*sftp.Client, func(), error) {
	client, err := connecter(ctx, cfg)
	if err != nil {
		return nil, nil, err
	}
	c, err := sftp.NewClient(client)
	if err != nil {
		client.Close()
		return nil, nil, err
	}
	return c, func() { c.Close(); client.Close() }, nil
}
