// Package db ouvre la base SQLite partagée par le portail et la passerelle.
package db

import (
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"os"

	_ "modernc.org/sqlite"
)

const schema = `
CREATE TABLE users(
  id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE, display TEXT NOT NULL,
  pw_hash TEXT NOT NULL, must_change INTEGER NOT NULL DEFAULT 1,
  totp_enc BLOB, totp_ok INTEGER NOT NULL DEFAULT 0, totp_step INTEGER NOT NULL DEFAULT 0,
  pw_expires INTEGER NOT NULL DEFAULT 0, -- mot de passe provisoire
  disabled INTEGER NOT NULL DEFAULT 0,
  -- source d'authentification : 'local' (hachage pw_hash) ou le nom d'un annuaire AD/LDAP configuré.
  auth_source TEXT NOT NULL DEFAULT 'local',
  -- adresse e-mail du compte (tous comptes, locaux compris) ; destinataire du code e-mail (2e facteur).
  email TEXT NOT NULL DEFAULT '',
  -- facteur(s) de 2e authentification du compte : 'totp' (défaut), 'email' (code reçu par courriel),
  -- ou 'both' (les deux ; la personne choisit lequel utiliser). Au moins un, jamais les deux exigés ensemble.
  mfa_kind TEXT NOT NULL DEFAULT 'totp' CHECK(mfa_kind IN('totp','email','both')),
  -- facteur e-mail actif : autorise (1) ou non (0, défaut) la validation des actions sensibles par code e-mail frais.
  email_sensible INTEGER NOT NULL DEFAULT 0,
  created INTEGER NOT NULL) STRICT;
CREATE TABLE roles(id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE) STRICT;
CREATE TABLE role_perms(
  role_id INTEGER NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
  perm TEXT NOT NULL, level INTEGER NOT NULL CHECK(level IN(1,2)), PRIMARY KEY(role_id,perm)) STRICT;
CREATE TABLE user_roles(
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role_id INTEGER NOT NULL REFERENCES roles(id) ON DELETE CASCADE, PRIMARY KEY(user_id,role_id)) STRICT;
CREATE TABLE ugroups(id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE) STRICT;
CREATE TABLE ugroup_members(
  group_id INTEGER NOT NULL REFERENCES ugroups(id) ON DELETE CASCADE,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, PRIMARY KEY(group_id,user_id)) STRICT;
CREATE TABLE machines(
  id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE, host TEXT NOT NULL, port INTEGER NOT NULL,
  auth TEXT NOT NULL CHECK(auth IN('mslogon','vnc','none')), allow_weak INTEGER NOT NULL DEFAULT 0,
  kind TEXT NOT NULL DEFAULT 'vnc' CHECK(kind IN('vnc','ssh','web')),
  scheme TEXT NOT NULL DEFAULT '' CHECK(scheme IN('','http','https')),
  ultravnc INTEGER NOT NULL DEFAULT 0,
  account_id INTEGER REFERENCES accounts(id) ON DELETE SET NULL,
  dossier TEXT NOT NULL DEFAULT '',
  ssh_anciens INTEGER NOT NULL DEFAULT 0, echange TEXT NOT NULL DEFAULT '', echange_le INTEGER NOT NULL DEFAULT 0) STRICT;
CREATE TABLE mgroups(id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE,
  need_reason INTEGER NOT NULL DEFAULT 0, need_mfa INTEGER NOT NULL DEFAULT 0) STRICT;
CREATE TABLE mgroup_members(
  group_id INTEGER NOT NULL REFERENCES mgroups(id) ON DELETE CASCADE,
  machine_id INTEGER NOT NULL REFERENCES machines(id) ON DELETE CASCADE, PRIMARY KEY(group_id,machine_id)) STRICT;
CREATE TABLE accounts(
  id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE, username TEXT NOT NULL DEFAULT '',
  networks TEXT NOT NULL, secret_enc BLOB, secret_pending_enc BLOB,
  coffre_fiche INTEGER NOT NULL DEFAULT 0, coffre_sceau BLOB) STRICT;
CREATE TABLE coffre(id INTEGER PRIMARY KEY CHECK(id=1), actif INTEGER NOT NULL DEFAULT 0, url TEXT NOT NULL DEFAULT '',
  empreinte TEXT NOT NULL DEFAULT '', reseaux TEXT NOT NULL DEFAULT '', login TEXT NOT NULL DEFAULT '',
  secret_enc BLOB, maj INTEGER NOT NULL DEFAULT 0) STRICT;
INSERT INTO coffre(id) VALUES(1);
CREATE TABLE timeframes(id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE, hours TEXT NOT NULL) STRICT;
CREATE TABLE grants(
  id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE, enabled INTEGER NOT NULL DEFAULT 1,
  ugroup_id INTEGER NOT NULL REFERENCES ugroups(id), mgroup_id INTEGER NOT NULL REFERENCES mgroups(id),
  account_id INTEGER REFERENCES accounts(id), timeframe_id INTEGER NOT NULL REFERENCES timeframes(id),
  features INTEGER NOT NULL DEFAULT 0,
  quorum INTEGER NOT NULL DEFAULT 0 CHECK(quorum BETWEEN 0 AND 5), approvers_id INTEGER REFERENCES ugroups(id),
  need_reason INTEGER NOT NULL DEFAULT 0, need_mfa INTEGER NOT NULL DEFAULT 0, record INTEGER NOT NULL DEFAULT 1,
  max_min INTEGER NOT NULL DEFAULT 120 CHECK(max_min BETWEEN 1 AND 600),
  idle_min INTEGER NOT NULL DEFAULT 15 CHECK(idle_min BETWEEN 1 AND 120),
  CHECK(quorum=0 OR approvers_id IS NOT NULL)) STRICT;
-- Tables requests/votes et colonnes grants.quorum/approvers_id : vestiges de l'ancienne
-- approbation à quorum, retirée. Conservées par la règle « migrations additives seulement » ;
-- plus aucun code ne les lit ni ne les écrit. L'accès se décide par le rôle, le groupe et la
-- plage horaire (voir access.Check), avec MFA et déblocage exceptionnel éventuels.
CREATE TABLE requests(
  id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  grant_id INTEGER NOT NULL REFERENCES grants(id) ON DELETE CASCADE,
  machine_id INTEGER NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
  reason TEXT NOT NULL, created INTEGER NOT NULL, expires INTEGER NOT NULL,
  granted_min INTEGER NOT NULL, used INTEGER NOT NULL DEFAULT 0) STRICT;
CREATE TABLE votes(
  request_id INTEGER NOT NULL REFERENCES requests(id) ON DELETE CASCADE,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  ok INTEGER NOT NULL, comment TEXT NOT NULL, ts INTEGER NOT NULL, PRIMARY KEY(request_id,user_id)) STRICT;
CREATE TABLE web_sessions(
  hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  stage TEXT NOT NULL, created INTEGER NOT NULL, last_seen INTEGER NOT NULL, ip TEXT NOT NULL) STRICT;
CREATE TABLE tickets(
  hash TEXT PRIMARY KEY, web_hash TEXT NOT NULL REFERENCES web_sessions(hash) ON DELETE CASCADE,
  machine_id INTEGER NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
  grant_id INTEGER NOT NULL REFERENCES grants(id) ON DELETE CASCADE,
  request_id INTEGER REFERENCES requests(id) ON DELETE CASCADE,
  reason TEXT NOT NULL, mfa INTEGER NOT NULL, expires INTEGER NOT NULL,
  preuve BLOB) STRICT; -- sceau de la passerelle (internal/gateway/preuve.go) ; sans lui, la ligne ne vaut rien
CREATE TABLE web_tokens(
  hash TEXT PRIMARY KEY, web_hash TEXT NOT NULL REFERENCES web_sessions(hash) ON DELETE CASCADE,
  machine_id INTEGER NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
  grant_id INTEGER NOT NULL REFERENCES grants(id) ON DELETE CASCADE,
  started INTEGER NOT NULL, expires INTEGER NOT NULL, kill INTEGER NOT NULL DEFAULT 0,
  -- motif et TOTP présentés à l'ouverture ; dernière activité ; ligne de vnc_sessions (0 = pas encore ouverte).
  reason TEXT NOT NULL DEFAULT '', mfa INTEGER NOT NULL DEFAULT 0,
  last_seen INTEGER NOT NULL DEFAULT 0, session_id INTEGER NOT NULL DEFAULT 0,
  -- nom d'hôte exact où la console a été ouverte, et sceau de la passerelle.
  hote TEXT NOT NULL DEFAULT '', preuve BLOB) STRICT;
CREATE TABLE web_handoff(
  hash TEXT PRIMARY KEY, web_hash TEXT NOT NULL REFERENCES web_sessions(hash) ON DELETE CASCADE,
  machine_id INTEGER NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
  grant_id INTEGER NOT NULL REFERENCES grants(id) ON DELETE CASCADE,
  expires INTEGER NOT NULL,
  reason TEXT NOT NULL DEFAULT '', mfa INTEGER NOT NULL DEFAULT 0,
  preuve BLOB) STRICT;
CREATE TABLE vnc_sessions(
  id INTEGER PRIMARY KEY, user_name TEXT NOT NULL, machine_name TEXT NOT NULL, account_name TEXT NOT NULL,
  grant_name TEXT NOT NULL, ip TEXT NOT NULL, features INTEGER NOT NULL, reason TEXT NOT NULL,
  started INTEGER NOT NULL, ended INTEGER, end_reason TEXT NOT NULL DEFAULT '',
  recording TEXT NOT NULL DEFAULT '', kill INTEGER NOT NULL DEFAULT 0,
  hold INTEGER NOT NULL DEFAULT 0,
  web INTEGER NOT NULL DEFAULT 0,
  -- protocole de la session, écrit par la passerelle ; vide = inconnu (session d'une version ancienne).
  protocole TEXT NOT NULL DEFAULT '' CHECK(protocole IN('','vnc','ssh','web'))) STRICT;
CREATE INDEX vnc_sessions_debut ON vnc_sessions(started);
CREATE INDEX vnc_sessions_ouvertes ON vnc_sessions(started) WHERE ended IS NULL;
CREATE TABLE throttle(
  key TEXT PRIMARY KEY, fails INTEGER NOT NULL, until INTEGER NOT NULL, last INTEGER NOT NULL) STRICT;
-- Clés FIDO2/WebAuthn enrôlées par les utilisateurs (MFA fort). La clé publique n'est pas un
-- secret ; aucune donnée secrète n'est stockée ici. cred_json porte l'enregistrement complet
-- de la clé (clé publique COSE et compteur anti-clone compris), cred_id sert d'index unique.
CREATE TABLE webauthn_creds(
  id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  cred_id BLOB NOT NULL UNIQUE, cred_json BLOB NOT NULL,
  name TEXT NOT NULL DEFAULT '', created INTEGER NOT NULL) STRICT;
CREATE TABLE ssh_host_keys(
  machine_id INTEGER PRIMARY KEY REFERENCES machines(id) ON DELETE CASCADE,
  algo TEXT NOT NULL, key BLOB NOT NULL, fingerprint TEXT NOT NULL, first_seen INTEGER NOT NULL,
  -- validation par une personne (valide_le = 0 : jamais), scellée par la passerelle.
  valide_par TEXT NOT NULL DEFAULT '', valide_le INTEGER NOT NULL DEFAULT 0, sceau BLOB) STRICT;
CREATE TABLE machine_web(
  machine_id INTEGER PRIMARY KEY REFERENCES machines(id) ON DELETE CASCADE,
  port INTEGER NOT NULL, enabled INTEGER NOT NULL DEFAULT 0) STRICT;
CREATE TABLE machine_ssh(
  machine_id INTEGER PRIMARY KEY REFERENCES machines(id) ON DELETE CASCADE,
  port INTEGER NOT NULL) STRICT;
CREATE TABLE machine_certs(
  machine_id INTEGER NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
  fingerprint TEXT NOT NULL, note TEXT NOT NULL DEFAULT '', pinned_by TEXT NOT NULL DEFAULT '',
  pinned_at INTEGER NOT NULL, cert_expires INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(machine_id,fingerprint)) STRICT;
-- Favoris : marque-page PUREMENT VISUEL ET PERSONNEL posé par un utilisateur sur un de ses
-- accès (couple autorisation+cible). Un favori n'accorde AUCUN droit et n'est jamais exigé
-- côté passerelle : access.Check reste la seule porte d'accès. Les clés cascadent à la
-- suppression de l'utilisateur, de l'autorisation ou de la cible, comme pour web_tokens.
CREATE TABLE favorites(
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  grant_id INTEGER NOT NULL REFERENCES grants(id) ON DELETE CASCADE,
  machine_id INTEGER NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
  PRIMARY KEY(user_id,grant_id,machine_id)) STRICT;
-- Déblocage exceptionnel hors plage horaire (« bris de glace ») : une ligne autorise UN
-- utilisateur à atteindre UNE cible par UNE autorisation EN DEHORS de sa plage horaire, et rien
-- d'autre (le motif, les réseaux et l'enregistrement restent exigés). Posée seulement après un MFA
-- renouvelé, bornée par expires, et consultée par access.Check côté passerelle. Les clés cascadent
-- comme pour favorites.
CREATE TABLE breakglass(
  id INTEGER PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  grant_id INTEGER NOT NULL REFERENCES grants(id) ON DELETE CASCADE,
  machine_id INTEGER NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
  reason TEXT NOT NULL, created INTEGER NOT NULL, expires INTEGER NOT NULL,
  preuve BLOB) STRICT;
-- Réglages SMTP pour l'envoi du code e-mail (2e facteur). Ligne unique (id=1). Le mot de passe
-- (password_enc) est SCELLÉ par le coffre (contexte vault.SMTPContext) : seule la passerelle peut
-- l'ouvrir, le portail ne le lit jamais (invariant 1). Désactivé par défaut (enabled=0).
CREATE TABLE smtp(
  id INTEGER PRIMARY KEY CHECK(id=1),
  enabled INTEGER NOT NULL DEFAULT 0,
  host TEXT NOT NULL DEFAULT '',
  port INTEGER NOT NULL DEFAULT 587,
  security TEXT NOT NULL DEFAULT 'starttls' CHECK(security IN('starttls','tls')),
  sender TEXT NOT NULL DEFAULT '',
  username TEXT NOT NULL DEFAULT '',
  password_enc BLOB) STRICT;
INSERT INTO smtp(id) VALUES(1);
-- Code e-mail à usage unique (2e facteur) : une ligne par utilisateur ET par usage (purpose :
-- 'connexion' ou 'sensible' pour une action sensible). Un code de connexion ne vaut jamais pour une
-- action sensible, et inversement. Seule l'empreinte du code est stockée (jamais le code en clair), la
-- validité est bornée (expires), les essais sont comptés (tries), l'envoi est limité (last_sent pour la
-- cadence par minute, win_start/win_count pour le plafond horaire). Clés en cascade sur l'utilisateur.
CREATE TABLE email_codes(
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  purpose TEXT NOT NULL DEFAULT 'connexion' CHECK(purpose IN('connexion','sensible')),
  code_hash TEXT NOT NULL, expires INTEGER NOT NULL, tries INTEGER NOT NULL DEFAULT 0,
  last_sent INTEGER NOT NULL DEFAULT 0, win_start INTEGER NOT NULL DEFAULT 0,
  win_count INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY(user_id,purpose)) STRICT;
CREATE TABLE audit(
  id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, actor TEXT NOT NULL, ip TEXT NOT NULL,
  event TEXT NOT NULL, detail TEXT NOT NULL, prev TEXT NOT NULL, hash TEXT NOT NULL) STRICT;
CREATE INDEX audit_ts ON audit(ts);
-- les seuls événements lus par le tableau de bord et le centre d'alertes (evAlertes, internal/portal/alertes.go).
CREATE INDEX audit_alertes ON audit(ts,event) WHERE event IN('acces.debloque','acces.refuse','cible.echange_affaibli','coffre.echec','connexion.administrateur_complet','connexion.refusee','enregistrement.dossier_refuse','journal.repere_different','session.refusee','session.ssh.refusee','session.web.refusee');
CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit BEGIN SELECT RAISE(ABORT,'journal en ajout seul'); END;
CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit BEGIN SELECT RAISE(ABORT,'journal en ajout seul'); END;

INSERT INTO timeframes(id,name,hours) VALUES
 (1,'Toujours','16777215,16777215,16777215,16777215,16777215,16777215,16777215'),
 (2,'Journée ouvrée','524160,524160,524160,524160,524160,0,0');
INSERT INTO roles(id,name) VALUES(1,'Administrateur des accès'),(2,'Responsable sécurité'),(4,'Auditeur'),(5,'Utilisateur'),(6,'Administrateur complet');
INSERT INTO role_perms VALUES
 (1,'users',2),(1,'targets',2),(1,'accounts',2),(1,'grants',2),(1,'sessions',2),(1,'audit',1),
 (2,'users',1),(2,'targets',1),(2,'grants',1),(2,'sessions',2),(2,'recordings',1),(2,'audit',1),(2,'roles',2),
 (4,'users',1),(4,'targets',1),(4,'grants',1),(4,'recordings',1),(4,'audit',1),(4,'roles',1),
 (5,'connect',2),
 (6,'full',2),(6,'users',2),(6,'targets',2),(6,'accounts',2),(6,'grants',2),(6,'sessions',2),(6,'recordings',2),(6,'audit',2),(6,'roles',2),(6,'connect',2);
-- plage des équipements joignables par une console web sans compte cible (anti-SSRF). Écrite par la SEULE
-- passerelle, après un facteur frais, et scellée par le coffre : une valeur modifiée ailleurs est refusée.
-- sceau NULL : jamais réglée dans l'interface, la passerelle s'en tient à BASTION_RESEAUX.
CREATE TABLE plage_equipements(
  id INTEGER PRIMARY KEY CHECK(id=1), reseaux TEXT NOT NULL DEFAULT '', sceau BLOB,
  maj INTEGER NOT NULL DEFAULT 0) STRICT;
INSERT INTO plage_equipements(id) VALUES(1);
-- fond de la page de connexion choisi par un administrateur, toujours ré-encodé par le bastion. Sans ligne :
-- fond par défaut.
CREATE TABLE fond_connexion(
  id INTEGER PRIMARY KEY CHECK(id=1), type TEXT NOT NULL CHECK(type IN('image/jpeg','image/png')),
  image BLOB NOT NULL, maj INTEGER NOT NULL) STRICT;
-- alertes marquées « vues » : la clé d'une alerte, le dernier fait vu, par qui et quand. Une alerte reparaît dès
-- qu'un autre fait arrive. Le journal, lui, n'est jamais touché.
CREATE TABLE alertes_vues(
  cle TEXT PRIMARY KEY, fait TEXT NOT NULL, par TEXT NOT NULL, le INTEGER NOT NULL) STRICT;
-- dernier numéro donné, par sorte de fiche : un numéro d'équipement ne sert jamais deux fois.
CREATE TABLE numeros(nom TEXT PRIMARY KEY, dernier INTEGER NOT NULL) STRICT;
INSERT INTO numeros VALUES('machine',0);
-- réglages de l'envoi du journal d'audit vers un collecteur syslog distant (TCP+TLS, RFC 5424). Désactivé
-- au départ. ca_cert : PEM du CA ou du certificat épinglé du collecteur (vide = racines système). envoye :
-- id du dernier événement transmis, pour reprendre sans trou ni doublon après un redémarrage.
CREATE TABLE syslog(
  id INTEGER PRIMARY KEY CHECK(id=1), enabled INTEGER NOT NULL DEFAULT 0,
  host TEXT NOT NULL DEFAULT '', port INTEGER NOT NULL DEFAULT 6514,
  ca_cert TEXT NOT NULL DEFAULT '', envoye INTEGER NOT NULL DEFAULT 0) STRICT;
INSERT INTO syslog(id) VALUES(1);
-- Sceau des règles de droits. Chaque règle (qui a quel rôle, ce que porte un rôle, une autorisation,
-- l'appartenance à un groupe, une plage horaire, les exigences d'un groupe de cibles) porte un sceau
-- du coffre, posé par la SEULE passerelle, lié au contenu autorisant de la règle. Un portail compromis
-- qui écrirait une règle sans sceau, ou modifierait une règle scellée, produit une règle que la
-- passerelle refuse. genre = famille de règle ; cle = identité de la règle dans sa table. La passerelle
-- scelle l'existant à son démarrage (amorçage), donc une base d'avant ce changement n'est pas bloquée.
CREATE TABLE droits_sceau(
  genre TEXT NOT NULL, cle TEXT NOT NULL, sceau BLOB NOT NULL, PRIMARY KEY(genre,cle)) STRICT;
PRAGMA user_version=27;
`

// Open ouvre (ou crée) la base. Le fichier est partagé par le groupe système « bastion ».
func Open(path string) (*sql.DB, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o660)
	switch {
	case err == nil:
		f.Close()
		// L'umask du service peut retirer l'écriture de groupe.
		if err := os.Chmod(path, 0o660); err != nil {
			return nil, err
		}
	case !os.IsExist(err):
		return nil, err
	}
	q := url.Values{}
	for _, p := range []string{"busy_timeout(5000)", "journal_mode(WAL)", "foreign_keys(1)", "synchronous(FULL)", "trusted_schema(0)"} {
		q.Add("_pragma", p)
	}
	q.Set("_txlock", "immediate")
	d, err := sql.Open("sqlite", "file:"+path+"?"+q.Encode())
	if err != nil {
		return nil, err
	}
	d.SetMaxOpenConns(8)
	if err := migrate(d); err != nil {
		d.Close()
		return nil, fmt.Errorf("ouverture de la base: %w", err)
	}
	return d, nil
}

// latestVersion est la version courante du schéma. Le schéma « frais » ci-dessus la pose
// directement ; une base plus ancienne est amenée à cette version par les migrations.
const latestVersion = 27

// migrations[v] fait passer la base de la version v à v+1. À compléter à chaque évolution.
var migrations = map[int]string{
	1: `ALTER TABLE vnc_sessions ADD COLUMN hold INTEGER NOT NULL DEFAULT 0;`,
	2: `CREATE TABLE ssh_host_keys(
  machine_id INTEGER PRIMARY KEY REFERENCES machines(id) ON DELETE CASCADE,
  algo TEXT NOT NULL, key BLOB NOT NULL, fingerprint TEXT NOT NULL, first_seen INTEGER NOT NULL) STRICT;`,
	3: `CREATE TABLE machine_web(
  machine_id INTEGER PRIMARY KEY REFERENCES machines(id) ON DELETE CASCADE,
  port INTEGER NOT NULL, enabled INTEGER NOT NULL DEFAULT 0) STRICT;
CREATE TABLE machine_ssh(
  machine_id INTEGER PRIMARY KEY REFERENCES machines(id) ON DELETE CASCADE,
  port INTEGER NOT NULL) STRICT;
CREATE TABLE machine_certs(
  machine_id INTEGER NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
  fingerprint TEXT NOT NULL, note TEXT NOT NULL DEFAULT '', pinned_by TEXT NOT NULL DEFAULT '',
  pinned_at INTEGER NOT NULL, PRIMARY KEY(machine_id,fingerprint)) STRICT;`,
	4: `CREATE TABLE web_tokens(
  hash TEXT PRIMARY KEY, web_hash TEXT NOT NULL REFERENCES web_sessions(hash) ON DELETE CASCADE,
  machine_id INTEGER NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
  grant_id INTEGER NOT NULL REFERENCES grants(id) ON DELETE CASCADE,
  started INTEGER NOT NULL, expires INTEGER NOT NULL, kill INTEGER NOT NULL DEFAULT 0) STRICT;`,
	5: `CREATE TABLE web_handoff(
  hash TEXT PRIMARY KEY, web_hash TEXT NOT NULL REFERENCES web_sessions(hash) ON DELETE CASCADE,
  machine_id INTEGER NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
  grant_id INTEGER NOT NULL REFERENCES grants(id) ON DELETE CASCADE,
  expires INTEGER NOT NULL) STRICT;`,
	6: `ALTER TABLE machine_certs ADD COLUMN cert_expires INTEGER NOT NULL DEFAULT 0;`,
	7: `ALTER TABLE users ADD COLUMN auth_source TEXT NOT NULL DEFAULT 'local';`,
	8: `CREATE TABLE webauthn_creds(
  id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  cred_id BLOB NOT NULL UNIQUE, cred_json BLOB NOT NULL,
  name TEXT NOT NULL DEFAULT '', created INTEGER NOT NULL) STRICT;`,
	// Type de cible : une cible a désormais un type unique (vnc, ssh ou web), comme un vrai bastion.
	// Les cibles existantes restent en 'vnc' (défaut). scheme ne concerne que les cibles web.
	9: `ALTER TABLE machines ADD COLUMN kind TEXT NOT NULL DEFAULT 'vnc' CHECK(kind IN('vnc','ssh','web'));
ALTER TABLE machines ADD COLUMN scheme TEXT NOT NULL DEFAULT '' CHECK(scheme IN('','http','https'));`,
	// Marqueur « poste UltraVNC » : un poste UltraVNC authentifié par simple mot de passe VNC peut
	// quand même proposer les fonctions avancées (transfert de fichiers, chat, choix d'écran, blocage).
	// Ce drapeau les active sans dépendre de MS-Logon. Par défaut 0 : les cibles existantes ne changent pas.
	10: `ALTER TABLE machines ADD COLUMN ultravnc INTEGER NOT NULL DEFAULT 0;`,
	// Favoris : marque-page purement visuel et personnel (aucun droit accordé). Clés en cascade
	// comme web_tokens (suppression de l'utilisateur, de l'autorisation ou de la cible).
	11: `CREATE TABLE favorites(
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  grant_id INTEGER NOT NULL REFERENCES grants(id) ON DELETE CASCADE,
  machine_id INTEGER NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
  PRIMARY KEY(user_id,grant_id,machine_id)) STRICT;`,
	// Lien direct cible -> compte (1 pour 1) : les identifiants sont désormais saisis sur la cible,
	// et le « compte cible » n'apparaît plus dans l'autorisation. Colonne additive et réversible
	// (le retour arrière reste la restauration de la sauvegarde). Reprise des données : chaque cible
	// adopte le compte de ses autorisations s'il n'y en a qu'UN SEUL ; une cible desservie par
	// plusieurs comptes reste à NULL et continue de fonctionner via l'ancien chemin (le compte de
	// l'autorisation). ON DELETE SET NULL : supprimer un compte délie la cible, sans la supprimer.
	12: `ALTER TABLE machines ADD COLUMN account_id INTEGER REFERENCES accounts(id) ON DELETE SET NULL;
` + backfillLienCompte,
	13: `CREATE TABLE breakglass(
  id INTEGER PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  grant_id INTEGER NOT NULL REFERENCES grants(id) ON DELETE CASCADE,
  machine_id INTEGER NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
  reason TEXT NOT NULL, created INTEGER NOT NULL, expires INTEGER NOT NULL) STRICT;`,
	// Consoles web soumises aux mêmes conditions que le VNC et le SSH : motif et TOTP suivent le
	// passage puis le jeton, et chaque console ouverte a sa ligne dans vnc_sessions (web=1). Un jeton
	// antérieur a mfa=0 et aucun motif : il est refusé si l'autorisation les exige.
	14: `ALTER TABLE web_handoff ADD COLUMN reason TEXT NOT NULL DEFAULT '';
ALTER TABLE web_handoff ADD COLUMN mfa INTEGER NOT NULL DEFAULT 0;
ALTER TABLE web_tokens ADD COLUMN reason TEXT NOT NULL DEFAULT '';
ALTER TABLE web_tokens ADD COLUMN mfa INTEGER NOT NULL DEFAULT 0;
ALTER TABLE web_tokens ADD COLUMN last_seen INTEGER NOT NULL DEFAULT 0;
ALTER TABLE web_tokens ADD COLUMN session_id INTEGER NOT NULL DEFAULT 0;
ALTER TABLE vnc_sessions ADD COLUMN web INTEGER NOT NULL DEFAULT 0;`,
	// Colonne d'attente pour la rotation d'un secret de compte cible : le nouveau secret y est
	// scellé AVANT d'être posé sur la cible, pour qu'un arrêt en pleine rotation ne perde jamais
	// l'accès (on peut reprendre avec l'ancien ou le nouveau). Promue dans secret_enc au succès,
	// vidée sinon. Additive et réversible par restauration de la sauvegarde.
	15: `ALTER TABLE accounts ADD COLUMN secret_pending_enc BLOB;`,
	// Deuxième facteur par code e-mail. Ajouts additifs : l'adresse e-mail du compte (tous comptes,
	// locaux compris, vide par défaut), le ou les facteurs de 2e authentification par compte (mfa_kind :
	// 'totp' par défaut, 'email', ou 'both') et l'autorisation d'agir sur le sensible par e-mail (email_sensible, 0 par
	// défaut), les réglages SMTP (ligne unique, désactivés par défaut, mot de passe scellé par le coffre)
	// et la table du code à usage unique par utilisateur et par usage (empreinte seule, validité bornée,
	// essais et cadence d'envoi comptés). Réversible par restauration de la sauvegarde.
	16: `ALTER TABLE users ADD COLUMN email TEXT NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN mfa_kind TEXT NOT NULL DEFAULT 'totp' CHECK(mfa_kind IN('totp','email','both'));
ALTER TABLE users ADD COLUMN email_sensible INTEGER NOT NULL DEFAULT 0;
CREATE TABLE smtp(
  id INTEGER PRIMARY KEY CHECK(id=1),
  enabled INTEGER NOT NULL DEFAULT 0,
  host TEXT NOT NULL DEFAULT '',
  port INTEGER NOT NULL DEFAULT 587,
  security TEXT NOT NULL DEFAULT 'starttls' CHECK(security IN('starttls','tls')),
  sender TEXT NOT NULL DEFAULT '',
  username TEXT NOT NULL DEFAULT '',
  password_enc BLOB) STRICT;
INSERT INTO smtp(id) VALUES(1);
CREATE TABLE email_codes(
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  purpose TEXT NOT NULL DEFAULT 'connexion' CHECK(purpose IN('connexion','sensible')),
  code_hash TEXT NOT NULL, expires INTEGER NOT NULL, tries INTEGER NOT NULL DEFAULT 0,
  last_sent INTEGER NOT NULL DEFAULT 0, win_start INTEGER NOT NULL DEFAULT 0,
  win_count INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY(user_id,purpose)) STRICT;`,
	// Plage des équipements réglable dans l'interface (écrite et scellée par la passerelle, vide au départ :
	// BASTION_RESEAUX continue de valoir) et fond de la page de connexion. Deux tables nouvelles, rien
	// d'existant n'est touché. Réversible par restauration de la sauvegarde.
	17: `CREATE TABLE plage_equipements(
  id INTEGER PRIMARY KEY CHECK(id=1), reseaux TEXT NOT NULL DEFAULT '', sceau BLOB,
  maj INTEGER NOT NULL DEFAULT 0) STRICT;
INSERT INTO plage_equipements(id) VALUES(1);
CREATE TABLE fond_connexion(
  id INTEGER PRIMARY KEY CHECK(id=1), type TEXT NOT NULL CHECK(type IN('image/jpeg','image/png')),
  image BLOB NOT NULL, maj INTEGER NOT NULL) STRICT;`,
	// Conditions d'accès par groupe de cibles (motif, facteur frais ; aucune au départ) et dossier autorisé des
	// transferts de fichiers par cible (vide = réglage d'origine, voir internal/chemin). Trois colonnes
	// ajoutées, rien d'existant n'est touché. Réversible par restauration de la sauvegarde.
	18: `ALTER TABLE mgroups ADD COLUMN need_reason INTEGER NOT NULL DEFAULT 0;
ALTER TABLE mgroups ADD COLUMN need_mfa INTEGER NOT NULL DEFAULT 0;
ALTER TABLE machines ADD COLUMN dossier TEXT NOT NULL DEFAULT '';`,
	// Sceau de la passerelle sur les tickets, passages, consoles et déblocages (une ligne sans sceau ne vaut
	// plus rien : tickets et consoles sont déjà clos par le redémarrage, un déblocage en cours est à refaire),
	// et validation des clés d'hôte SSH (les clés déjà épinglées restent exigées, « jamais validées »). Colonnes
	// ajoutées seulement, réversible par restauration de la sauvegarde.
	19: `ALTER TABLE tickets ADD COLUMN preuve BLOB;
ALTER TABLE web_handoff ADD COLUMN preuve BLOB;
ALTER TABLE web_tokens ADD COLUMN hote TEXT NOT NULL DEFAULT '';
ALTER TABLE web_tokens ADD COLUMN preuve BLOB;
ALTER TABLE breakglass ADD COLUMN preuve BLOB;
ALTER TABLE ssh_host_keys ADD COLUMN valide_par TEXT NOT NULL DEFAULT '';
ALTER TABLE ssh_host_keys ADD COLUMN valide_le INTEGER NOT NULL DEFAULT 0;
ALTER TABLE ssh_host_keys ADD COLUMN sceau BLOB;`,
	// Protocole de chaque session, et index sur les dates du journal et des sessions (lire les dernières
	// heures sans relire tout l'historique). Les sessions passées sont complétées d'après ce qui est déjà
	// écrit : console web, nom de l'enregistrement, puis ligne d'ouverture au journal (« n° 12, … »). Sans
	// trace, le protocole reste vide : inconnu, jamais deviné. Le journal n'est que lu. Une colonne et deux
	// index ajoutés, réversible par restauration de la sauvegarde.
	20: `ALTER TABLE vnc_sessions ADD COLUMN protocole TEXT NOT NULL DEFAULT '' CHECK(protocole IN('','vnc','ssh','web'));
UPDATE vnc_sessions SET protocole='web' WHERE web=1;
UPDATE vnc_sessions SET protocole=substr(recording,1,3) WHERE protocole='' AND (recording GLOB 'ssh-*' OR recording GLOB 'vnc-*');
UPDATE vnc_sessions SET protocole='ssh' WHERE protocole='' AND id IN(
  SELECT CAST(substr(detail,4) AS INTEGER) FROM audit WHERE event='session.ssh.ouverte' AND detail GLOB 'n° [0-9]*');
UPDATE vnc_sessions SET protocole='vnc' WHERE protocole='' AND id IN(
  SELECT CAST(substr(detail,4) AS INTEGER) FROM audit WHERE event='session.ouverte' AND detail GLOB 'n° [0-9]*');
CREATE INDEX audit_ts ON audit(ts);
CREATE INDEX vnc_sessions_debut ON vnc_sessions(started);`,
	// Centre d'alertes : une table pour les alertes marquées « vues », et deux index partiels, petits, pour lire
	// les refus et les sessions ouvertes sans parcourir tout le journal toutes les 30 secondes. Rien d'existant
	// n'est touché, le journal n'est que lu. Réversible par restauration de la sauvegarde.
	21: `CREATE TABLE alertes_vues(
  cle TEXT PRIMARY KEY, fait TEXT NOT NULL, par TEXT NOT NULL, le INTEGER NOT NULL) STRICT;
CREATE INDEX audit_alertes ON audit(ts,event) WHERE event IN('acces.debloque','acces.refuse','connexion.administrateur_complet','connexion.refusee','session.refusee','session.ssh.refusee','session.web.refusee');
CREATE INDEX vnc_sessions_ouvertes ON vnc_sessions(started) WHERE ended IS NULL;`,
	// Numéro du dernier équipement créé, pour ne jamais redonner celui d'un équipement supprimé. L'index des
	// alertes est refait pour couvrir quatre événements de plus : il ne contient aucune donnée propre, le journal
	// n'est que lu. Réversible par restauration de la sauvegarde.
	22: `CREATE TABLE numeros(nom TEXT PRIMARY KEY, dernier INTEGER NOT NULL) STRICT;
INSERT INTO numeros SELECT 'machine',coalesce(max(id),0) FROM machines;
DROP INDEX audit_alertes;
CREATE INDEX audit_alertes ON audit(ts,event) WHERE event IN('acces.debloque','acces.refuse','cible.echange_affaibli','coffre.echec','connexion.administrateur_complet','connexion.refusee','enregistrement.dossier_refuse','journal.repere_different','session.refusee','session.ssh.refusee','session.web.refusee');`,
	// Échange de clés obtenu avec chaque équipement, affiché sur sa fiche, et exception « anciens algorithmes SSH »
	// (décochée partout). Colonnes ajoutées, rien d'existant n'est touché.
	23: `ALTER TABLE machines ADD COLUMN ssh_anciens INTEGER NOT NULL DEFAULT 0;
ALTER TABLE machines ADD COLUMN echange TEXT NOT NULL DEFAULT '';
ALTER TABLE machines ADD COLUMN echange_le INTEGER NOT NULL DEFAULT 0;`,
	// Coffre TeamPass : une table pour ses réglages (désactivé), et le lien éventuel d'un compte avec une fiche.
	24: `CREATE TABLE coffre(id INTEGER PRIMARY KEY CHECK(id=1), actif INTEGER NOT NULL DEFAULT 0, url TEXT NOT NULL DEFAULT '',
  empreinte TEXT NOT NULL DEFAULT '', reseaux TEXT NOT NULL DEFAULT '', login TEXT NOT NULL DEFAULT '',
  secret_enc BLOB, maj INTEGER NOT NULL DEFAULT 0) STRICT;
INSERT INTO coffre(id) VALUES(1);
ALTER TABLE accounts ADD COLUMN coffre_fiche INTEGER NOT NULL DEFAULT 0;
ALTER TABLE accounts ADD COLUMN coffre_sceau BLOB;`,
	// Journal distant : une table pour les réglages de l'envoi du journal d'audit vers un collecteur
	// syslog (TCP+TLS), désactivé au départ. Table nouvelle, rien d'existant n'est touché. Réversible
	// par restauration de la sauvegarde.
	25: `CREATE TABLE syslog(
  id INTEGER PRIMARY KEY CHECK(id=1), enabled INTEGER NOT NULL DEFAULT 0,
  host TEXT NOT NULL DEFAULT '', port INTEGER NOT NULL DEFAULT 6514,
  ca_cert TEXT NOT NULL DEFAULT '', envoye INTEGER NOT NULL DEFAULT 0) STRICT;
INSERT INTO syslog(id) VALUES(1);`,
	// Sceau des règles de droits dans une table dédiée (voir le schéma frais). La passerelle scelle
	// l'existant à son démarrage ; la seule migration ne bloque aucun accès.
	26: `CREATE TABLE droits_sceau(
  genre TEXT NOT NULL, cle TEXT NOT NULL, sceau BLOB NOT NULL, PRIMARY KEY(genre,cle)) STRICT;`,
}

// backfillLienCompte relie chaque cible au compte de ses autorisations quand il n'y en a qu'UN
// SEUL (cas 1 pour 1). Une cible desservie par plusieurs comptes distincts reste à NULL. Partagé
// avec le test pour éviter toute divergence entre la migration et ce qui est vérifié.
const backfillLienCompte = `UPDATE machines SET account_id=(
  SELECT min(g.account_id) FROM grants g JOIN mgroup_members mm ON mm.group_id=g.mgroup_id
  WHERE mm.machine_id=machines.id AND g.account_id IS NOT NULL)
WHERE (
  SELECT count(DISTINCT g.account_id) FROM grants g JOIN mgroup_members mm ON mm.group_id=g.mgroup_id
  WHERE mm.machine_id=machines.id AND g.account_id IS NOT NULL)=1;`

func migrate(d *sql.DB) error {
	tx, err := d.BeginTx(context.Background(), nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var v int
	if err := tx.QueryRow(`PRAGMA user_version`).Scan(&v); err != nil {
		return err
	}
	if v == 0 {
		if _, err := tx.Exec(schema); err != nil { // le schéma pose user_version = latestVersion
			return err
		}
		return tx.Commit()
	}
	if v > latestVersion {
		return fmt.Errorf("version de base %d inconnue", v)
	}
	for v < latestVersion {
		stmt, ok := migrations[v]
		if !ok {
			return fmt.Errorf("aucune migration de la version %d vers %d", v, v+1)
		}
		if _, err := tx.Exec(stmt); err != nil {
			return err
		}
		if _, err := tx.Exec(fmt.Sprintf(`PRAGMA user_version=%d`, v+1)); err != nil {
			return err
		}
		v++
	}
	return tx.Commit()
}

// Backup contrôle l'intégrité de la base src, en écrit une copie cohérente dans dest, puis contrôle
// la copie : une base abîmée fait échouer la sauvegarde au lieu d'être recopiée en silence. Tout
// est fait par le pilote SQLite : aucun outil externe n'est requis. src n'est jamais migrée ni
// créée, et dest ne doit pas exister. La copie n'est lisible que par son propriétaire.
func Backup(ctx context.Context, src, dest string) error {
	// Sans ce contrôle, SQLite créerait une base vide à la place d'une source absente.
	if _, err := os.Stat(src); err != nil {
		return err
	}
	f, err := os.OpenFile(dest, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	f.Close()
	if err := copier(ctx, src, dest); err != nil {
		os.Remove(dest) // jamais de copie partielle laissée derrière soi
		return err
	}
	return nil
}

func copier(ctx context.Context, src, dest string) error {
	d, err := sql.Open("sqlite", "file:"+src+"?mode=rw&_pragma=busy_timeout(5000)")
	if err != nil {
		return err
	}
	defer d.Close()
	if err := integre(ctx, d); err != nil {
		return fmt.Errorf("base d'origine : %w", err)
	}
	// VACUUM INTO accepte un fichier vide et y écrit une copie cohérente, journal WAL compris.
	if _, err := d.ExecContext(ctx, `VACUUM INTO ?`, dest); err != nil {
		return err
	}
	c, err := sql.Open("sqlite", "file:"+dest+"?mode=ro")
	if err != nil {
		return err
	}
	defer c.Close()
	if err := integre(ctx, c); err != nil {
		return fmt.Errorf("copie : %w", err)
	}
	return nil
}

func integre(ctx context.Context, d *sql.DB) error {
	var res string
	if err := d.QueryRowContext(ctx, `PRAGMA integrity_check`).Scan(&res); err != nil {
		return err
	}
	if res != "ok" {
		return fmt.Errorf("base corrompue : %s", res)
	}
	return nil
}
