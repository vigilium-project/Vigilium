-- Base d'une version antérieure, figée : ne jamais modifier. Voir conservation_test.go.
PRAGMA foreign_keys=0;
CREATE TABLE accounts(
  id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE, username TEXT NOT NULL DEFAULT '',
  networks TEXT NOT NULL, secret_enc BLOB, secret_pending_enc BLOB, coffre_fiche INTEGER NOT NULL DEFAULT 0, coffre_sceau BLOB) STRICT;
INSERT INTO "accounts" VALUES(1,'poste-01','EXEMPLE\support','10.20.0.0/24',X'A1A2',NULL,7,X'C3C4');
INSERT INTO "accounts" VALUES(2,'serveur-01','exploitation','10.20.1.0/24',X'B1B2',X'D1D2',0,NULL);
CREATE TABLE alertes_vues(
  cle TEXT PRIMARY KEY, fait TEXT NOT NULL, par TEXT NOT NULL, le INTEGER NOT NULL) STRICT;
INSERT INTO "alertes_vues" VALUES('refus:alice','3','camille',1767000000);
CREATE TABLE audit(
  id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, actor TEXT NOT NULL, ip TEXT NOT NULL,
  event TEXT NOT NULL, detail TEXT NOT NULL, prev TEXT NOT NULL, hash TEXT NOT NULL) STRICT;
INSERT INTO "audit" VALUES(1,1700001300,'camille','10.20.9.1','connexion.reussie','détail','','chaine-1');
CREATE TABLE breakglass(
  id INTEGER PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  grant_id INTEGER NOT NULL REFERENCES grants(id) ON DELETE CASCADE,
  machine_id INTEGER NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
  reason TEXT NOT NULL, created INTEGER NOT NULL, expires INTEGER NOT NULL,
  preuve BLOB) STRICT;
INSERT INTO "breakglass" VALUES(1,1,1,1,'urgence',1700001500,1700001600,X'A4A5');
CREATE TABLE coffre(id INTEGER PRIMARY KEY CHECK(id=1), actif INTEGER NOT NULL DEFAULT 0, url TEXT NOT NULL DEFAULT '',
  empreinte TEXT NOT NULL DEFAULT '', reseaux TEXT NOT NULL DEFAULT '', login TEXT NOT NULL DEFAULT '',
  secret_enc BLOB, maj INTEGER NOT NULL DEFAULT 0) STRICT;
INSERT INTO "coffre" VALUES(1,1,'https://coffre.exemple.lan','empreinte-coffre','10.20.9.0/24','bastion',X'C1C2',1700001600);
CREATE TABLE email_codes(
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  purpose TEXT NOT NULL DEFAULT 'connexion' CHECK(purpose IN('connexion','sensible')),
  code_hash TEXT NOT NULL, expires INTEGER NOT NULL, tries INTEGER NOT NULL DEFAULT 0,
  last_sent INTEGER NOT NULL DEFAULT 0, win_start INTEGER NOT NULL DEFAULT 0,
  win_count INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY(user_id,purpose)) STRICT;
INSERT INTO "email_codes" VALUES(1,'sensible','empreinte-code',1700001700,2,1700001650,1700001600,3);
CREATE TABLE favorites(
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  grant_id INTEGER NOT NULL REFERENCES grants(id) ON DELETE CASCADE,
  machine_id INTEGER NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
  PRIMARY KEY(user_id,grant_id,machine_id)) STRICT;
INSERT INTO "favorites" VALUES(1,1,1);
CREATE TABLE fond_connexion(
  id INTEGER PRIMARY KEY CHECK(id=1), type TEXT NOT NULL CHECK(type IN('image/jpeg','image/png')),
  image BLOB NOT NULL, maj INTEGER NOT NULL) STRICT;
INSERT INTO "fond_connexion" VALUES(1,'image/png',X'89504E47',1700001900);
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
INSERT INTO "grants" VALUES(1,'Support postes',1,1,1,1,20,111,0,NULL,1,1,0,45,7);
INSERT INTO "grants" VALUES(2,'Exploitation',0,2,2,2,2,3,1,1,0,1,1,90,12);
CREATE TABLE machine_certs(
  machine_id INTEGER NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
  fingerprint TEXT NOT NULL, note TEXT NOT NULL DEFAULT '', pinned_by TEXT NOT NULL DEFAULT '',
  pinned_at INTEGER NOT NULL, cert_expires INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(machine_id,fingerprint)) STRICT;
INSERT INTO "machine_certs" VALUES(3,'empreinte-cert','note','camille',1700001200,1900000000);
CREATE TABLE machine_ssh(
  machine_id INTEGER PRIMARY KEY REFERENCES machines(id) ON DELETE CASCADE,
  port INTEGER NOT NULL) STRICT;
INSERT INTO "machine_ssh" VALUES(2,2222);
CREATE TABLE machine_web(
  machine_id INTEGER PRIMARY KEY REFERENCES machines(id) ON DELETE CASCADE,
  port INTEGER NOT NULL, enabled INTEGER NOT NULL DEFAULT 0) STRICT;
INSERT INTO "machine_web" VALUES(3,8443,1);
CREATE TABLE machines(
  id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE, host TEXT NOT NULL, port INTEGER NOT NULL,
  auth TEXT NOT NULL CHECK(auth IN('mslogon','vnc','none')), allow_weak INTEGER NOT NULL DEFAULT 0,
  kind TEXT NOT NULL DEFAULT 'vnc' CHECK(kind IN('vnc','ssh','web')),
  scheme TEXT NOT NULL DEFAULT '' CHECK(scheme IN('','http','https')),
  ultravnc INTEGER NOT NULL DEFAULT 0,
  account_id INTEGER REFERENCES accounts(id) ON DELETE SET NULL,
  dossier TEXT NOT NULL DEFAULT '', ssh_anciens INTEGER NOT NULL DEFAULT 0, echange TEXT NOT NULL DEFAULT '', echange_le INTEGER NOT NULL DEFAULT 0, vnc_chiffre INTEGER NOT NULL DEFAULT 0) STRICT;
INSERT INTO "machines" VALUES(1,'poste-01','10.20.0.11',5901,'mslogon',1,'vnc','',1,1,'',0,'',0,1);
INSERT INTO "machines" VALUES(2,'serveur-01','10.20.1.21',2222,'none',0,'ssh','',0,2,'/srv/echange',1,'curve25519-sha256',1700001500,0);
INSERT INTO "machines" VALUES(3,'carte-01','10.20.1.31',8443,'none',0,'web','https',0,NULL,'',0,'',0,0);
CREATE TABLE mgroup_members(
  group_id INTEGER NOT NULL REFERENCES mgroups(id) ON DELETE CASCADE,
  machine_id INTEGER NOT NULL REFERENCES machines(id) ON DELETE CASCADE, PRIMARY KEY(group_id,machine_id)) STRICT;
INSERT INTO "mgroup_members" VALUES(1,1);
INSERT INTO "mgroup_members" VALUES(2,2);
INSERT INTO "mgroup_members" VALUES(2,3);
CREATE TABLE mgroups(id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE,
  need_reason INTEGER NOT NULL DEFAULT 0, need_mfa INTEGER NOT NULL DEFAULT 0) STRICT;
INSERT INTO "mgroups" VALUES(1,'Postes',0,1);
INSERT INTO "mgroups" VALUES(2,'Serveurs',1,0);
CREATE TABLE numeros(nom TEXT PRIMARY KEY, dernier INTEGER NOT NULL) STRICT;
INSERT INTO "numeros" VALUES('machine',3);
CREATE TABLE plage_equipements(
  id INTEGER PRIMARY KEY CHECK(id=1), reseaux TEXT NOT NULL DEFAULT '', sceau BLOB,
  maj INTEGER NOT NULL DEFAULT 0) STRICT;
INSERT INTO "plage_equipements" VALUES(1,'10.20.0.0/16',X'C3C4',1700001800);
CREATE TABLE requests(
  id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  grant_id INTEGER NOT NULL REFERENCES grants(id) ON DELETE CASCADE,
  machine_id INTEGER NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
  reason TEXT NOT NULL, created INTEGER NOT NULL, expires INTEGER NOT NULL,
  granted_min INTEGER NOT NULL, used INTEGER NOT NULL DEFAULT 0) STRICT;
INSERT INTO "requests" VALUES(1,1,2,2,'motif',1700000100,1700000200,30,1);
CREATE TABLE role_perms(
  role_id INTEGER NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
  perm TEXT NOT NULL, level INTEGER NOT NULL CHECK(level IN(1,2)), PRIMARY KEY(role_id,perm)) STRICT;
INSERT INTO "role_perms" VALUES(1,'users',2);
INSERT INTO "role_perms" VALUES(1,'targets',2);
INSERT INTO "role_perms" VALUES(1,'accounts',2);
INSERT INTO "role_perms" VALUES(1,'grants',2);
INSERT INTO "role_perms" VALUES(1,'sessions',2);
INSERT INTO "role_perms" VALUES(1,'audit',1);
INSERT INTO "role_perms" VALUES(2,'users',1);
INSERT INTO "role_perms" VALUES(2,'targets',1);
INSERT INTO "role_perms" VALUES(2,'grants',1);
INSERT INTO "role_perms" VALUES(2,'sessions',2);
INSERT INTO "role_perms" VALUES(2,'recordings',1);
INSERT INTO "role_perms" VALUES(2,'audit',1);
INSERT INTO "role_perms" VALUES(2,'roles',2);
INSERT INTO "role_perms" VALUES(4,'users',1);
INSERT INTO "role_perms" VALUES(4,'targets',1);
INSERT INTO "role_perms" VALUES(4,'grants',1);
INSERT INTO "role_perms" VALUES(4,'recordings',1);
INSERT INTO "role_perms" VALUES(4,'audit',1);
INSERT INTO "role_perms" VALUES(4,'roles',1);
INSERT INTO "role_perms" VALUES(5,'connect',2);
INSERT INTO "role_perms" VALUES(6,'full',2);
INSERT INTO "role_perms" VALUES(6,'users',2);
INSERT INTO "role_perms" VALUES(6,'targets',2);
INSERT INTO "role_perms" VALUES(6,'accounts',2);
INSERT INTO "role_perms" VALUES(6,'grants',2);
INSERT INTO "role_perms" VALUES(6,'sessions',2);
INSERT INTO "role_perms" VALUES(6,'recordings',2);
INSERT INTO "role_perms" VALUES(6,'audit',2);
INSERT INTO "role_perms" VALUES(6,'roles',2);
INSERT INTO "role_perms" VALUES(6,'connect',2);
INSERT INTO "role_perms" VALUES(20,'connect',2);
INSERT INTO "role_perms" VALUES(20,'targets',1);
CREATE TABLE roles(id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE) STRICT;
INSERT INTO "roles" VALUES(1,'Administrateur des accès');
INSERT INTO "roles" VALUES(2,'Responsable sécurité');
INSERT INTO "roles" VALUES(4,'Auditeur');
INSERT INTO "roles" VALUES(5,'Utilisateur');
INSERT INTO "roles" VALUES(6,'Administrateur complet');
INSERT INTO "roles" VALUES(20,'Rôle du site');
CREATE TABLE smtp(
  id INTEGER PRIMARY KEY CHECK(id=1),
  enabled INTEGER NOT NULL DEFAULT 0,
  host TEXT NOT NULL DEFAULT '',
  port INTEGER NOT NULL DEFAULT 587,
  security TEXT NOT NULL DEFAULT 'starttls' CHECK(security IN('starttls','tls')),
  sender TEXT NOT NULL DEFAULT '',
  username TEXT NOT NULL DEFAULT '',
  password_enc BLOB) STRICT;
INSERT INTO "smtp" VALUES(1,1,'courriel.exemple.lan',465,'tls','bastion@exemple.fr','bastion',X'F1F2');
CREATE TABLE ssh_host_keys(
  machine_id INTEGER PRIMARY KEY REFERENCES machines(id) ON DELETE CASCADE,
  algo TEXT NOT NULL, key BLOB NOT NULL, fingerprint TEXT NOT NULL, first_seen INTEGER NOT NULL,
  -- validation par une personne (valide_le = 0 : jamais), scellée par la passerelle.
  valide_par TEXT NOT NULL DEFAULT '', valide_le INTEGER NOT NULL DEFAULT 0, sceau BLOB) STRICT;
INSERT INTO "ssh_host_keys" VALUES(2,'ssh-ed25519',X'C1C2','SHA256:hote',1700001100,'camille',1700001150,X'A2A3');
CREATE TABLE syslog(
  id INTEGER PRIMARY KEY CHECK(id=1), enabled INTEGER NOT NULL DEFAULT 0,
  host TEXT NOT NULL DEFAULT '', port INTEGER NOT NULL DEFAULT 6514,
  ca_cert TEXT NOT NULL DEFAULT '', envoye INTEGER NOT NULL DEFAULT 0) STRICT;
INSERT INTO "syslog" VALUES(1,1,'journal.exemple.lan',6514,'certificat',3);
CREATE TABLE throttle(
  key TEXT PRIMARY KEY, fails INTEGER NOT NULL, until INTEGER NOT NULL, last INTEGER NOT NULL) STRICT;
INSERT INTO "throttle" VALUES('ip:10.20.9.9',4,1700001000,1700000999);
CREATE TABLE tickets(
  hash TEXT PRIMARY KEY, web_hash TEXT NOT NULL REFERENCES web_sessions(hash) ON DELETE CASCADE,
  machine_id INTEGER NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
  grant_id INTEGER NOT NULL REFERENCES grants(id) ON DELETE CASCADE,
  request_id INTEGER REFERENCES requests(id) ON DELETE CASCADE,
  reason TEXT NOT NULL, mfa INTEGER NOT NULL, expires INTEGER NOT NULL,
  preuve BLOB) STRICT;
INSERT INTO "tickets" VALUES('ticket','session',1,1,1,'motif',1,1700000400,X'A0A1');
CREATE TABLE timeframes(id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE, hours TEXT NOT NULL) STRICT;
INSERT INTO "timeframes" VALUES(1,'Toujours','16777215,16777215,16777215,16777215,16777215,16777215,16777215');
INSERT INTO "timeframes" VALUES(2,'Journée ouvrée','524160,524160,524160,524160,524160,0,0');
INSERT INTO "timeframes" VALUES(20,'Nuit','63,63,63,63,63,63,63');
CREATE TABLE ugroup_members(
  group_id INTEGER NOT NULL REFERENCES ugroups(id) ON DELETE CASCADE,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, PRIMARY KEY(group_id,user_id)) STRICT;
INSERT INTO "ugroup_members" VALUES(1,1);
INSERT INTO "ugroup_members" VALUES(1,2);
INSERT INTO "ugroup_members" VALUES(2,1);
CREATE TABLE ugroups(id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE) STRICT;
INSERT INTO "ugroups" VALUES(1,'Support');
INSERT INTO "ugroups" VALUES(2,'Astreinte');
CREATE TABLE user_roles(
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role_id INTEGER NOT NULL REFERENCES roles(id) ON DELETE CASCADE, PRIMARY KEY(user_id,role_id)) STRICT;
INSERT INTO "user_roles" VALUES(1,6);
INSERT INTO "user_roles" VALUES(2,20);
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
INSERT INTO "users" VALUES(1,'camille','Camille Bernard','empreinte-1',0,X'0102',1,57,0,0,'local','camille@exemple.fr','both',1,1700000000);
INSERT INTO "users" VALUES(2,'alice','Alice Martin','empreinte-2',1,NULL,0,0,1800000000,1,'annuaire','','totp',0,1700000001);
CREATE TABLE vnc_sessions(
  id INTEGER PRIMARY KEY, user_name TEXT NOT NULL, machine_name TEXT NOT NULL, account_name TEXT NOT NULL,
  grant_name TEXT NOT NULL, ip TEXT NOT NULL, features INTEGER NOT NULL, reason TEXT NOT NULL,
  started INTEGER NOT NULL, ended INTEGER, end_reason TEXT NOT NULL DEFAULT '',
  recording TEXT NOT NULL DEFAULT '', kill INTEGER NOT NULL DEFAULT 0,
  hold INTEGER NOT NULL DEFAULT 0,
  web INTEGER NOT NULL DEFAULT 0, protocole TEXT NOT NULL DEFAULT '' CHECK(protocole IN('','vnc','ssh','web'))) STRICT;
INSERT INTO "vnc_sessions" VALUES(1,'camille','poste-01','poste-01','Support postes','10.20.9.1',111,'dépannage',1700000800,1700000900,'fin','1.rec',1,1,1,'web');
CREATE TABLE votes(
  request_id INTEGER NOT NULL REFERENCES requests(id) ON DELETE CASCADE,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  ok INTEGER NOT NULL, comment TEXT NOT NULL, ts INTEGER NOT NULL, PRIMARY KEY(request_id,user_id)) STRICT;
INSERT INTO "votes" VALUES(1,2,1,'accord',1700000150);
CREATE TABLE web_handoff(
  hash TEXT PRIMARY KEY, web_hash TEXT NOT NULL REFERENCES web_sessions(hash) ON DELETE CASCADE,
  machine_id INTEGER NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
  grant_id INTEGER NOT NULL REFERENCES grants(id) ON DELETE CASCADE,
  expires INTEGER NOT NULL,
  reason TEXT NOT NULL DEFAULT '', mfa INTEGER NOT NULL DEFAULT 0,
  preuve BLOB) STRICT;
INSERT INTO "web_handoff" VALUES('passage','session',3,2,1700000700,'motif',1,X'A8A9');
CREATE TABLE web_sessions(
  hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  stage TEXT NOT NULL, created INTEGER NOT NULL, last_seen INTEGER NOT NULL, ip TEXT NOT NULL) STRICT;
INSERT INTO "web_sessions" VALUES('session',1,'full',1700000300,1700000301,'10.20.9.1');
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
INSERT INTO "web_tokens" VALUES('jeton','session',3,2,1700000500,1700000600,1,'motif',1,1700000550,1,'c3.console.exemple.lan',X'A6A7');
CREATE TABLE webauthn_creds(
  id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  cred_id BLOB NOT NULL UNIQUE, cred_json BLOB NOT NULL,
  name TEXT NOT NULL DEFAULT '', created INTEGER NOT NULL) STRICT;
INSERT INTO "webauthn_creds" VALUES(1,1,X'E1E2',X'7B7D','Clé bleue',1700001400);
CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit BEGIN SELECT RAISE(ABORT,'journal en ajout seul'); END;
CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit BEGIN SELECT RAISE(ABORT,'journal en ajout seul'); END;
CREATE INDEX audit_alertes ON audit(ts,event) WHERE event IN('acces.debloque','acces.refuse','cible.echange_affaibli','coffre.echec','connexion.administrateur_complet','connexion.refusee','enregistrement.dossier_refuse','journal.repere_different','session.refusee','session.ssh.refusee','session.web.refusee');
CREATE INDEX audit_ts ON audit(ts);
CREATE INDEX vnc_sessions_debut ON vnc_sessions(started);
CREATE INDEX vnc_sessions_ouvertes ON vnc_sessions(started) WHERE ended IS NULL;
PRAGMA user_version=27;
PRAGMA foreign_keys=1;
