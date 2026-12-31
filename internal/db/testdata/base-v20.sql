-- Base d'une version antérieure, figée : ne jamais modifier. Voir conservation_test.go.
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
  dossier TEXT NOT NULL DEFAULT '') STRICT;
CREATE TABLE mgroups(id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE,
  need_reason INTEGER NOT NULL DEFAULT 0, need_mfa INTEGER NOT NULL DEFAULT 0) STRICT;
CREATE TABLE mgroup_members(
  group_id INTEGER NOT NULL REFERENCES mgroups(id) ON DELETE CASCADE,
  machine_id INTEGER NOT NULL REFERENCES machines(id) ON DELETE CASCADE, PRIMARY KEY(group_id,machine_id)) STRICT;
CREATE TABLE accounts(
  id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE, username TEXT NOT NULL DEFAULT '',
  networks TEXT NOT NULL, secret_enc BLOB, secret_pending_enc BLOB) STRICT;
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
  web INTEGER NOT NULL DEFAULT 0) STRICT;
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
PRAGMA user_version=20;

-- Une ligne au moins par table, avec des valeurs différentes des valeurs par défaut.
INSERT INTO users(id,name,display,pw_hash,must_change,totp_enc,totp_ok,totp_step,pw_expires,disabled,created) VALUES
 (1,'camille','Camille Bernard','empreinte-1',0,x'0102',1,57,0,0,1700000000),
 (2,'alice','Alice Martin','empreinte-2',1,NULL,0,0,1800000000,1,1700000001);
INSERT INTO roles(id,name) VALUES(20,'Rôle du site');
INSERT INTO role_perms VALUES(20,'connect',2),(20,'targets',1);
INSERT INTO user_roles VALUES(1,6),(2,20);
INSERT INTO ugroups VALUES(1,'Support'),(2,'Astreinte');
INSERT INTO ugroup_members VALUES(1,1),(1,2),(2,1);
INSERT INTO accounts(id,name,username,networks,secret_enc) VALUES
 (1,'poste-01','EXEMPLE\support','10.20.0.0/24',x'a1a2'),(2,'serveur-01','exploitation','10.20.1.0/24',x'b1b2');
INSERT INTO machines(id,name,host,port,auth,allow_weak) VALUES
 (1,'poste-01','10.20.0.11',5901,'mslogon',1),(2,'serveur-01','10.20.1.21',2222,'none',0),(3,'carte-01','10.20.1.31',8443,'none',0);
INSERT INTO mgroups VALUES(1,'Postes',0,1),(2,'Serveurs',1,0);
INSERT INTO mgroup_members VALUES(1,1),(2,2),(2,3);
INSERT INTO timeframes VALUES(20,'Nuit','63,63,63,63,63,63,63');
INSERT INTO grants(id,name,enabled,ugroup_id,mgroup_id,account_id,timeframe_id,features,quorum,approvers_id,need_reason,need_mfa,record,max_min,idle_min) VALUES
 (1,'Support postes',1,1,1,1,20,111,0,NULL,1,1,0,45,7),(2,'Exploitation',0,2,2,2,2,3,1,1,0,1,1,90,12);
INSERT INTO requests VALUES(1,1,2,2,'motif',1700000100,1700000200,30,1);
INSERT INTO votes VALUES(1,2,1,'accord',1700000150);
INSERT INTO web_sessions VALUES('session',1,'full',1700000300,1700000301,'10.20.9.1');
INSERT INTO tickets VALUES('ticket','session',1,1,1,'motif',1,1700000400,x'a0a1');
INSERT INTO web_tokens(hash,web_hash,machine_id,grant_id,started,expires,kill) VALUES('jeton','session',3,2,1700000500,1700000600,1);
INSERT INTO web_handoff(hash,web_hash,machine_id,grant_id,expires) VALUES('passage','session',3,2,1700000700);
INSERT INTO vnc_sessions(id,user_name,machine_name,account_name,grant_name,ip,features,reason,started,ended,end_reason,recording,kill,hold) VALUES
 (1,'camille','poste-01','poste-01','Support postes','10.20.9.1',111,'dépannage',1700000800,1700000900,'fin','1.rec',1,1);
INSERT INTO throttle VALUES('ip:10.20.9.9',4,1700001000,1700000999);
INSERT INTO ssh_host_keys VALUES(2,'ssh-ed25519',x'c1c2','SHA256:hote',1700001100,'camille',1700001150,x'a2a3');
INSERT INTO machine_web VALUES(3,8443,1);
INSERT INTO machine_ssh VALUES(2,2222);
INSERT INTO machine_certs VALUES(3,'empreinte-cert','note','camille',1700001200,1900000000);
INSERT INTO audit VALUES(1,1700001300,'camille','10.20.9.1','connexion.reussie','détail','','chaine-1');
UPDATE users SET auth_source='annuaire' WHERE id=2;
UPDATE accounts SET secret_pending_enc=x'd1d2' WHERE id=2;
UPDATE machines SET ultravnc=1,account_id=1 WHERE id=1;
UPDATE machines SET kind='ssh',account_id=2 WHERE id=2;
UPDATE machines SET kind='web',scheme='https' WHERE id=3;
UPDATE web_tokens SET reason='motif',mfa=1,last_seen=1700000550,session_id=1;
UPDATE web_handoff SET reason='motif',mfa=1;
UPDATE vnc_sessions SET web=1;
INSERT INTO webauthn_creds VALUES(1,1,x'e1e2',x'7b7d','Clé bleue',1700001400);
INSERT INTO favorites VALUES(1,1,1);
INSERT INTO breakglass VALUES(1,1,1,1,'urgence',1700001500,1700001600,x'a4a5');
UPDATE users SET email='camille@exemple.fr',mfa_kind='both',email_sensible=1 WHERE id=1;
UPDATE smtp SET enabled=1,host='courriel.exemple.lan',port=465,security='tls',sender='bastion@exemple.fr',username='bastion',password_enc=x'f1f2';
INSERT INTO email_codes VALUES(1,'sensible','empreinte-code',1700001700,2,1700001650,1700001600,3);
UPDATE plage_equipements SET reseaux='10.20.0.0/16',sceau=x'c3c4',maj=1700001800;
INSERT INTO fond_connexion VALUES(1,'image/png',x'89504e47',1700001900);
UPDATE machines SET dossier='/srv/echange' WHERE id=2;
UPDATE web_tokens SET hote='c3.console.exemple.lan',preuve=x'a6a7';
UPDATE web_handoff SET preuve=x'a8a9';
