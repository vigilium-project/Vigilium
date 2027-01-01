// Parcours complet dans un vrai navigateur, contre test/env.sh. usage : node e2e.mjs DOSSIER [CAPTURES]
import { createRequire } from 'node:module';
import { createHmac } from 'node:crypto';
import http from 'node:http';
import https from 'node:https';
import { execFileSync } from 'node:child_process';
import { existsSync, readdirSync, readFileSync, mkdirSync, symlinkSync, writeFileSync } from 'node:fs';
const { chromium } = createRequire(import.meta.url)('playwright');

const [W, SHOTS = `${process.argv[2]}/captures`] = process.argv.slice(2);
const PORT = process.env.PORT || 8443, NO = process.env.DISPLAY_NO || 9, HOTE = process.env.HOTE || 'localhost', BASE = `https://${HOTE}:${PORT}`;
mkdirSync(SHOTS, { recursive: true });
let failed = 0, count = 0;
const ok = (what, cond, extra = '') => { count++; if (!cond) failed++; console.log(`${cond ? 'ok    ' : 'ÉCHEC '} ${what}${cond ? '' : ' ' + extra}`); };
const env = { ...process.env, BASTION_DATA: `${W}/data` };
const cli = (...a) => execFileSync(`${W}/bastion`, a, { env, encoding: 'utf8' });
const temp = out => out.match(/fois : (\S+)/)[1];
const sleep = ms => new Promise(r => setTimeout(r, ms));

// TOTP (RFC 6238). Un code ne sert qu'une fois : chaque compte avance d'un pas à chaque usage.
const secrets = {}, used = {};
async function code(user) {
  let step;
  for (;;) {
    const now = Math.floor(Date.now() / 30000);
    step = Math.max(now - 1, (used[user] ?? 0) + 1);
    if (step <= now + 1) break;
    await sleep(1000);
  }
  used[user] = step;
  const bits = [...secrets[user]].map(c => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(c).toString(2).padStart(5, '0')).join('');
  const key = Buffer.from(bits.match(/.{8}/g).map(b => parseInt(b, 2)));
  const m = Buffer.alloc(8); m.writeBigUInt64BE(BigInt(step));
  const h = createHmac('sha1', key).update(m).digest(), o = h[19] & 15;
  return String((h.readUInt32BE(o) & 0x7fffffff) % 1e6).padStart(6, '0');
}

// Le portail renvoie vers https://cN.console.<nom>, sur le port 443 : ici, ramené au port d'essai.
// Tout est local : le navigateur ne passe pas par le mandataire (proxy) du poste, s'il y en a un.
const sansProxy = Object.fromEntries(Object.entries(process.env).filter(([k]) => !/proxy/i.test(k)));
const browser = await chromium.launch({ env: sansProxy, args: [`--host-resolver-rules=MAP console.${HOTE}:443 127.0.0.1:${PORT},MAP *.console.${HOTE}:443 127.0.0.1:${PORT},MAP ${HOTE} 127.0.0.1`] });
const errors = [];
let trames = []; // demandes RFB envoyées par la dernière session VNC ouverte
async function person(name, pw, first) {
  const c = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1440, height: 900 }, deviceScaleFactor: Number(process.env.ECHELLE || 1), colorScheme: process.env.THEME || 'light' });
  const p = await c.newPage();
  p.on('pageerror', e => errors.push(`${name}: ${e}`));
  p.on('console', m => { if (m.type() === 'error') errors.push(`${name}: ${m.text()} ${m.location().url}`); });
  await p.goto(BASE + '/login');
  await p.fill('[name=name]', name);
  await p.fill('[name=password]', first || pw);
  await p.click('button');
  if (first) {
    secrets[name] = await p.textContent('#secret');
    if (name === 'chef') await p.screenshot({ path: `${SHOTS}/totp-inscription.png` });
  }
  await p.fill('[name=code]', await code(name));
  await p.click('button');
  if (first) {
    await p.fill('[name=new]', pw);
    await p.fill('[name=again]', pw);
    await p.click('button');
  }
  await p.waitForSelector('nav');
  return p;
}
// On ne lit que le message VISIBLE : idle.js ajoute en tête de <main> une bannière .flash
// cachée (« Rester connecté »), qu'il ne faut pas confondre avec le vrai message du serveur.
const flash = p => p.locator('.flash:visible').first().textContent({ timeout: 2000 }).catch(() => '');
const go = (p, u) => p.goto(BASE + u);
// Couper se confirme sur une page à part : le lien de la ligne, puis le bouton de cette page.
const couper = async (p, ligne) => { await ligne.locator('a:visible', { hasText: 'Couper' }).click(); await p.locator('main form button', { hasText: 'Couper la session' }).click(); };
// Requête brute avec la session de la page, hors navigateur, certificat vérifié.
const ca = readFileSync(`${W}/crt.pem`);
async function raw(p, path, { method = 'GET', form, headers = {} } = {}) {
  const cookie = (await p.context().cookies()).map(c => `${c.name}=${c.value}`).join('; ');
  const body = form && new URLSearchParams(form).toString();
  return new Promise((yes, no) => {
    const q = https.request({ host: '127.0.0.1', port: PORT, servername: HOTE, ca, method, path, agent: false,
      headers: { Host: `${HOTE}:${PORT}`, Cookie: cookie, ...(body ? { 'Content-Type': 'application/x-www-form-urlencoded', 'Content-Length': Buffer.byteLength(body), Origin: BASE } : {}), ...headers } }, r => {
      let text = ''; r.on('data', d => text += d); r.on('end', () => yes({ code: r.statusCode, text, headers: r.headers }));
    });
    q.on('error', no); q.end(body);
  });
}
const status = async (p, u, o) => (await raw(p, u, o)).code;

// ---- Mise en service par la console, puis par l'interface
const PW = { chef: 'grue-orange-tunnel-93', alice: 'moulin-violet-canape-12', bob: 'phare-tilleul-brume-47', carl: 'plume-granit-ocean-58' };
const t0 = temp(cli('user-add', 'chef', 'Chef de projet'));
ok('administrateur complet donné par la console', /Fait/.test(cli('full-admin-grant', 'chef')));
const chef = await person('chef', PW.chef, t0);
await chef.goto(BASE + '/dashboard');
ok('le menu signale l\'administrateur complet', await chef.isVisible('nav .full'));
await chef.click('#replier'); await chef.reload();
ok('menu replié : le choix est gardé, les liens restent utilisables', await chef.locator('.app.replie').count() === 1 && await chef.locator('nav a[href="/grants"]').isVisible());
await chef.click('#replier'); await chef.reload();
ok('menu déplié de nouveau', await chef.locator('.app.replie').count() === 0);
await chef.click('nav summary');
ok('profil : mot de passe et clés accessibles', await chef.locator('nav a[href="/password"]').isVisible() && await chef.locator('nav a[href="/profil"]').isVisible());
await chef.keyboard.press('Escape');
ok('la connexion complète est signalée au tableau de bord', (await chef.textContent('main')).includes('connexion.administrateur_complet'));

const first = {};
for (const [n, d] of [['alice', 'Alice Martin'], ['bob', 'Bob Leroy'], ['carl', 'Carl Dubois']]) {
  await go(chef, '/users');
  const f = chef.locator('form', { hasText: 'Nouvel utilisateur' });
  await f.locator('[name=display]').fill(d);
  await f.locator('[name=name]').fill(n);
  await f.locator('button').click();
  first[n] = await chef.textContent('.once .mono');
}
ok('mot de passe provisoire affiché une seule fois', !(await raw(chef, '/users')).text.includes(first.carl));
for (const g of ['Techniciens']) {
  await go(chef, '/users');
  const f = chef.locator('form', { hasText: 'Nouveau groupe' });
  await f.locator('[name=name]').fill(g); await f.locator('button').click();
}
async function profile(login, groups, roles) {
  await go(chef, '/users'); await chef.locator('tr', { hasText: login }).locator('a').first().click();
  for (const g of groups) await chef.getByLabel(g).check();
  await chef.click('button[value=profile]');
  for (const r of roles) await chef.getByLabel(r, { exact: true }).check();
  await chef.click('button[value=roles]');
  return flash(chef);
}
await profile('alice', ['Techniciens'], ['Utilisateur']);
await profile('bob', ['Techniciens'], ['Utilisateur']);
// Fiche d'un groupe : ouverte en cliquant sur son nom, elle retire puis remet une personne.
await go(chef, '/users'); await chef.getByRole('link', { name: 'Techniciens', exact: true }).click();
ok('groupe : ses membres sont affichés', /2 personnes/.test(await chef.textContent('main h2')));
await chef.getByRole('button', { name: 'Retirer Bob Leroy du groupe' }).click();
ok('groupe : retrait enregistré', /Retrait enregistré/.test(await flash(chef)) && /1 personne /.test(await chef.textContent('main h2')));
await chef.locator('.choix').getByLabel('Bob Leroy').check(); await chef.getByRole('button', { name: 'Ajouter au groupe' }).click();
ok('groupe : ajout enregistré', /Ajout enregistré/.test(await flash(chef)) && /2 personnes/.test(await chef.textContent('main h2')));
ok('rôles donnés', /Rôles enregistrés/.test(await profile('carl', [], ['Auditeur'])));
ok('cumul interdit refusé', /cumul refusé/.test(await profile('carl', [], ['Auditeur', 'Utilisateur'])));
await go(chef, '/targets');
{ const f = chef.locator('form', { hasText: 'Nouveau groupe' }); await f.locator('[name=name]').fill('Postes de test'); await f.locator('button').click(); }
{ const f = chef.locator('form', { hasText: 'Nouvel équipement' });
  await f.locator('[name=name]').fill('PC-TEST-01'); await f.locator('[name=host]').fill('127.0.0.1'); await f.locator('[name=port]').fill(String(5900 + +NO));
  await f.locator('[name=auth]').selectOption('vnc');
  // Identifiants saisis sur la cible (modèle courant) : le mot de passe VNC crée et relie un compte.
  await f.locator('[name=acc_secret]').fill(readFileSync(`${W}/vncpass`, 'utf8').trim());
  await f.locator('button').click(); }
await chef.locator('tr', { hasText: 'PC-TEST-01' }).locator('a').click();
await chef.getByLabel('Postes de test').check(); await chef.locator('main button:visible').first().click();
await flash(chef); // la page suivante est arrivée : la recharger pendant sa navigation échouerait
// Les identifiants vivent sur la fiche de la cible (il n'y a plus de page « Comptes cibles ») : le
// mot de passe VNC a été posé à la création, et la fiche ne réaffiche jamais le secret. Après
// l'enregistrement des groupes, on est déjà sur la fiche ; on la recharge pour relire son contenu.
await chef.reload();
ok('le secret n\'est jamais renvoyé', !(await chef.content()).includes(readFileSync(`${W}/vncpass`, 'utf8').trim()));
async function grant(name, tick, set = {}, cibles = 'Postes de test') {
  await go(chef, '/grants/0');
  await chef.fill('[name=name]', name);
  await chef.selectOption('[name=ugroup]', { label: 'Techniciens' });
  await chef.selectOption('[name=mgroup]', { label: cibles });
  // Le « compte cible » n'est plus choisi dans l'autorisation : les identifiants sont sur la cible.
  await chef.selectOption('[name=timeframe]', { label: 'Toujours' });
  for (const t of tick) await chef.getByLabel(t).check();
  for (const [k, v] of Object.entries(set)) await chef.fill(`[name=${k}]`, v);
  await chef.locator('button', { hasText: 'Enregistrer' }).click();
  return flash(chef);
}
ok('autorisation de contrôle', /enregistrée/.test(await grant('Contrôle', ['Clavier et souris', 'Ctrl+Alt+Suppr', 'Presse-papiers'])));
ok('autorisation de lecture', /enregistrée/.test(await grant('Lecture', ['Redemander le TOTP'])));
ok('autorisation sensible', /enregistrée/.test(await grant('Sensible', ['Clavier et souris'])));

// ---- Alice travaille
const [alice, bob, carl] = await Promise.all(['alice', 'bob', 'carl'].map(n => person(n, PW[n], first[n])));
ok('Alice ne voit que ses trois accès', await alice.locator('main .acces').count() === 3);
await alice.screenshot({ path: `${SHOTS}/mes-acces.png` });
for (const u of ['/users', '/grants', '/targets', '/audit', '/roles', '/dashboard', '/sessions', '/replay?id=1', '/timeframes', '/grants/0', '/users/1'])
  ok(`Alice : ${u} interdit`, await status(alice, u) === 403);
for (const [u, f] of [['/users', { do: 'group', name: 'x' }], ['/users/2', { do: 'roles', role: '6' }], ['/grants/1', { name: 'x' }], ['/roles', { do: 'create', name: 'x' }], ['/sessions', { id: '1' }]])
  ok(`Alice : écriture ${u} interdite`, await status(alice, u, { method: 'POST', form: f }) === 403);
ok('Carl lit le journal', await status(carl, '/audit') === 200);
ok('Carl ne modifie rien', await status(carl, '/grants/1', { method: 'POST', form: { name: 'x' } }) === 403);
ok('requête d\'un autre site refusée', await status(chef, '/users', { method: 'POST', form: { do: 'group', name: 'x' }, headers: { Origin: 'https://autre.test', 'Sec-Fetch-Site': 'cross-site' } }) === 403);
ok('nom de serveur inconnu refusé', await status(alice, '/login', { headers: { Host: 'autre.test' } }) === 421);

async function open(grantName) {
  await go(alice, '/access');
  const [v] = await Promise.all([alice.context().waitForEvent('page'), alice.locator('.acces', { hasText: grantName }).locator('a').click()]);
  v.on('pageerror', e => errors.push(`vnc: ${e}`));
  v.on('console', m => { if (m.type() === 'error') errors.push(`vnc: ${m.text()}`); });
  trames = [];
  v.on('websocket', ws => ws.on('framesent', f => { if (Buffer.isBuffer(f.payload)) trames.push(f.payload); })); // demandes RFB du navigateur
  await v.waitForSelector('#form');
  if (await v.locator('#code').count()) await v.fill('#code', await code('alice'));
  // Le champ motif n'apparaît que si l'autorisation l'exige (sinon connexion directe).
  if (await v.locator('#reason').count()) await v.fill('#reason', 'Essai automatique');
  await v.click('#form button');
  await v.waitForSelector('#tools:not([hidden])', { timeout: 15000 }).catch(async () => ok(`ouverture ${grantName}`, false, await v.textContent('#msg')));
  return v;
}
const v = await open('Contrôle');
ok('VNC affiché', await v.locator('#screen canvas').isVisible());
// Rafraîchir demande une image complète : une demande RFB « type 3, non incrémentale » part du navigateur.
const avantRafraichir = trames.length;
await v.click('#refresh'); await sleep(400);
ok('Rafraîchir demande une image complète', trames.slice(avantRafraichir).some(b => b[0] === 3 && b[1] === 0));
await sleep(1500);
await v.screenshot({ path: `${SHOTS}/vnc.png` });

// Netteté : chaque point reçu est comparé à l'écran réel du poste.
// Le pointeur est posé dans un coin de l'écran distant, quelle que soit l'échelle : laissé au
// milieu, il figurerait dans l'image de référence et fausserait la comparaison.
// L'affichage par défaut ajuste l'écran à la fenêtre : la correspondance point à point se mesure en pixels réels.
await v.selectOption('#size', 'real'); await sleep(400);
const cadre = await v.locator('#screen canvas').boundingBox();
const bas = Math.min(cadre.y + cadre.height, await v.evaluate(() => innerHeight));
await v.mouse.move(cadre.x + 5, bas - 5);
await sleep(700);
const real = execFileSync('import', ['-display', `:${NO}`, '-window', 'root', '-depth', '8', 'rgb:-'], { maxBuffer: 1 << 26 });
const diff = await v.evaluate(b64 => {
  const c = document.querySelector('#screen canvas'), d = c.getContext('2d').getImageData(0, 0, c.width, c.height).data;
  const r = Uint8Array.from(atob(b64), x => x.charCodeAt(0));
  let n = 0;
  for (let i = 0, j = 0; i < d.length; i += 4, j += 3) if (d[i] !== r[j] || d[i + 1] !== r[j + 1] || d[i + 2] !== r[j + 2]) n++;
  return { n, w: c.width, h: c.height, css: c.getBoundingClientRect().width * devicePixelRatio };
}, real.toString('base64'));
ok('image identique au point près (sans perte)', diff.n === 0, JSON.stringify(diff));
ok('un point du poste = un point de l\'écran', diff.css === diff.w, JSON.stringify(diff));

await v.click('#screen canvas', { position: { x: 300, y: 200 } });
await v.keyboard.type('bonjour depuis le bastion');
await v.keyboard.press('Enter');
await sleep(800);
ok('clavier transmis au poste', readFileSync(`${W}/frappe.txt`, 'utf8').includes('bonjour depuis le bastion'), readFileSync(`${W}/frappe.txt`, 'utf8'));
await v.click('#cad');
await v.click('#clipbtn'); await v.fill('#cliptext', 'texte copié'); await v.click('#clipsend'); await v.click('#clipbtn');
await sleep(500);
ok('la session tient après Ctrl+Alt+Suppr et presse-papiers', await v.isVisible('#tools'));

await go(chef, '/dashboard');
await chef.screenshot({ path: `${SHOTS}/tableau-de-bord.png` });
await couper(chef, chef.locator('tr', { hasText: 'PC-TEST-01' }));
await v.waitForSelector('#msg:not([hidden])', { timeout: 10000 });
ok('coupure par l\'administrateur', /coupée par un administrateur/.test(await v.textContent('#msg')));

const ro = await open('Lecture');
ok('lecture seule ouverte après TOTP', await ro.isVisible('#tools') && !(await ro.locator('#cad').count()));
await ro.click('#screen canvas', { position: { x: 300, y: 200 } });
await ro.keyboard.type('interdit');
await ro.keyboard.press('Enter');
await sleep(600);
ok('lecture seule : aucune frappe transmise', !readFileSync(`${W}/frappe.txt`, 'utf8').includes('interdit'));
await go(chef, '/grants'); await chef.locator('tr', { hasText: 'Lecture' }).locator('a').click();
await chef.getByLabel('Autorisation active').uncheck(); await chef.locator('button', { hasText: 'Enregistrer' }).click();
await ro.waitForSelector('#msg:not([hidden])', { timeout: 10000 });
ok('droit retiré : session coupée', /droits modifiés/.test(await ro.textContent('#msg')));

// ---- Session en direct et fin volontaire
const s = await open('Sensible');
ok('session ouverte', await s.isVisible('#tools'));
// Fin volontaire d'une session en direct : l'onglet se ferme (viewer.js finish() → window.close()),
// ou, si le navigateur refuse la fermeture par script, revient à « Mes accès ». On accepte les deux.
// Le guetteur de fermeture est armé AVANT le clic : une fermeture très rapide échappe sinon à waitForEvent.
const ferme = s.waitForEvent('close', { timeout: 5000 }).then(() => true).catch(() => false);
await s.click('#end');
const estFerme = await ferme;
ok('fin de session volontaire', estFerme || (!s.isClosed() && /\/access/.test(s.url())));

// ---- Transfert de fichiers pendant une session SSH, dans le seul dossier autorisé
const D = `${W}/distant`;
mkdirSync(`${D}/partage/rapports`, { recursive: true });
writeFileSync(`${D}/partage/rapports/juin.txt`, 'rapport de juin');
writeFileSync(`${D}/partage/notes.txt`, 'notes de la cible');
writeFileSync(`${D}/hors-dossier.txt`, 'ne doit jamais sortir');
symlinkSync(`${D}/hors-dossier.txt`, `${D}/partage/lien.txt`);
await go(chef, '/targets');
{ const f = chef.locator('form', { hasText: 'Nouveau groupe' }); await f.locator('[name=name]').fill('Serveurs'); await f.locator('button').click(); await flash(chef); }
{ const f = chef.locator('form', { hasText: 'Nouvel équipement' });
  await f.locator('[name=kind]').selectOption('ssh');
  await f.locator('[name=name]').fill('SRV-TEST-01'); await f.locator('[name=host]').fill('127.0.0.1'); await f.locator('[name=port]').fill(process.env.PORT_SSH || '2222');
  await f.locator('[name=acc_user]').fill('essai'); await f.locator('[name=acc_secret]').fill(readFileSync(`${W}/vncpass`, 'utf8').trim());
  await f.locator('button').click(); await flash(chef); }
await chef.locator('tr', { hasText: 'SRV-TEST-01' }).locator('a').click();
await chef.getByLabel('Serveurs').check(); await chef.fill('[name=dossier]', `${D}/partage`);
await chef.locator('main button:visible').first().click(); await flash(chef);
ok('dossier autorisé enregistré', await chef.inputValue('[name=dossier]') === `${D}/partage`);
await chef.screenshot({ path: `${SHOTS}/cible-ssh.png`, fullPage: true });
await grant('Fichiers', ['Clavier et souris', 'Envoyer des fichiers', 'Récupérer des fichiers'], {}, 'Serveurs');
// Condition posée sur le GROUPE : l'autorisation ne demande pas de motif, la connexion l'exige quand même.
await go(chef, '/targets');
{ const f = chef.locator('form.condition', { hasText: 'Serveurs' }); await f.getByLabel('Motif obligatoire').check(); await f.locator('button').click(); }
ok('condition de groupe enregistrée', /Conditions enregistrées/.test(await flash(chef)));
await chef.screenshot({ path: `${SHOTS}/cibles-conditions.png`, fullPage: true });

const message = async (p, re) => p.waitForFunction(r => new RegExp(r).test(document.querySelector('#ftmsg').textContent), re.source, { timeout: 15000 }).then(() => true, () => false);
const listeCible = p => p.locator('#ftcible li').allTextContents();
async function explorateur(natif) {
  await go(alice, '/access');
  const lien = await alice.locator('.acces', { hasText: 'Fichiers' }).locator('a').getAttribute('href');
  const p = await alice.context().newPage();
  p.on('pageerror', e => errors.push(`fichiers: ${e}`));
  // Le choix d'un dossier passe par une fenêtre du système, qu'un essai ne peut pas piloter : le dossier
  // privé du navigateur la remplace, avec la même interface de programmation.
  await p.addInitScript(n => { if (n) window.showDirectoryPicker = () => navigator.storage.getDirectory(); else delete window.showDirectoryPicker; }, natif);
  await p.goto(BASE + lien);
  ok('SSH : le motif du groupe est demandé', await p.locator('#reason').count() === 1);
  await p.fill('#reason', 'Essai de transfert'); await p.click('#form button');
  await p.waitForSelector('#tools:not([hidden])', { timeout: 15000 });
  await p.click('#filesbtn');
  await p.waitForSelector('#ftcible li', { timeout: 15000 }).catch(() => {});
  return p;
}
const x = await explorateur(true);
const nonValidee = p => p.locator('.tag', { hasText: 'Clé SSH jamais validée' }).count();
ok('clé SSH jamais validée : signalée, sans bloquer', await nonValidee(x) === 1);
ok('explorateur : contenu du dossier autorisé', (await listeCible(x)).join('|').includes('rapports') && (await listeCible(x)).join('|').includes('notes.txt'), await x.textContent('#ftmsg'));
ok('explorateur : lien symbolique non sélectionnable', await x.locator('#ftcible li', { hasText: 'lien.txt' }).locator('input').isDisabled());
await x.evaluate(async () => {
  const r = await navigator.storage.getDirectory();
  const ecrire = async (d, n, t) => { const w = await (await d.getFileHandle(n, { create: true })).createWritable(); await w.write(t); await w.close(); };
  const envoi = await r.getDirectoryHandle('envoi', { create: true });
  await ecrire(envoi, 'a.txt', 'premier'); await ecrire(await envoi.getDirectoryHandle('sous', { create: true }), 'b.bin', new Uint8Array(3 << 20).fill(7));
  await envoi.getDirectoryHandle('vide', { create: true });
  await ecrire(r, 'notes.txt', 'notes du poste');
});
await x.click('#ftchoisir'); await x.waitForSelector('#ftlocal li');
await x.locator('#ftcible button', { hasText: 'rapports' }).click();
await x.waitForFunction(() => document.querySelector('#ftchemin').textContent === 'rapports');
await x.locator('#ftlocal li', { hasText: 'envoi' }).locator('input').check();
await x.click('#ftenvoyer');
ok('envoi d\'un dossier vers le dossier choisi', await message(x, /2 fichier\(s\) envoyé/), await x.textContent('#ftmsg'));
const lu = f => existsSync(f) ? readFileSync(f) : Buffer.alloc(0);
ok('arborescence et contenu exacts sur la cible', lu(`${D}/partage/rapports/envoi/a.txt`).toString() === 'premier' && lu(`${D}/partage/rapports/envoi/sous/b.bin`).equals(Buffer.alloc(3 << 20, 7)) && existsSync(`${D}/partage/rapports/envoi/vide`));
await x.screenshot({ path: `${SHOTS}/transfert.png` });
await x.click('#ftparent'); await x.waitForFunction(() => document.querySelector('#ftchemin').textContent === 'dossier autorisé');
// Fichier déjà présent : rien n'est écrasé sans réponse.
await x.locator('#ftlocal li', { hasText: 'notes.txt' }).locator('input').check(); await x.click('#ftenvoyer');
await x.waitForSelector('#ftconflit:not([hidden])');
await x.screenshot({ path: `${SHOTS}/transfert-conflit.png` });
await x.click('#ftignorer');
ok('conflit : garder l\'existant', await message(x, /1 ignoré/) && lu(`${D}/partage/notes.txt`).toString() === 'notes de la cible', await x.textContent('#ftmsg'));
await x.locator('#ftlocal li', { hasText: 'notes.txt' }).locator('input').check(); await x.click('#ftenvoyer');
await x.waitForSelector('#ftconflit:not([hidden])'); await x.click('#ftremplacer');
ok('conflit : remplacer', await message(x, /1 fichier\(s\) envoyé/) && lu(`${D}/partage/notes.txt`).toString() === 'notes du poste', await x.textContent('#ftmsg'));
await x.fill('#ftnom', 'nouveau'); await x.click('#ftnouveau');
ok('dossier créé sur la cible', await message(x, /créé/) && existsSync(`${D}/partage/nouveau`));
await x.fill('#ftnom', '../dehors'); await x.click('#ftnouveau');
await x.waitForSelector('#ftmsg.bad');
ok('nom avec un chemin refusé', !existsSync(`${D}/dehors`), await x.textContent('#ftmsg'));
await x.locator('#ftcible li', { hasText: 'rapports' }).locator('input').check(); await x.click('#ftrecevoir');
ok('récupération d\'un dossier', await message(x, /3 fichier\(s\) reçu/), await x.textContent('#ftmsg'));
ok('contenu exact sur le poste', await x.evaluate(async () => {
  const r = await (await navigator.storage.getDirectory()).getDirectoryHandle('rapports');
  const e = await r.getDirectoryHandle('envoi');
  return (await (await (await r.getFileHandle('juin.txt')).getFile()).text()) === 'rapport de juin' && (await (await (await e.getDirectoryHandle('sous')).getFileHandle('b.bin')).getFile()).size === 3 << 20;
}));
ok('rien ne reste sur le bastion', readdirSync(`${W}/data`, { recursive: true }).filter(n => /depot|transfert/.test(n) && /\/.+/.test(n)).length === 0, readdirSync(`${W}/data`, { recursive: true }).join(' '));
ok('rien ne reste de provisoire sur la cible', !readdirSync(D, { recursive: true }).some(n => /partiel/.test(n)));
await x.click('[data-ferme=files]'); await x.click('#end'); await sleep(500); if (!x.isClosed()) await x.close();

// Clé SSH comparée et validée par un administrateur : plus d'avertissement à la connexion suivante.
await go(chef, '/targets'); await chef.locator('tr', { hasText: 'SRV-TEST-01' }).locator('a').click();
await chef.locator('#cle-ssh button', { hasText: 'Inspecter' }).click(); await chef.waitForSelector('#clemotif');
await chef.screenshot({ path: `${SHOTS}/cle-ssh.png`, fullPage: true });
await chef.fill('#clemotif', 'Comparée sur la cible'); await chef.fill('#cle-ssh [name=code]', await code('chef'));
await chef.locator('#cle-ssh button', { hasText: 'valider cette clé' }).click();
ok('clé SSH validée après comparaison', /Clé SSH validée/.test(await flash(chef)), await flash(chef));

// Navigateur sans accès aux dossiers du poste : choix de fichiers et téléchargements ordinaires.
const y = await explorateur(false);
ok('clé SSH validée : plus d\'avertissement', await nonValidee(y) === 0);
await y.setInputFiles('#ftfichiers', { name: 'simple.txt', mimeType: 'text/plain', buffer: Buffer.from('envoi simple') });
await y.click('#ftenvoyer');
ok('sans accès aux dossiers : envoi', await message(y, /1 fichier\(s\) envoyé/) && lu(`${D}/partage/simple.txt`).toString() === 'envoi simple', await y.textContent('#ftmsg'));
await y.locator('#ftcible li', { hasText: 'rapports' }).locator('input').check();
const [zip] = await Promise.all([y.waitForEvent('download', { timeout: 15000 }).catch(() => null), y.click('#ftrecevoir')]);
ok('sans accès aux dossiers : dossier reçu en ZIP', zip?.suggestedFilename() === 'rapports.zip' && readFileSync(await zip.path()).subarray(0, 2).toString() === 'PK', await y.textContent('#ftmsg'));
await y.screenshot({ path: `${SHOTS}/transfert-simple.png` });
// Session coupée par un administrateur : l'explorateur se ferme avec elle.
await go(chef, '/sessions'); await couper(chef, chef.locator('tr', { hasText: 'SRV-TEST-01' })); await flash(chef);
ok('session coupée : explorateur fermé', await y.waitForSelector('#files', { state: 'hidden', timeout: 10000 }).then(() => true, () => false));
await y.close();

// ---- Coffre TeamPass : faux serveur, avec les réponses décrites par la documentation officielle de son API
const mdpCible = readFileSync(`${W}/vncpass`, 'utf8').trim(), demandes = [];
execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-days', '2', '-subj', '/CN=teampass-essai', '-keyout', `${W}/tp.key`, '-out', `${W}/tp.crt`], { stdio: 'ignore' });
const teampass = https.createServer({ key: readFileSync(`${W}/tp.key`), cert: readFileSync(`${W}/tp.crt`) }, (q, r) => {
  let corps = ''; q.on('data', d => { corps += d; }); q.on('end', () => {
    demandes.push(`${q.method} ${q.url}`); r.setHeader('Content-Type', 'application/json');
    if (q.url === '/api/index.php/authorize') {
      const j = JSON.parse(corps), bon = j.login === 'bastion' && j.password === 'mdp-teampass' && j.apikey === 'cle-teampass';
      r.statusCode = bon ? 200 : 401; r.end(JSON.stringify(bon ? { token: 'jeton-essai', teampass_version: '3.2.5.3' } : { error: 'Login failed' })); return;
    }
    if (q.headers.authorization !== 'Bearer jeton-essai') { r.statusCode = 401; r.end('{}'); return; }
    r.end(JSON.stringify(q.url.endsWith('?id=12') ? [{ id: 12, label: 'SRV-TEST-01', login: 'essai', pwd: mdpCible }] : []));
  });
});
await new Promise(r => teampass.listen(0, '127.0.0.1', r));
await go(chef, '/parametres');
await chef.check('#coffre [name=actif]'); await chef.fill('#coffre [name=url]', `https://localhost:${teampass.address().port}`);
await chef.fill('#coffre [name=reseaux]', '127.0.0.1/32'); await chef.fill('#coffre [name=login]', 'bastion');
await chef.click('#coffre [value=inspecter]'); await chef.waitForSelector('#coffre [role=status]').catch(() => {});
ok('TeamPass : certificat lu sans rien envoyer', /^([0-9A-F]{2}:){31}[0-9A-F]{2}$/i.test(await chef.inputValue('#coffre [name=empreinte]')) && demandes.length === 0, await chef.textContent('main'));
await chef.fill('#coffre [name=motdepasse]', 'mdp-teampass'); await chef.fill('#coffre [name=cle]', 'cle-teampass');
await chef.fill('#coffre [name=code]', await code('chef')); await chef.locator('#coffre button', { hasText: 'Enregistrer' }).click();
ok('TeamPass : réglages enregistrés', /enregistrés/.test(await flash(chef)), await flash(chef));
await chef.fill('#tf', '12'); await chef.fill('#fiche [name=code]', await code('chef')); await chef.locator('button', { hasText: 'Lire la fiche' }).click();
ok('TeamPass : essai réel, mot de passe jamais affiché', /SRV-TEST-01/.test(await flash(chef)) && !(await chef.content()).includes(mdpCible), await flash(chef));
await chef.screenshot({ path: `${SHOTS}/parametres-teampass.png`, fullPage: true });
await go(chef, '/targets'); await chef.locator('tr', { hasText: 'SRV-TEST-01' }).locator('a').click();
await chef.fill('#cf', '12'); await chef.fill('#teampass [name=code]', await code('chef')); await chef.locator('#teampass button', { hasText: 'Relier' }).click();
ok('TeamPass : équipement relié à une fiche', /fiche TeamPass n° 12/.test(await flash(chef)), await flash(chef));
await chef.screenshot({ path: `${SHOTS}/cible-teampass.png`, fullPage: true });
const lues = demandes.length, z = await explorateur(false);
ok('TeamPass : session SSH ouverte avec le mot de passe de la fiche', (await listeCible(z)).join('|').includes('rapports') && demandes.length > lues, await z.textContent('#ftmsg'));
await z.click('#end').catch(() => {}); await sleep(500); if (!z.isClosed()) await z.close();
await new Promise(r => { teampass.close(r); teampass.closeAllConnections(); });

// ---- Console web : mêmes conditions que VNC et SSH
const recu = [];
const equipement = http.createServer((q, r) => {
  recu.push(`${q.method} ${q.url} ${q.headers.cookie ?? ''}`);
  if (q.url === '/ecran.js') { r.setHeader('Content-Type', 'text/javascript'); r.end('document.querySelector("h1").textContent = "Équipement prêt";'); return; }
  // Connexion comme en font beaucoup d'équipements : origine contrôlée, cookie, renvoi vers une adresse complète.
  if (q.url === '/login') {
    if (q.headers.origin !== `http://${q.headers.host}`) { r.statusCode = 403; r.end('origine refusée'); return; }
    r.writeHead(302, { 'Set-Cookie': 'SESSION=ouverte; Path=/; HttpOnly', Location: `http://${q.headers.host}/accueil` }); r.end(); return;
  }
  r.setHeader('Content-Type', 'text/html; charset=utf-8');
  if (q.url === '/accueil') { r.end(`<!doctype html><link rel="icon" href="data:,"><h1>${q.headers.cookie === 'SESSION=ouverte' ? 'Connecté' : 'Non connecté'}</h1>`); return; }
  r.end('<!doctype html><title>Équipement</title><link rel="icon" href="data:,"><h1>…</h1><form method="post" action="/login"><button>Connexion</button></form><script src="/ecran.js"></script>');
});
await new Promise(r => equipement.listen(0, '127.0.0.1', r));
await go(chef, '/targets');
{ const f = chef.locator('form', { hasText: 'Nouveau groupe' }); await f.locator('[name=name]').fill('Consoles'); await f.locator('button').click(); }
{ const f = chef.locator('form', { hasText: 'Nouvel équipement' });
  await f.locator('[name=kind]').selectOption('web'); await f.locator('[name=scheme]').selectOption('http');
  await f.locator('[name=name]').fill('CONSOLE-01'); await f.locator('[name=host]').fill('127.0.0.1'); await f.locator('[name=port]').fill(String(equipement.address().port));
  await f.locator('button').click(); }
await chef.locator('tr', { hasText: 'CONSOLE-01' }).locator('a').click();
await chef.getByLabel('Consoles', { exact: true }).check(); await chef.locator('main button:visible').first().click(); await flash(chef);
ok('autorisation de console web', /enregistrée/.test(await grant('Équipements', ['Clavier et souris', 'Motif obligatoire', 'Redemander le TOTP'], {}, 'Consoles')));
await go(alice, '/access');
ok('étiquettes de protocole de taille normale', (await alice.locator('.tag').evaluateAll(l => l.map(e => e.offsetHeight))).every(h => h > 0 && h < 40));
const [web] = await Promise.all([alice.context().waitForEvent('page'), alice.locator('.acces', { hasText: 'CONSOLE-01' }).locator('a').click()]);
web.on('pageerror', e => errors.push(`console web: ${e}`));
await web.fill('[name=reason]', 'Panne ventilateur'); await web.fill('[name=code]', '000000');
await web.click('main form button');
ok('console web : mauvais TOTP refusé, formulaire conservé', /TOTP refusé/.test(await flash(web)) && await web.isVisible('[name=reason]') && recu.length === 0);
await web.screenshot({ path: `${SHOTS}/console-web.png` });
await web.fill('[name=reason]', 'Panne ventilateur'); await web.fill('[name=code]', await code('alice'));
await web.click('main form button');
const adresse = new RegExp(`^https://c\\d+\\.console\\.${HOTE.replaceAll('.', '\\.')}/$`);
await web.waitForURL(adresse, { timeout: 10000 }).catch(() => {});
ok('console web : adresse propre à l\'équipement', adresse.test(web.url()), web.url());
ok('console web bloquée tant qu\'aucune plage n\'est définie', /Aucune plage d'adresses/.test(await web.textContent('body')) && recu.length === 0, await web.textContent('body'));

// ---- Plage des équipements : code exigé, effet immédiat
await go(chef, '/parametres');
ok('plage vide signalée à l\'administrateur', /Aucune plage définie/.test(await chef.textContent('main')) && /Une adresse par équipement/.test(await chef.textContent('main')));
await chef.screenshot({ path: `${SHOTS}/parametres.png`, fullPage: true });
await chef.fill('[name=reseaux]', '127.0.0.1/32'); await chef.fill('[name=code]', '000000'); await chef.click('#plage .actions button');
ok('plage refusée sans code valable', /non enregistrée/.test(await flash(chef)) && /Aucune plage définie/.test(await chef.textContent('main')));
await chef.fill('[name=reseaux]', '0.0.0.0/0'); await chef.fill('[name=code]', '000000'); await chef.click('#plage .actions button');
ok('plage totale refusée', /trop large/.test(await flash(chef)));
await chef.fill('[name=reseaux]', '127.0.0.1/32'); await chef.fill('[name=code]', await code('chef')); await chef.click('#plage .actions button');
ok('plage enregistrée avec un code', /enregistrée : 127\.0\.0\.1\/32/.test(await flash(chef)) && /définie sur cette page/.test(await chef.textContent('main')));

// ---- Fond de la page de connexion : code exigé, image servie avant la connexion, remise par défaut
execFileSync('convert', ['-size', '2400x1500', 'gradient:#0b2f3a-#4fb3bf', `${W}/fond.png`]);
const reglerFond = async (fichier, c, bouton) => {
  await go(chef, '/fond');
  if (fichier) await chef.setInputFiles('[name=fichier]', fichier);
  await chef.fill('[name=motif]', 'Essai du fond'); await chef.fill('[name=code]', c);
  await chef.getByRole('button', { name: bouton }).click();
  return flash(chef);
};
const visiteur = await (await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1440, height: 900 } })).newPage();
visiteur.on('console', m => { if (m.type() === 'error') errors.push(`connexion: ${m.text()}`); });
ok('fond refusé sans code valable', /pas été changé/.test(await reglerFond(`${W}/fond.png`, '000000', 'Enregistrer le fond')));
await go(visiteur, '/login');
ok('page de connexion inchangée après un refus', await visiteur.locator('img.fond').count() === 0);
ok('fond enregistré avec un code', /enregistré/.test(await reglerFond(`${W}/fond.png`, await code('chef'), 'Enregistrer le fond')));
await go(visiteur, '/login');
ok('fond affiché avant la connexion, réduit et réencodé', await visiteur.locator('img.fond').evaluate(i => i.complete && i.naturalWidth === 1920));
ok('formulaire de connexion utilisable par-dessus le fond', await visiteur.locator('main button, form button').first().click({ trial: true, timeout: 3000 }).then(() => true, () => false));
await visiteur.screenshot({ path: `${SHOTS}/connexion-fond.png` });
await go(chef, '/fond'); await chef.screenshot({ path: `${SHOTS}/fond.png`, fullPage: true });
ok('fond remis par défaut, sans image à fournir', /remis par défaut/.test(await reglerFond(null, await code('chef'), 'Remettre le fond par défaut')));
await go(visiteur, '/login');
ok('page de connexion d\'origine retrouvée', await visiteur.locator('img.fond').count() === 0);
await visiteur.context().close();
await web.reload();
ok('console web ouverte après motif et TOTP', await web.getByText('Équipement prêt').waitFor({ timeout: 5000 }).then(() => true, () => false), web.url());
ok('console web : aucun cookie du bastion envoyé à l\'équipement', recu.length > 0 && recu.every(l => l.endsWith(' ')), recu.join(' | '));
await web.evaluate(() => localStorage.setItem('reste', 'x'));
await web.click('button');
ok('console web : lien absolu, connexion par cookie et renvoi restent dans la console', await web.getByText('Connecté', { exact: true }).waitFor({ timeout: 5000 }).then(() => true, () => false) && new URL(web.url()).pathname === '/accueil' && adresse.test(new URL('/', web.url()).href), `${web.url()} ${recu.join(' | ')}`);
ok('console web : cookie de session de l\'équipement gardé par le bastion', !(await web.context().cookies()).some(c => c.name === 'SESSION'));

// ---- Deux consoles ouvertes en même temps, sans rien partager
const recu2 = [];
const voisin = http.createServer((q, r) => { recu2.push(`${q.method} ${q.url}`); r.setHeader('Content-Type', 'text/html; charset=utf-8'); r.end('<!doctype html><link rel="icon" href="data:,"><h1>Voisin prêt</h1>'); });
await new Promise(r => voisin.listen(0, '127.0.0.1', r));
await go(chef, '/targets');
{ const f = chef.locator('form', { hasText: 'Nouvel équipement' });
  await f.locator('[name=kind]').selectOption('web'); await f.locator('[name=scheme]').selectOption('http');
  await f.locator('[name=name]').fill('VOISIN-02'); await f.locator('[name=host]').fill('127.0.0.1'); await f.locator('[name=port]').fill(String(voisin.address().port));
  await f.locator('button').click(); }
await chef.locator('tr', { hasText: 'VOISIN-02' }).locator('a').click();
await chef.getByLabel('Consoles', { exact: true }).check(); await chef.locator('main button:visible').first().click(); await flash(chef);
await go(alice, '/access');
const [webB] = await Promise.all([alice.context().waitForEvent('page'), alice.locator('.acces', { hasText: 'VOISIN-02' }).locator('a').click()]);
await webB.fill('[name=reason]', 'Comparaison'); await webB.fill('[name=code]', await code('alice')); await webB.click('main form button');
ok('seconde console ouverte à une autre adresse', await webB.getByText('Voisin prêt').waitFor({ timeout: 10000 }).then(() => true, () => false) && new URL(webB.url()).host !== new URL(web.url()).host, webB.url());
await web.reload();
ok('la première console reste ouverte et garde ses données', /Connecté/.test(await web.textContent('body')) && await web.evaluate(() => localStorage.getItem('reste')) === 'x'
  && await webB.evaluate(() => localStorage.length) === 0, await web.textContent('body'));
const avantB = recu2.length;
await web.evaluate(async u => { for (const methode of ['GET', 'POST']) await fetch(u + methode, { method: methode, mode: 'no-cors', credentials: 'include' }).catch(() => {}); }, new URL('/piege-', webB.url()).href);
ok('une console ne peut rien demander à une autre', recu2.length === avantB, recu2.join(' | '));
await webB.reload();
ok('la seconde console marche toujours', /Voisin prêt/.test(await webB.textContent('body')), await webB.textContent('body'));
await webB.close(); voisin.close();

await go(chef, '/sessions');
const ligne = chef.locator('tr', { hasText: 'CONSOLE-01' });
ok('console web visible dans les sessions, avec son motif', /Console web/.test(await ligne.textContent()) && /Panne ventilateur/.test(await ligne.textContent()));
await couper(chef, ligne); await flash(chef);
const avant = recu.length;
await web.reload();
ok('console web coupée par l\'administrateur', /coupée par un administrateur/.test(await web.textContent('body')) && recu.length === avant, await web.textContent('body'));
await go(chef, '/sessions');
ok('console web close dans les sessions', /coupée par un administrateur/.test(await chef.locator('tr', { hasText: 'CONSOLE-01' }).textContent()));
await web.close();

// ---- Déblocage exceptionnel d'une console web hors plage horaire
await go(chef, '/timeframes');
{ const f = chef.locator('form', { hasText: 'Nouvelle plage' }); await f.locator('[name=name]').fill('Fermée'); await f.locator('button').click(); await flash(chef); }
await go(chef, '/grants'); await chef.locator('tr', { hasText: 'Équipements' }).locator('a').click();
await chef.locator('[name=timeframe]').selectOption({ label: 'Fermée' }); await chef.locator('[name=breakglass]').check();
await chef.locator('main button', { hasText: 'Enregistrer' }).first().click(); await flash(chef);
await go(alice, '/access');
const acces = alice.locator('.acces', { hasText: 'CONSOLE-01' });
ok('console web fermée hors plage, déblocage proposé', /Hors plage/.test(await acces.textContent()) && await acces.locator('a[href^="/console"], form[action^="/console"]').count() === 0);
await acces.locator('a', { hasText: 'Déblocage exceptionnel' }).click();
await alice.fill('[name=reason]', 'Astreinte'); await alice.fill('[name=code]', await code('alice')); await alice.click('main form button');
ok('déblocage accordé', /Accès débloqué/.test(await flash(alice)), await flash(alice));
await alice.screenshot({ path: `${SHOTS}/debloque.png` });
const [web2] = await Promise.all([alice.context().waitForEvent('page'), acces.locator('a[href^="/console"]').click()]);
await web2.fill('[name=reason]', 'Astreinte'); await web2.fill('[name=code]', await code('alice')); await web2.click('main form button');
ok('console web ouverte pendant le déblocage', await web2.getByText('Équipement prêt').waitFor({ timeout: 10000 }).then(() => true, () => false), web2.url());
ok('console rouverte : rien ne reste de la précédente', await web2.evaluate(() => localStorage.length) === 0 && recu.at(-1).endsWith(' '), recu.at(-1));
await web2.evaluate(() => fetch('redemarrer?jeton=secret', { method: 'POST' }));
await go(chef, '/sessions');
await couper(chef, chef.locator('tr', { hasText: 'Astreinte' })); await flash(chef);
await web2.reload(); await web2.close(); equipement.close();
await go(chef, '/sessions'); await chef.locator('tr', { hasText: 'Astreinte' }).locator('a', { hasText: 'Relevé' }).click();
const releve = await chef.textContent('main');
ok('relevé : déblocage, action et réponse, sans les paramètres', /déblocage exceptionnel/.test(releve) && /POST \/redemarrer/.test(releve) && /-> 200/.test(releve) && !/secret/.test(releve), releve);
await chef.screenshot({ path: `${SHOTS}/releve.png` });

// ---- L'administrateur complet reste borné
await profile('carl', [], []);
await go(chef, '/users'); await chef.locator('tr', { hasText: 'chef' }).locator('a').first().click();
ok('l\'administrateur complet ne change pas ses rôles', await chef.locator('fieldset[disabled]').count() === 1);
await chef.screenshot({ path: `${SHOTS}/utilisateur.png`, fullPage: true });
ok('le rôle complet ne se donne pas par le web', await status(chef, '/users/2', { method: 'POST', form: { do: 'roles', role: '6' } }) === 303
  && !cli('audit-verify').includes('erreur') && await status(alice, '/users') === 403);

// ---- Relecture et journal
await go(carl, '/sessions');
await carl.screenshot({ path: `${SHOTS}/sessions.png` });
const [rp] = await Promise.all([carl.context().waitForEvent('page'), carl.locator('main tr a', { hasText: 'Relire' }).last().click()]);
rp.on('pageerror', e => errors.push(`relecture: ${e}`));
await rp.selectOption('#speed', '8'); await rp.click('#form button');
await rp.waitForSelector('#tools:not([hidden])', { timeout: 10000 });
await sleep(1200);
await rp.screenshot({ path: `${SHOTS}/relecture.png` });
await rp.waitForSelector('#msg:not([hidden])', { timeout: 20000 });
ok('relecture complète', /fin de l'enregistrement/.test(await rp.textContent('#msg')), await rp.textContent('#msg'));
await go(carl, '/audit');
await carl.screenshot({ path: `${SHOTS}/journal.png`, fullPage: true });
const log = await carl.textContent('main');
for (const e of ['session.fichiers_ouverts', 'ssh.cle_non_validee', 'cible.cle_ssh_validee', 'session.fichier', 'coffre.modifie', 'coffre.essai', 'coffre.lien', 'groupe_cibles.conditions', 'session.web.ouverte', 'session.web.fermee', 'session.web.requete', 'session.ouverte', 'session.fermee', 'session.coupee', 'enregistrement.relu', 'autorisation.modifiee', 'plage.modifiee'])
  ok(`journal : ${e}`, log.includes(e));
await go(carl, '/audit?q=connexion.administrateur_complet'); // trop ancien pour la première page
ok('journal : recherche d\'un événement ancien', await carl.locator('main tr', { hasText: 'connexion.administrateur_complet' }).count() > 0);
ok('journal : requête d\'une console vers une autre arrêtée par la passerelle', log.includes('Requête partie d\'une autre page'));
ok('journal intact', /journal intact/.test(cli('audit-verify')));

// ---- Sauvegarde et clé du coffre : elles vont ensemble, une autre clé est dite mauvaise
cli('backup', `${W}/sauvegarde.db`);
const restaure = cle => { try { return execFileSync('bash', [new URL('../deploy/scripts/test-restauration.sh', import.meta.url).pathname, `${W}/sauvegarde.db`, `${W}/bastion`, '-'], { env, input: cle, encoding: 'utf8', stdio: ['pipe', 'pipe', 'pipe'] }); } catch (e) { return `refus ${e.stdout}${e.stderr}`; } };
const bilan = restaure(readFileSync(`${W}/key`));
ok('sauvegarde restaurable avec la clé du coffre', /ouvre tous les secrets/.test(bilan) && !bilan.includes(readFileSync(`${W}/vncpass`, 'utf8').trim()), bilan);
ok('sauvegarde : autre clé refusée', /^refus[^]*pas la bonne clé/.test(restaure(cli('genkey'))));

for (const pg of ['grants', 'grants/1', 'users', 'targets', 'roles', 'timeframes/2'])
  ok(`page ${pg}`, (await go(chef, '/' + pg)).status() === 200 && !!await chef.screenshot({ path: `${SHOTS}/${pg.replace('/', '-')}.png`, fullPage: true }));

// ---- Console et sessions web
const cookie = (await alice.context().cookies()).find(c => c.name === '__Host-bastion');
ok('cookie protégé', cookie.secure && cookie.httpOnly && cookie.sameSite === 'Strict');
cli('user-disable', 'alice');
ok('compte désactivé : accès coupé aussitôt', await status(alice, '/access') === 303);
cli('full-admin-revoke', 'chef');
ok('administrateur complet retiré par la console', await status(chef, '/users') === 303);
ok('aucune erreur dans les navigateurs', errors.length === 0, errors.join('\n'));
// Session expirée (compte désactivé plus haut) : « Se connecter » sur la page VNC ramène à la connexion
// au lieu de rester sur le message. Placé après le contrôle des erreurs : le 401 attendu est journalisé.
await ro.fill('#code', await code('alice'));
await ro.click('#start button');
const ramene = await ro.waitForURL(/\/login/, { timeout: 10000 }).then(() => true, () => false);
ok('session expirée : Se connecter ramène à la connexion', ramene, ro.url());
await browser.close();
console.log(`${count - failed} / ${count} contrôles réussis`);
process.exit(failed ? 1 : 0);
