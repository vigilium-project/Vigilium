// Prépare un bastion fictif et prend les captures du README. Lancé par test/captures.sh.
import { createRequire } from 'node:module';
import { createHmac } from 'node:crypto';
import https from 'node:https';
import { execFileSync, spawn } from 'node:child_process';
import { openSync, readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
const { chromium } = createRequire(import.meta.url)('playwright');

const [W, SORTIE] = process.argv.slice(2);
const BASE = 'https://bastion.exemple.lan', ICI = fileURLToPath(new URL('.', import.meta.url));
const SECRET = readFileSync(`${W}/secret`, 'utf8').trim(), MDP = 'une phrase de passe pour les captures';
const cli = (...a) => execFileSync(`${W}/bastion`, a, { encoding: 'utf8' });
const attendre = ms => new Promise(r => setTimeout(r, ms));
const sansProxy = Object.fromEntries(Object.entries(process.env).filter(([k]) => !/proxy/i.test(k)));

// Ce que rendrait un serveur sain, dans le format de deploy/scripts/verifier-bastion.sh.
const jour = 86400, maintenant = Math.floor(Date.now() / 1000);
const point = (nom, constat, etat = 'ok', faire = '') => ({ etat, nom, constat, faire });
writeFileSync(`${W}/verifs.json`, JSON.stringify({ calcule: maintenant, points: [
  point('Système', 'ubuntu 26.04, x86_64'), point('Dépendances', 'toutes présentes, dans une version suffisante'),
  point('Heure du serveur', 'synchronisée par chrony'), point('Services', 'passerelle et portail actifs, lancés au démarrage'),
  point('Espace disque', '212 Gio libres'), point('Secrets du serveur', 'clé du coffre et clé du certificat réservées à root'),
  point('Sauvegarde', 'la dernière date de 7 h'), point('Pare-feu', 'nftables chargé au démarrage'),
  point('Clé des versions', 'les mises à jour signées peuvent être contrôlées'), point('Recherche sur GitHub', 'active, une fois par jour')] }));
writeFileSync(`${W}/disponible.json`, JSON.stringify({ version: 'v0.13.0', publiee: maintenant - 3 * jour, controle: maintenant - 3600 }));
writeFileSync(`${W}/maj-systeme.json`, JSON.stringify({ securite: 0, total: 0, controle: maintenant - 3600, calcule: maintenant - 3600 }));

// TOTP (RFC 6238). Un code ne sert qu'une fois : chaque compte avance d'un pas à chaque usage.
const cles = {}, pas = {};
async function code(qui) {
  let p;
  while ((p = Math.max(Math.floor(Date.now() / 30000) - 1, (pas[qui] ?? 0) + 1)) > Math.floor(Date.now() / 30000) + 1) await attendre(1000);
  pas[qui] = p;
  const bits = [...cles[qui]].map(c => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(c).toString(2).padStart(5, '0')).join('');
  const m = Buffer.alloc(8); m.writeBigUInt64BE(BigInt(p));
  const h = createHmac('sha1', Buffer.from(bits.match(/.{8}/g).map(b => parseInt(b, 2)))).update(m).digest(), o = h[19] & 15;
  return String((h.readUInt32BE(o) & 0x7fffffff) % 1e6).padStart(6, '0');
}

const nav = await chromium.launch({ env: sansProxy, args: ['--host-resolver-rules=MAP *.exemple.lan 10.20.0.1'] });
async function personne(nom, provisoire) {
  const p = await (await nav.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1440, height: 900 }, deviceScaleFactor: 2 })).newPage();
  p.context().setDefaultTimeout(10000);
  await p.goto(`${BASE}/login`);
  await p.fill('[name=name]', nom); await p.fill('[name=password]', provisoire); await p.click('button');
  cles[nom] = await p.textContent('#secret');
  await p.fill('[name=code]', await code(nom)); await p.click('button');
  await p.fill('[name=new]', MDP); await p.fill('[name=again]', MDP); await p.click('button');
  await p.waitForSelector('nav');
  return p;
}
const aller = (p, u) => p.goto(BASE + u);
// Le portail contrôle le journal au démarrage puis toutes les 10 minutes : le relancer affiche un compte de lignes à jour.
let pid = Number(process.env.PORTAIL), relances = 0;
process.on('exit', () => { if (relances) process.kill(pid); });
async function relancerPortail() {
  process.kill(pid);
  for (let vivant = true; vivant; await attendre(100)) vivant = !/^State:\s+Z|^$/m.test(etat(pid));
  const trace = `${W}/portail-${++relances}.log`, f = openSync(trace, 'w');
  pid = spawn(`${W}/bastion`, ['portal'], { stdio: ['ignore', f, f] }).pid;
  for (let i = 0; !readFileSync(trace, 'utf8').includes('prêt'); i++) { if (i > 100) throw new Error(readFileSync(trace, 'utf8')); await attendre(100); }
  await attendre(300);
}
function etat(p) { try { return readFileSync(`/proc/${p}/status`, 'utf8').trim(); } catch { return ''; } }
const photo = (p, nom, o = {}) => p.screenshot({ path: `${SORTIE}/${nom}.png`, ...o });
async function formulaire(p, titre, champs) { // remplit et envoie le formulaire qui porte ce titre
  const f = p.locator('form', { hasText: titre });
  for (const [k, v] of Object.entries(champs)) {
    const c = f.locator(`[name=${k}]`);
    if (await c.evaluate(e => e.tagName) === 'SELECT') await c.selectOption(v); else await c.fill(v);
  }
  await Promise.all([p.waitForLoadState('load'), f.locator('button').last().click()]);
  await p.locator('.flash:visible, .once').first().waitFor();
}

// ---- Comptes, cibles et autorisations
const premier = cli('user-add', 'camille', 'Camille Bernard').match(/fois : (\S+)/)[1];
cli('full-admin-grant', 'camille');
const chef = await personne('camille', premier);
const provisoires = {};
for (const g of ['Support', 'Administrateurs système']) { await aller(chef, '/users'); await formulaire(chef, 'Nouveau groupe', { name: g }); }
for (const [login, nom, groupes, role] of [['alice', 'Alice Martin', ['Support', 'Administrateurs système'], 'Utilisateur'],
  ['karim', 'Karim Benali', ['Support'], 'Utilisateur'], ['nadia', 'Nadia Lopez', [], 'Auditeur']]) {
  await aller(chef, '/users'); await formulaire(chef, 'Nouvel utilisateur', { display: nom, name: login });
  provisoires[login] = await chef.textContent('.once .mono');
  await aller(chef, '/users'); await chef.locator('tr', { hasText: nom }).locator('a').first().click();
  for (const g of groupes) await chef.getByRole('checkbox', { name: g, exact: true }).check();
  await chef.click('button[value=profile]'); await chef.locator('.flash:visible').waitFor();
  await chef.getByLabel(role, { exact: true }).check(); await chef.click('button[value=roles]'); await chef.locator('.flash:visible').waitFor();
}
for (const g of ['Postes', 'Serveurs Linux', 'Cartes d’administration']) { await aller(chef, '/targets'); await formulaire(chef, 'Nouveau groupe', { name: g }); }
const compte = { acc_user: 'admin', acc_secret: SECRET };
for (const [groupe, c] of [
  ['Postes', { kind: 'vnc', name: 'poste-accueil-01', host: '10.20.0.11', port: '5900', auth: 'vnc', acc_secret: SECRET }],
  ['Postes', { kind: 'vnc', name: 'poste-atelier-03', host: '10.20.0.13', port: '5900', auth: 'vnc', acc_secret: SECRET }],
  ['Serveurs Linux', { kind: 'ssh', name: 'srv-fichiers-01', host: '10.20.0.21', port: '22', ...compte }],
  ['Serveurs Linux', { kind: 'ssh', name: 'srv-supervision', host: '10.20.0.22', port: '22', ...compte }],
  ['Cartes d’administration', { kind: 'web', name: 'srv-virtu-01', host: '10.20.0.31', port: '443', scheme: 'https' }]]) {
  await aller(chef, '/targets'); await formulaire(chef, 'Nouvel équipement', c);
  await aller(chef, '/targets'); await chef.locator('tr', { hasText: c.name }).locator('a').click();
  await chef.getByRole('checkbox', { name: groupe, exact: true }).check(); await chef.locator('main form button').first().click(); await chef.locator('.flash:visible').waitFor();
}
const carte = https.createServer({ key: readFileSync(`${W}/carte-key.pem`), cert: readFileSync(`${W}/carte-crt.pem`) }, (q, r) => {
  const css = q.url.endsWith('.css');
  r.setHeader('Content-Type', css ? 'text/css' : 'text/html; charset=utf-8'); r.end(readFileSync(`${ICI}carte.${css ? 'css' : 'html'}`));
});
await new Promise(r => carte.listen(443, '10.20.0.31', r));
await aller(chef, '/targets'); await chef.locator('tr', { hasText: 'srv-virtu-01' }).locator('a').click();
await chef.getByRole('button', { name: 'Inspecter le certificat' }).click();
await chef.getByRole('button', { name: 'Épingler cette empreinte' }).click(); await chef.locator('.flash:visible').waitFor();
for (const [nom, qui, quoi, plage, cases] of [
  ['Support des postes', 'Support', 'Postes', 'Toujours', ['Clavier et souris', 'Ctrl+Alt+Suppr', 'Presse-papiers', 'Motif obligatoire']],
  ['Administration Linux', 'Administrateurs système', 'Serveurs Linux', 'Toujours', ['Clavier et souris', 'Motif obligatoire']],
  ['Cartes d’administration', 'Administrateurs système', 'Cartes d’administration', 'Toujours', ['Clavier et souris', 'Motif obligatoire', 'Redemander le TOTP']]]) {
  await aller(chef, '/grants/0'); await chef.fill('[name=name]', nom);
  for (const [k, v] of [['ugroup', qui], ['mgroup', quoi], ['timeframe', plage]]) await chef.selectOption(`[name=${k}]`, { label: v });
  for (const c of cases) await chef.getByLabel(c).check();
  await chef.getByRole('button', { name: 'Enregistrer' }).click(); await chef.locator('.flash:visible').waitFor();
}

await relancerPortail();

// ---- Une technicienne travaille
const poste = await chromium.launchPersistentContext(`${W}/poste`, { headless: false, viewport: null, env: { ...sansProxy, DISPLAY: ':20' }, ignoreDefaultArgs: ['--enable-automation'],
  args: ['--test-type', `--app=file://${ICI}poste.html`, '--window-position=0,-32', '--window-size=1280,792', '--force-device-scale-factor=1'] });
const alice = await personne('alice', provisoires.alice);
await aller(alice, '/access');
await photo(alice, 'mes-acces');
async function ouvrir(cible, motif) {
  await aller(alice, '/access');
  const [p] = await Promise.all([alice.context().waitForEvent('page'), alice.locator('.acces', { hasText: cible }).locator('a.btn, a[href]').last().click()]);
  await p.fill('[name=reason], #reason', motif);
  if (await p.locator('[name=code], #code').count()) await p.fill('[name=code], #code', await code('alice'));
  await p.locator('form button').last().click();
  return p;
}
const vnc = await ouvrir('poste-accueil-01', 'Imprimante du hall en panne');
await vnc.waitForSelector('#tools:not([hidden])'); await vnc.selectOption('#size', 'fit'); await attendre(2500);
await photo(vnc, 'session-vnc');
const ssh = await ouvrir('srv-fichiers-01', 'Partage inaccessible');
await ssh.setViewportSize({ width: 1200, height: 750 });
await ssh.waitForSelector('#tools:not([hidden])'); await attendre(800);
for (const c of ['uptime', 'systemctl status smbd --no-pager', 'df -h /srv /var']) { await ssh.locator('#screen').click(); await ssh.keyboard.type(c); await ssh.keyboard.press('Enter'); await attendre(400); }
await photo(ssh, 'session-ssh');
const web = await ouvrir('srv-virtu-01', 'Alerte ventilateur');
await web.setViewportSize({ width: 1200, height: 750 });
await web.getByText('Ventilateur 3').waitFor(); await photo(web, 'console-web');

// ---- L'administratrice contrôle
await aller(chef, '/dashboard'); await photo(chef, 'tableau-de-bord');
await chef.emulateMedia({ colorScheme: 'dark' }); await photo(chef, 'tableau-de-bord-sombre'); await chef.emulateMedia({ colorScheme: 'light' });
await aller(chef, '/grants'); await chef.locator('tr', { hasText: 'Support des postes' }).locator('a').click(); await photo(chef, 'autorisation');
await aller(chef, '/maj'); await photo(chef, 'mise-a-jour');
await aller(chef, '/alertes'); await photo(chef, 'alertes');
await vnc.click('#end').catch(() => {}); await ssh.click('#end').catch(() => {}); await attendre(800);
const nadia = await personne('nadia', provisoires.nadia);
await relancerPortail();
await aller(nadia, '/sessions'); await photo(nadia, 'sessions');
await aller(nadia, '/sessions/2'); await photo(nadia, 'fiche-session');
await aller(nadia, '/audit'); await photo(nadia, 'journal');
await poste.close(); await nav.close(); carte.close();
console.log('captures prises');
process.exit(0);
