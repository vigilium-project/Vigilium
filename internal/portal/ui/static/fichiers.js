// Explorateur de transfert, commun aux sessions VNC et SSH. À gauche cet ordinateur, à droite la cible.
//
// Le navigateur n'envoie que des chemins relatifs au dossier autorisé ; la passerelle vérifie chaque nom, le
// droit et la session à chaque opération. Tout texte venu de la cible passe par textContent, jamais par du HTML.
//
// Chrome et Edge savent ouvrir un dossier du poste, avec l'accord de la personne. Ailleurs, on choisit des
// fichiers ou un dossier à envoyer, et ce que l'on récupère arrive dans les téléchargements (un dossier en ZIP).

const $ = id => document.getElementById(id);
const boite = $('files');
const natif = typeof window.showDirectoryPicker === 'function';

let seance = null;      // { s, racine, plafond, envoi, reception }
let ici = [];           // dossier affiché de la cible, en suite de noms
let entrees = [];       // son contenu
let pile = [];          // dossiers ouverts sur cet ordinateur (mode natif), le dernier est affiché
let choisis = [];       // fichiers choisis à envoyer (autres navigateurs) : { chemin: [...], fichier }
let enCours = null;     // AbortController de l'opération en cours
let toujours = null;    // réponse donnée pour tous les fichiers déjà présents

class Refus extends Error { constructor(code, msg) { super(msg); this.code = code; } }

const identite = () => ({
  Grant: Number(document.querySelector('input[name=grant]').value),
  Machine: Number(document.querySelector('input[name=machine]').value),
});

function dire(texte, mauvais) {
  $('ftmsg').textContent = texte;
  $('ftmsg').classList.toggle('bad', !!mauvais);
}

function taille(n) {
  for (const u of ['o', 'Kio', 'Mio', 'Gio']) {
    if (n < 1024 || u === 'Gio') return (u === 'o' ? n : n.toFixed(1).replace('.', ',')) + ' ' + u;
    n /= 1024;
  }
}

async function lire(r) {
  if (r.status === 401) { location.replace('/login'); throw new Refus(401, 'Session expirée, reconnexion en cours.'); }
  if (r.ok) return r;
  let msg = '';
  try { msg = (await r.json()).error; } catch { /* réponse sans JSON : relais ou passerelle arrêtée */ }
  throw new Refus(r.status, msg || 'La passerelle ne répond pas.');
}

const poster = async (chemin, corps) => (await lire(await fetch(chemin, {
  method: 'POST', body: JSON.stringify(corps), signal: enCours?.signal,
}))).json();

async function ouvrir() {
  dire('Ouverture de l’explorateur, un accord peut être demandé sur le poste…');
  seance = await poster('/fichier/ouvrir', identite());
  $('ftracine').textContent = seance.racine;
  dire(`Taille maximale : ${taille(seance.plafond)} par fichier.`);
}

// avec appelle f, et rouvre une seule fois l'explorateur si la passerelle l'a fermé entre-temps.
async function avec(f) {
  if (!seance) await ouvrir();
  try {
    return await f();
  } catch (e) {
    if (e.code !== 410) throw e;
    seance = null;
    await ouvrir();
    return f();
  }
}

async function lister() {
  const r = await avec(() => poster('/fichier/liste', { S: seance.s, Chemin: ici.join('/') }));
  entrees = r.entrees;
  afficherCible();
}

function trier(l) {
  return l.sort((a, b) => (b.dossier - a.dossier) || a.nom.localeCompare(b.nom, 'fr', { numeric: true }));
}

function ligne(liste, e, ouvrirDossier) {
  const li = document.createElement('li');
  const c = document.createElement('input');
  c.type = 'checkbox';
  c.value = e.nom;
  c.disabled = !!e.bloque;
  c.setAttribute('aria-label', 'Choisir ' + e.nom);
  li.append(c);
  if (e.dossier && !e.bloque && ouvrirDossier) {
    const b = document.createElement('button');
    b.type = 'button';
    b.className = 'ftdossier';
    b.textContent = e.nom;
    b.addEventListener('click', () => ouvrirDossier(e));
    li.append(b);
  } else {
    const n = document.createElement('span');
    n.className = 'ftnom';
    n.textContent = e.nom;
    li.append(n);
  }
  const d = document.createElement('small');
  d.textContent = e.bloque || (e.dossier ? 'dossier' : taille(e.taille));
  li.append(d);
  liste.append(li);
}

function vide(liste, texte) {
  const li = document.createElement('li');
  li.className = 'soft';
  li.textContent = texte;
  liste.append(li);
}

function afficherCible() {
  $('ftchemin').textContent = ici.length ? ici.join(' / ') : 'dossier autorisé';
  $('ftparent').disabled = !ici.length;
  const l = $('ftcible');
  l.replaceChildren();
  trier(entrees).forEach(e => ligne(l, e, x => agir(async () => { ici.push(x.nom); try { await lister(); } catch (err) { ici.pop(); throw err; } })));
  if (!entrees.length) vide(l, 'Dossier vide');
}

async function lireLocal() {
  const l = [];
  for await (const h of pile.at(-1).values()) {
    const f = h.kind === 'file' ? await h.getFile() : null;
    l.push({ nom: h.name, dossier: !f, taille: f ? f.size : 0, poignee: h });
  }
  return trier(l);
}

let locaux = [];
async function afficherLocal() {
  const l = $('ftlocal');
  if (natif) {
    if (!pile.length) return;
    locaux = await lireLocal();
    $('ftlocalchemin').textContent = pile.map(h => h.name).join(' / ');
    $('ftlocalparent').disabled = pile.length < 2;
    l.replaceChildren();
    locaux.forEach(e => ligne(l, e, x => agir(async () => { pile.push(x.poignee); await afficherLocal(); })));
    if (!locaux.length) vide(l, 'Dossier vide');
    return;
  }
  l.replaceChildren();
  choisis.slice(0, 200).forEach(x => {
    ligne(l, { nom: x.chemin.join('/'), dossier: false, taille: x.fichier.size });
    l.lastChild.firstChild.checked = true;
  });
  if (choisis.length > 200) vide(l, `et ${choisis.length - 200} autres`);
}

// Une fois l'opération finie, on décoche la source : la suivante ne doit pas tout refaire.
const decocher = liste => $(liste).querySelectorAll('input:checked').forEach(c => { c.checked = false; });
const coches = liste => new Set([...$(liste).querySelectorAll('input:checked')].map(c => c.value));

// agir mène une opération à la fois, affiche son échec et rend la main.
async function agir(f) {
  if (enCours) return;
  enCours = new AbortController();
  toujours = null;
  boite.classList.add('occupe');
  $('ftstop').hidden = false;
  try {
    await f();
  } catch (e) {
    dire(e.name === 'AbortError' ? 'Annulé.' : (e.message || 'Transfert échoué.'), e.name !== 'AbortError');
  } finally {
    enCours = null;
    boite.classList.remove('occupe');
    $('ftstop').hidden = true;
    $('ftconflit').hidden = true;
  }
}

function demander(nom, ou) {
  if (toujours) return Promise.resolve(toujours);
  $('ftconflittexte').textContent = `« ${nom} » existe déjà ${ou}.`;
  $('ftconflit').hidden = false;
  $('ftignorer').focus();
  return new Promise((ok, non) => {
    const fin = rep => { $('ftconflit').hidden = true; if ($('fttous').checked) toujours = rep; ok(rep); };
    $('ftremplacer').onclick = () => fin('remplacer');
    $('ftignorer').onclick = () => fin('ignorer');
    enCours.signal.addEventListener('abort', () => non(new DOMException('', 'AbortError')), { once: true });
  });
}

async function empreinte(blob) {
  const h = await crypto.subtle.digest('SHA-256', await blob.arrayBuffer());
  return [...new Uint8Array(h)].map(o => o.toString(16).padStart(2, '0')).join('');
}

// ---- Vers la cible

async function parcourir(poignee, chemin, sortie) {
  if (poignee.kind === 'file') { sortie.push({ chemin: [...chemin, poignee.name], fichier: await poignee.getFile() }); return; }
  sortie.push({ chemin: [...chemin, poignee.name], fichier: null });
  for await (const h of poignee.values()) await parcourir(h, [...chemin, poignee.name], sortie);
}

async function pousser(dossier, nom, fichier, bilan) {
  if (fichier.size > seance.plafond) { bilan.rates.push(`${nom} : plus de ${taille(seance.plafond)}`); return; }
  const envoi = ecraser => avec(async () => (await lire(await fetch('/fichier/envoi?' + new URLSearchParams({
    s: seance.s, dossier: dossier.join('/'), nom, ...(ecraser ? { ecraser: '1' } : {}),
  }), { method: 'POST', body: fichier, signal: enCours.signal }))).json());
  let r;
  try {
    r = await envoi(false);
  } catch (e) {
    if (e.code !== 409 || !/fichier porte déjà/.test(e.message)) throw e;
    if (await demander(nom, 'sur la cible') === 'ignorer') { bilan.ignores++; return; }
    r = await envoi(true);
  }
  if (r.sha !== await empreinte(fichier)) throw new Error('empreinte différente à l’arrivée sur le bastion');
  bilan.faits++;
}

function conclure(bilan, verbe) {
  let t = `${bilan.faits} fichier(s) ${verbe}, empreinte vérifiée.`;
  if (bilan.ignores) t += ` ${bilan.ignores} ignoré(s).`;
  if (bilan.rates.length) t += ` Échecs : ${bilan.rates.slice(0, 5).join(' ; ')}${bilan.rates.length > 5 ? ' ; …' : ''}`;
  dire(t, bilan.rates.length > 0);
}

// Une erreur propre à un fichier n'arrête pas les suivants ; une session perdue ou une annulation, si.
const fatale = e => e.name === 'AbortError' || [401, 410, 502].includes(e.code);

$('ftenvoyer')?.addEventListener('click', () => agir(async () => {
  let liste = [];
  const pris = coches('ftlocal');
  if (natif) {
    for (const e of locaux) if (pris.has(e.nom)) await parcourir(e.poignee, [], liste);
  } else {
    // Au-delà de 200 lignes, la suite n'est pas affichée : elle part avec le reste.
    liste = choisis.filter((x, i) => i >= 200 || pris.has(x.chemin.join('/')));
  }
  if (!liste.length) throw new Error('Cochez ce qu’il faut envoyer.');
  if (!seance) await ouvrir();
  const bilan = { faits: 0, ignores: 0, rates: [] };
  const crees = new Set();
  const creer = async chemin => {
    for (let i = 1; i <= chemin.length; i++) {
      const c = [...ici, ...chemin.slice(0, i)].join('/');
      if (crees.has(c)) continue;
      await avec(() => poster('/fichier/dossier', { S: seance.s, Chemin: c }));
      crees.add(c);
    }
  };
  let n = 0;
  for (const x of liste) {
    dire(`Envoi ${++n} sur ${liste.length} : ${x.chemin.join('/')}`);
    try {
      await creer(x.fichier ? x.chemin.slice(0, -1) : x.chemin);
      if (x.fichier) await pousser([...ici, ...x.chemin.slice(0, -1)], x.chemin.at(-1), x.fichier, bilan);
    } catch (e) {
      if (fatale(e)) throw e;
      bilan.rates.push(`${x.chemin.join('/')} : ${e.message}`);
    }
  }
  await lister();
  decocher('ftlocal');
  conclure(bilan, 'envoyé(s)');
}));

$('ftnouveau')?.addEventListener('click', () => agir(async () => {
  const nom = $('ftnom').value.trim();
  if (!nom) throw new Error('Donnez un nom au dossier.');
  const r = await avec(() => poster('/fichier/dossier', { S: seance.s, Chemin: [...ici, nom].join('/') }));
  $('ftnom').value = '';
  await lister();
  dire(r.cree ? `Dossier « ${nom} » créé.` : `Le dossier « ${nom} » existait déjà.`);
}));

// ---- Depuis la cible

async function tirer(chemin, dossier) {
  const r = await avec(async () => lire(await fetch('/fichier/reception?' + new URLSearchParams({
    s: seance.s, chemin: chemin.join('/'), ...(dossier ? { dossier: '1' } : {}),
  }), { signal: enCours.signal })));
  const blob = await r.blob();
  if (r.headers.get('X-Fichier-Sha256') !== await empreinte(blob)) throw new Error('empreinte différente à l’arrivée');
  return blob;
}

async function poser(dossier, nom, blob, bilan) {
  let deja = false;
  try { await dossier.getFileHandle(nom); deja = true; } catch (e) { if (e.name !== 'NotFoundError') throw e; }
  if (deja && await demander(nom, 'sur cet ordinateur') === 'ignorer') { bilan.ignores++; return; }
  const w = await (await dossier.getFileHandle(nom, { create: true })).createWritable();
  await w.write(blob);
  await w.close();
  bilan.faits++;
}

async function descendre(chemin, e, dossier, bilan) {
  const rel = chemin.slice(ici.length).join('/');
  if (e.bloque) { bilan.rates.push(`${rel} : ${e.bloque}`); return; }
  try {
    if (!e.dossier) {
      dire(`Réception : ${rel}`);
      await poser(dossier, e.nom, await tirer(chemin, false), bilan);
      return;
    }
    const sous = await dossier.getDirectoryHandle(e.nom, { create: true });
    const r = await avec(() => poster('/fichier/liste', { S: seance.s, Chemin: chemin.join('/') }));
    for (const x of trier(r.entrees)) await descendre([...chemin, x.nom], x, sous, bilan);
  } catch (err) {
    if (fatale(err)) throw err;
    bilan.rates.push(`${rel} : ${err.message}`);
  }
}

function telecharger(nom, blob) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = nom;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10000);
}

$('ftrecevoir')?.addEventListener('click', () => agir(async () => {
  const pris = coches('ftcible');
  const liste = entrees.filter(e => pris.has(e.nom));
  if (!liste.length) throw new Error('Cochez ce qu’il faut récupérer.');
  if (natif && !pile.length) await choisirDossier();
  const bilan = { faits: 0, ignores: 0, rates: [] };
  for (const e of liste) {
    if (natif) { await descendre([...ici, e.nom], e, pile.at(-1), bilan); continue; }
    dire(`Réception : ${e.nom}`);
    try {
      telecharger(e.nom + (e.dossier ? '.zip' : ''), await tirer([...ici, e.nom], e.dossier));
      bilan.faits++;
    } catch (err) {
      if (fatale(err)) throw err;
      bilan.rates.push(`${e.nom} : ${err.message}`);
    }
  }
  if (natif) await afficherLocal();
  decocher('ftcible');
  conclure(bilan, 'reçu(s)');
}));

// ---- Navigation

async function choisirDossier() {
  pile = [await window.showDirectoryPicker({ id: 'transfert', mode: $('ftrecevoir') ? 'readwrite' : 'read' })];
  await afficherLocal();
}

$('ftchoisir').addEventListener('click', () => agir(choisirDossier));
for (const id of ['ftfichiers', 'ftarbre']) {
  $(id)?.addEventListener('change', ev => {
    choisis = [...ev.target.files].map(f => ({ chemin: (f.webkitRelativePath || f.name).split('/'), fichier: f }));
    afficherLocal();
  });
}
$('ftlocalparent').addEventListener('click', () => agir(async () => { pile.pop(); await afficherLocal(); }));
$('ftparent').addEventListener('click', () => agir(async () => {
  const n = ici.pop();
  try { await lister(); } catch (e) { ici.push(n); throw e; }
}));
$('ftactualiser').addEventListener('click', () => agir(async () => { await lister(); if (natif) await afficherLocal(); dire('Liste à jour.'); }));
$('ftstop').addEventListener('click', () => enCours?.abort());

for (const el of document.querySelectorAll('[data-natif]')) el.hidden = (el.dataset.natif === '1') !== natif;

// affiche ouvre l'explorateur à la première ouverture du panneau.
export function affiche() { if (!seance) agir(lister); }

// oublie est appelé à la fin de la session : la passerelle a déjà tout fermé.
export function oublie() {
  enCours?.abort();
  seance = null;
  ici = [];
  entrees = [];
  $('ftcible').replaceChildren();
  boite.hidden = true;
}
