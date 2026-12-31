import RFB from './novnc/core/rfb.js';

const $ = id => document.getElementById(id);
const cfg = document.body.dataset;
const screen = $('screen'), start = $('start'), status = $('status');
let rfb, byUser = false;

function finish(text) {
  screen.hidden = true;
  $('tools').hidden = true;
  if ($('clip')) $('clip').hidden = true;
  if ($('files')) $('files').hidden = true;
  if ($('chat')) $('chat').hidden = true;
  start.hidden = false;
  start.querySelector('button').disabled = false;
  $('msg').textContent = text;
  $('msg').hidden = false;
  $('msg').classList.toggle('bad', !/^fin de|par l'utilisateur/.test(text));
  status.textContent = 'Session terminée';
  rfb = null;
  if (byUser && !cfg.replay) {
    // Déconnexion volontaire d'une session en cours : fermer l'onglet (ouvert par un lien
    // target="_blank", donc fermable par script tant qu'il n'a qu'une entrée d'historique).
    // Repli propre vers « Mes accès » si le navigateur refuse de fermer par script.
    window.close();
    setTimeout(() => location.replace('/access'), 200);
  }
}

function applyQuality() {
  if (rfb && $('quality')) rfb.qualityLevel = Number($('quality').value);
}

function applySize() {
  if (!rfb) return;
  const fit = $('size').value === 'fit';
  rfb.scaleViewport = fit;
  rfb.pixelPerfect = !fit;
}

function open(path) {
  const ws = new WebSocket(`wss://${location.host}${path}`);
  ws.binaryType = 'arraybuffer';
  let shown = false;
  ws.addEventListener('close', e => finish(e.reason || (shown ? 'La connexion a été coupée.' : 'La connexion a échoué.')));
  screen.replaceChildren();
  start.hidden = true;
  screen.hidden = false;
  status.textContent = cfg.replay ? 'Lecture en cours' : 'Connexion, un accord peut être demandé sur le poste';
  rfb = new RFB(screen, ws, { shared: true });
  rfb.viewOnly = cfg.input !== '1';
  rfb.showDotCursor = true;
  rfb.compressionLevel = 2;
  rfb.background = '#0d1f26';
  applyQuality();
  applySize();
  rfb.addEventListener('connect', () => {
    shown = true;
    $('tools').hidden = false;
    status.textContent = cfg.replay ? 'Lecture en cours' : (rfb.viewOnly ? 'Connecté, lecture seule' : 'Connecté');
    rfb.focus();
  });
  rfb.addEventListener('clipboard', e => { if ($('cliptext')) $('cliptext').value = e.detail.text; });
  rfb.addEventListener('textchat', e => chatAppend('poste', e.detail.text));
  chatOpened = false;
}

$('form').addEventListener('submit', async e => {
  e.preventDefault();
  const button = start.querySelector('button');
  button.disabled = true;
  $('msg').hidden = true;
  if (cfg.replay) {
    open(`/ws/replay?id=${cfg.replay}&speed=${$('speed').value}`);
    return;
  }
  try {
    const r = await fetch('/ticket', { method: 'POST', body: new URLSearchParams(new FormData(e.target)) });
    if (r.status === 401) { location.replace('/login'); return; } // session expirée : retour à la connexion (chemin fixe)
    const j = await r.json();
    if (!r.ok) throw new Error(j.error);
    open(`/ws/vnc?ticket=${j.ticket}`);
  } catch (err) {
    $('msg').textContent = err.message || 'La connexion a échoué.';
    $('msg').classList.add('bad');
    $('msg').hidden = false;
    button.disabled = false;
  }
});

$('quality')?.addEventListener('change', applyQuality);
$('size').addEventListener('change', applySize);
window.addEventListener('resize', applySize);
$('cad')?.addEventListener('click', () => rfb?.sendCtrlAltDel());
$('refresh')?.addEventListener('click', () => rfb?.refresh());
$('full').addEventListener('click', () => document.fullscreenElement ? document.exitFullscreen() : document.documentElement.requestFullscreen());
$('end').addEventListener('click', () => { byUser = true; rfb?.disconnect(); });
// Un seul panneau en superposition à la fois pour l'écran ; chaque bouton d'ouverture indique son état.
function basculer(panneau, bouton) {
  const ouvrir = $(panneau).hidden;
  for (const id of ['clip', 'chat', 'files']) if ($(id) && id !== panneau) $(id).hidden = true;
  for (const b of ['clipbtn', 'chatbtn', 'filesbtn']) $(b)?.setAttribute('aria-expanded', 'false');
  $(panneau).hidden = !ouvrir;
  $(bouton)?.setAttribute('aria-expanded', String(ouvrir));
  if (ouvrir) $(panneau).querySelector('textarea, input, button')?.focus();
}
document.querySelectorAll('[data-ferme]').forEach(b => b.addEventListener('click', () => {
  const id = b.dataset.ferme;
  $(id).hidden = true;
  const bouton = { clip: 'clipbtn', chat: 'chatbtn', files: 'filesbtn' }[id];
  $(bouton)?.setAttribute('aria-expanded', 'false');
  $(bouton)?.focus();
}));
$('clipbtn')?.addEventListener('click', () => basculer('clip', 'clipbtn'));
$('clipsend')?.addEventListener('click', () => rfb?.clipboardPasteFrom($('cliptext').value));
// Fonctions UltraVNC. Les contrôles ne sont dans la page que si le droit est
// accordé ; la passerelle rejette de toute façon un message non autorisé.
$('blockinput')?.addEventListener('click', e => {
  const b = e.currentTarget;
  const blocked = b.getAttribute('aria-pressed') !== 'true';
  rfb?.blockServerInput(blocked);
  b.setAttribute('aria-pressed', String(blocked));
  b.textContent = blocked ? 'Débloquer le poste' : 'Bloquer le poste';
});
$('monitor')?.addEventListener('change', e => rfb?.setMonitor(Number(e.currentTarget.value)));

// Chat texte avec l'utilisateur du poste. Le texte recu est insere via
// textContent (jamais innerHTML) pour empecher toute injection de code.
const chatlog = $('chatlog');
let chatOpened = false;
function chatAppend(who, text) {
  if (!chatlog) return;
  const p = document.createElement('p');
  const b = document.createElement('span');
  b.className = 'who';
  b.textContent = who + ' : ';
  p.append(b, document.createTextNode(text));
  chatlog.append(p);
  chatlog.scrollTop = chatlog.scrollHeight;
}
function chatSend() {
  const t = $('chattext').value;
  if (!t || !rfb) return;
  rfb.sendTextChat(t);
  chatAppend('moi', t);
  $('chattext').value = '';
}
$('chatbtn')?.addEventListener('click', () => {
  basculer('chat', 'chatbtn');
  if (!$('chat').hidden && !chatOpened) { chatOpened = true; rfb?.sendTextChatOpen(); }
});
$('chatsend')?.addEventListener('click', chatSend);
$('chattext')?.addEventListener('keydown', e => { if (e.key === 'Enter') { e.preventDefault(); chatSend(); } });

// Transfert de fichiers (modèle courtier) : un ticket de transfert dédié est monté à chaque action,
// puis le fichier passe par le relais du portail vers la passerelle. Aucun octet n'est traité ici.
function ftMsg(text, bad) {
  const m = $('ftmsg');
  if (!m) return;
  m.textContent = text; // textContent : jamais d'injection HTML par un nom de fichier.
  m.classList.toggle('bad', !!bad);
}

async function ticketTransfert() {
  const body = new URLSearchParams();
  body.set('grant', document.querySelector('input[name=grant]').value);
  body.set('machine', document.querySelector('input[name=machine]').value);
  const reason = $('reason')?.value;
  if (reason) body.set('reason', reason);
  const code = $('ftcode')?.value;
  if (code) body.set('code', code);
  body.set('transfert', '1');
  const r = await fetch('/ticket', { method: 'POST', body });
  if (r.status === 401) { location.replace('/login'); throw new Error('Session expirée, reconnexion en cours…'); }
  const j = await r.json();
  if (!r.ok) throw new Error(j.error || 'Transfert refusé.');
  return j.ticket;
}

$('filesbtn')?.addEventListener('click', () => basculer('files', 'filesbtn'));

$('upsend')?.addEventListener('click', async () => {
  const f = $('upfile').files[0];
  if (!f) { ftMsg('Choisissez un fichier.', true); return; }
  $('upsend').disabled = true;
  try {
    ftMsg('Envoi en cours…');
    const t = await ticketTransfert();
    const r = await fetch(`/fichier/envoi?ticket=${encodeURIComponent(t)}&nom=${encodeURIComponent(f.name)}`, { method: 'POST', body: f });
    const txt = await r.text();
    if (!r.ok) throw new Error(txt || 'Envoi refusé.');
    let j = {};
    try { j = JSON.parse(txt); } catch { /* corps non JSON : on garde la taille locale */ }
    ftMsg(`Envoyé : ${f.name} (${j.taille ?? f.size} octets).`);
  } catch (e) {
    ftMsg(e.message || 'Envoi échoué.', true);
  } finally {
    $('upsend').disabled = false;
  }
});

$('dlget')?.addEventListener('click', async () => {
  const nom = $('dlname').value.trim();
  if (!nom) { ftMsg('Indiquez un nom de fichier.', true); return; }
  $('dlget').disabled = true;
  try {
    ftMsg('Récupération en cours…');
    const t = await ticketTransfert();
    const r = await fetch(`/fichier/reception?ticket=${encodeURIComponent(t)}&nom=${encodeURIComponent(nom)}`);
    if (!r.ok) throw new Error((await r.text()) || 'Récupération refusée.');
    const blob = await r.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = nom;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    ftMsg(`Récupéré : ${nom} (${blob.size} octets).`);
  } catch (e) {
    ftMsg(e.message || 'Récupération échouée.', true);
  } finally {
    $('dlget').disabled = false;
  }
});

// Le bouton reste inactif tant que ce script n'est pas chargé : sinon le motif partirait dans l'adresse.
start.querySelector('button').disabled = false;

// Sans motif ni TOTP à saisir, la connexion part directement, sans écran intermédiaire : on soumet
// le formulaire dès le chargement, par le même chemin que le bouton. La passerelle revérifie tout.
if (document.body.dataset.direct) $('form').requestSubmit();
