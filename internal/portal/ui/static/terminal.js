// Terminal SSH dans le navigateur. xterm.js (chargé avant, en script classique) expose la classe
// globale Terminal ; addon-fit expose FitAddon. Le websocket /ws/ssh transporte des octets bruts
// dans les deux sens : frappes -> cible (encodées UTF-8), sortie de la cible -> xterm.
//
// Rien de la sortie n'est inséré en HTML : term.write reçoit les octets tels quels. Aucune donnée
// de la cible ne peut donc injecter de code dans la page.

const $ = id => document.getElementById(id);
const screen = $('screen'), start = $('start'), status = $('status');
let ws = null, term = null, byUser = false;

function finish(text) {
  if ($('tools')) $('tools').hidden = true;
  start.hidden = false;
  start.querySelector('button').disabled = false;
  const msg = $('msg');
  msg.textContent = text;
  msg.hidden = false;
  // Vert (fin normale) : fermeture volontaire, par le poste, ou fin d'un enregistrement rejoué.
  msg.classList.toggle('bad', !/utilisateur|poste|terminée|fin de l/.test(text));
  status.textContent = 'Session terminée';
  explorateur?.oublie();
  if (term) { term.dispose(); term = null; }
  ws = null;
  if (byUser) {
    // Déconnexion volontaire : fermer l'onglet (ouvert par un lien target="_blank").
    // Repli propre vers « Mes accès » si le navigateur refuse de fermer par script.
    window.close();
    setTimeout(() => location.replace('/access'), 200);
  }
}

function connect(ticket) {
  term = new Terminal({
    cursorBlink: true,
    fontSize: 14,
    fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Consolas, monospace',
    scrollback: 5000,
    theme: { background: '#0d1f26', foreground: '#e6edf0' },
  });
  const fit = new FitAddon.FitAddon();
  term.loadAddon(fit);
  screen.replaceChildren();
  start.hidden = true;
  screen.hidden = false;
  term.open(screen);
  // Ajuster une fois à la fenêtre pour fixer la taille initiale (cols/lignes) transmise à la cible.
  // Le redimensionnement en cours de session n'est pas encore géré (voir la passerelle).
  try { fit.fit(); } catch { /* taille par défaut si la mesure échoue */ }
  status.textContent = 'Connexion, un accord peut être demandé';
  const q = `ticket=${encodeURIComponent(ticket)}&cols=${term.cols}&rows=${term.rows}`;
  const sock = new WebSocket(`wss://${location.host}/ws/ssh?${q}`);
  sock.binaryType = 'arraybuffer';
  const enc = new TextEncoder();
  let opened = false;
  sock.addEventListener('open', () => {
    opened = true;
    if ($('tools')) $('tools').hidden = false;
    status.textContent = 'Connecté';
    term.focus();
  });
  sock.addEventListener('message', e => { if (term) term.write(new Uint8Array(e.data)); });
  sock.addEventListener('close', e => finish(e.reason || (opened ? 'La connexion a été coupée.' : 'La connexion a échoué.')));
  term.onData(d => { if (sock.readyState === WebSocket.OPEN) sock.send(enc.encode(d)); });
  ws = sock;
}

// replay rejoue un enregistrement SSH dans le terminal, en lecture seule : le websocket /ws/replay
// ne porte que la sortie d'origine (octets bruts écrits dans xterm), rien ne part vers une cible.
function replay(id, speed) {
  term = new Terminal({
    fontSize: 14,
    fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Consolas, monospace',
    scrollback: 10000,
    disableStdin: true,
    theme: { background: '#0d1f26', foreground: '#e6edf0' },
  });
  const fit = new FitAddon.FitAddon();
  term.loadAddon(fit);
  screen.replaceChildren();
  start.hidden = true;
  screen.hidden = false;
  term.open(screen);
  try { fit.fit(); } catch { /* taille par défaut si la mesure échoue */ }
  status.textContent = 'Lecture en cours';
  const sock = new WebSocket(`wss://${location.host}/ws/replay?id=${encodeURIComponent(id)}&speed=${encodeURIComponent(speed)}`);
  sock.binaryType = 'arraybuffer';
  let opened = false;
  sock.addEventListener('open', () => { opened = true; if ($('tools')) $('tools').hidden = false; });
  sock.addEventListener('message', e => { if (term) term.write(new Uint8Array(e.data)); });
  sock.addEventListener('close', e => finish(e.reason || (opened ? 'Lecture interrompue.' : 'Lecture impossible.')));
  ws = sock;
}

$('form').addEventListener('submit', async e => {
  e.preventDefault();
  const button = start.querySelector('button');
  button.disabled = true;
  $('msg').hidden = true;
  if (document.body.dataset.replay) {
    replay(document.body.dataset.replay, $('speed').value);
    return;
  }
  try {
    const r = await fetch('/ticket', { method: 'POST', body: new URLSearchParams(new FormData(e.target)) });
    if (r.status === 401) { location.replace('/login'); return; } // session expirée : retour à la connexion (chemin fixe)
    const j = await r.json();
    if (!r.ok) throw new Error(j.error);
    connect(j.ticket);
  } catch (err) {
    $('msg').textContent = err.message || 'La connexion a échoué.';
    $('msg').classList.add('bad');
    $('msg').hidden = false;
    button.disabled = false;
  }
});

// Transfert de fichiers : l'explorateur n'est dans la page que si l'autorisation donne un droit.
const explorateur = $('files') ? await import('./fichiers.js') : null;
function panneau(ouvrir) {
  $('files').hidden = !ouvrir;
  $('filesbtn').setAttribute('aria-expanded', String(ouvrir));
  if (ouvrir) { explorateur.affiche(); $('files').querySelector('button').focus(); } else term?.focus();
}
$('filesbtn')?.addEventListener('click', () => panneau($('files').hidden));
document.querySelector('[data-ferme=files]')?.addEventListener('click', () => panneau(false));

$('full').addEventListener('click', () => document.fullscreenElement ? document.exitFullscreen() : document.documentElement.requestFullscreen());
$('end')?.addEventListener('click', () => { byUser = true; if (ws) ws.close(); else finish("Session terminée par l'utilisateur."); });

// Le bouton reste inactif tant que ce script n'est pas chargé : sinon le motif partirait dans l'adresse.
start.querySelector('button').disabled = false;

// Sans motif ni TOTP à saisir, le terminal s'ouvre directement, sans écran intermédiaire : on soumet
// le formulaire dès le chargement, par le même chemin que le bouton. La passerelle revérifie tout.
if (document.body.dataset.direct) $('form').requestSubmit();
