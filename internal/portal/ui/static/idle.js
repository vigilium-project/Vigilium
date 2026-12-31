// Déconnexion du portail après 10 minutes d'inactivité, avec un avertissement.
// Une session VNC/SSH active garde la session du portail vivante côté serveur
// (la passerelle la « touche ») ; /session le confirme et on ne déconnecte pas.
(() => {
  'use strict';
  const WARN = 9 * 60 * 1000;
  const MAX = 10 * 60 * 1000;
  const KEEPALIVE = 60 * 1000; // n'avertir le serveur qu'une fois par minute au plus
  let lastTouch = Date.now();
  let sending = false;
  let banner;

  function makeBanner() {
    const b = document.createElement('div');
    b.className = 'flash bad';
    b.setAttribute('role', 'alert');
    b.hidden = true;
    const span = document.createElement('span');
    span.textContent = 'Vous allez être déconnecté dans une minute pour inactivité. ';
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'btn s sm';
    btn.textContent = 'Rester connecté';
    btn.addEventListener('click', () => keepalive(true));
    b.append(span, btn);
    (document.querySelector('main') || document.body).prepend(b);
    return b;
  }

  async function keepalive(force) {
    if (sending) return;
    if (!force && Date.now() - lastTouch < KEEPALIVE) return;
    sending = true;
    try {
      const r = await fetch('/keepalive', { method: 'POST', cache: 'no-store' });
      const d = await r.json();
      if (d && d.vivante) {
        lastTouch = Date.now();
        hide();
      } else {
        location.replace('/login');
      }
    } catch (e) {
      // réseau momentanément indisponible : on ne déconnecte pas sur une erreur passagère
    } finally {
      sending = false;
    }
  }

  function hide() {
    if (banner && !banner.hidden) banner.hidden = true;
  }

  async function tick() {
    const idle = Date.now() - lastTouch;
    if (idle >= MAX) {
      try {
        const r = await fetch('/session', { cache: 'no-store' });
        const d = await r.json();
        if (d && d.vivante) { lastTouch = Date.now(); hide(); return; }
      } catch (e) {
        return; // erreur réseau : on retentera au prochain contrôle
      }
      location.replace('/login');
    } else if (idle >= WARN) {
      if (banner) banner.hidden = false;
    } else {
      hide();
    }
  }

  window.addEventListener('DOMContentLoaded', () => {
    banner = makeBanner();
    // L'actualisation du tableau de bord (tableau.js) change la page toute seule : le défilement et le
    // survol qu'elle provoque ne viennent de personne et ne doivent pas prolonger la session.
    let ignorer = 0;
    document.addEventListener('vigilium:actualise', () => { ignorer = Date.now() + 500; });
    const onActivity = e => {
      if ((e.type === 'scroll' || e.type === 'mousemove') && Date.now() < ignorer) return;
      keepalive(false);
    };
    for (const ev of ['mousemove', 'mousedown', 'keydown', 'scroll', 'touchstart', 'click']) {
      document.addEventListener(ev, onActivity, { passive: true });
    }
    setInterval(tick, 15 * 1000);
  });
})();
