// Choix du facteur frais avant une action sensible, quand le compte peut présenter un code reçu par
// e-mail (facteur 'email', ou 'both' autorisé au sensible). Chargé sous la CSP script-src 'self' :
// aucun code ni gestionnaire en ligne. Pour le TOTP, rien à piloter (saisie directe). Pour l'e-mail,
// un bouton demande à la passerelle d'envoyer un code (/mfa/email/send-sensible) ; la personne le
// saisit ensuite dans le champ « code ». La validation reste faite côté passerelle.
(() => {
  'use strict';
  const sendWrap = document.querySelector('[data-frais-send-wrap]');
  if (!sendWrap) return;
  const sendBtn = document.getElementById('frais-send');
  const sent = document.getElementById('frais-sent');
  const err = document.getElementById('frais-err');
  const radios = document.querySelectorAll('input[name="facteur"]');

  function showErr(msg) { if (err) { err.textContent = msg; err.hidden = false; } }
  function clearErr() { if (err) { err.hidden = true; } }

  // Le bouton d'envoi n'apparaît que quand le facteur e-mail est choisi.
  function sync() {
    let email = true;
    radios.forEach((r) => { if (r.checked && r.value !== 'email') email = false; });
    sendWrap.hidden = !email;
  }
  radios.forEach((r) => r.addEventListener('change', sync));
  sync();

  if (!sendBtn) return;
  sendBtn.addEventListener('click', async () => {
    clearErr();
    sendBtn.disabled = true;
    try {
      const r = await fetch('/mfa/email/send-sensible', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: '{}',
      });
      if (r.status === 401) { location.replace('/login'); return; } // session expirée : retour à la connexion (chemin fixe)
      let data = {};
      try { data = await r.json(); } catch (e) { /* réponse non JSON */ }
      if (!r.ok) throw new Error(data.error || 'Envoi du code impossible.');
      if (sent) sent.hidden = false;
    } catch (e) {
      showErr(e.message);
    } finally {
      sendBtn.disabled = false;
    }
  });
})();
