// Choix du facteur frais avant une action sensible, quand le compte peut présenter un code reçu par
// e-mail (facteur 'email', ou 'both' autorisé au sensible). Chargé sous la CSP script-src 'self' :
// aucun code ni gestionnaire en ligne. Pour le TOTP, rien à piloter (saisie directe). Pour l'e-mail,
// un bouton demande à la passerelle d'envoyer un code (/mfa/email/send-sensible) ; la personne le
// saisit ensuite dans le champ « code ». La validation reste faite côté passerelle.
// Une page peut porter plusieurs formulaires sensibles : chaque bloc [data-frais] est piloté à part.
(() => {
  'use strict';
  document.querySelectorAll('[data-frais]:not([data-frais-pret])').forEach((bloc) => {
    bloc.dataset.fraisPret = '1'; // le script est appelé une fois par bloc de la page
    const sendWrap = bloc.querySelector('[data-frais-send-wrap]');
    const sendBtn = bloc.querySelector('[data-frais-send]');
    const sent = bloc.querySelector('[data-frais-sent]');
    const err = bloc.querySelector('[data-frais-err]');
    const radios = bloc.querySelectorAll('input[name="facteur"][type="radio"]');

    // Le bouton d'envoi n'apparaît que quand le facteur e-mail est choisi.
    function sync() {
      let email = true;
      radios.forEach((r) => { if (r.checked && r.value !== 'email') email = false; });
      sendWrap.hidden = !email;
    }
    radios.forEach((r) => r.addEventListener('change', sync));
    sync();

    sendBtn.addEventListener('click', async () => {
      err.hidden = true;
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
        sent.hidden = false;
      } catch (e) {
        err.textContent = e.message;
        err.hidden = false;
      } finally {
        sendBtn.disabled = false;
      }
    });
  });
})();
