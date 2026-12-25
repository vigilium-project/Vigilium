// Pilote les cérémonies WebAuthn (FIDO2) du bastion : connexion par clé à l'étape MFA (bouton
// #wa-mfa) et enrôlement depuis la page profil (bouton #wa-add). Chargé sous la CSP
// script-src 'self' : aucun code ni gestionnaire en ligne. Les points /begin et /finish répondent
// en JSON ; après une connexion réussie, /finish renvoie la page à atteindre.
(() => {
  'use strict';

  // Conversions base64url <-> ArrayBuffer : go-webauthn encode défis et identifiants en base64url.
  function b64urlToBuf(s) {
    s = s.replace(/-/g, '+').replace(/_/g, '/');
    const pad = s.length % 4 ? '='.repeat(4 - (s.length % 4)) : '';
    const bin = atob(s + pad);
    const b = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) b[i] = bin.charCodeAt(i);
    return b.buffer;
  }
  function bufToB64url(buf) {
    const b = new Uint8Array(buf);
    let s = '';
    for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
    return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  function showErr(msg) {
    const e = document.getElementById('wa-err');
    if (e) { e.textContent = msg; e.hidden = false; }
  }

  async function post(url, body) {
    const opt = { method: 'POST', headers: {} };
    if (body !== undefined) {
      opt.headers['Content-Type'] = 'application/json';
      opt.body = JSON.stringify(body);
    }
    const r = await fetch(url, opt);
    let data = {};
    try { data = await r.json(); } catch (e) { /* réponse non JSON */ }
    if (!r.ok) throw new Error(data.error || 'Échec de la clé de sécurité.');
    return data;
  }

  // Connexion : assertion WebAuthn (navigator.credentials.get).
  async function connexion() {
    const opts = (await post('/mfa/webauthn/begin')).publicKey;
    opts.challenge = b64urlToBuf(opts.challenge);
    if (opts.allowCredentials) opts.allowCredentials.forEach((c) => { c.id = b64urlToBuf(c.id); });
    const cred = await navigator.credentials.get({ publicKey: opts });
    const data = await post('/mfa/webauthn/finish', {
      id: cred.id,
      rawId: bufToB64url(cred.rawId),
      type: cred.type,
      response: {
        authenticatorData: bufToB64url(cred.response.authenticatorData),
        clientDataJSON: bufToB64url(cred.response.clientDataJSON),
        signature: bufToB64url(cred.response.signature),
        userHandle: cred.response.userHandle ? bufToB64url(cred.response.userHandle) : null,
      },
    });
    window.location = data.redirect || '/';
  }

  // Enrôlement : attestation WebAuthn (navigator.credentials.create).
  async function enrolement(nom) {
    const opts = (await post('/profil/webauthn/begin')).publicKey;
    opts.challenge = b64urlToBuf(opts.challenge);
    opts.user.id = b64urlToBuf(opts.user.id);
    if (opts.excludeCredentials) opts.excludeCredentials.forEach((c) => { c.id = b64urlToBuf(c.id); });
    const cred = await navigator.credentials.create({ publicKey: opts });
    const url = '/profil/webauthn/finish' + (nom ? '?nom=' + encodeURIComponent(nom) : '');
    const data = await post(url, {
      id: cred.id,
      rawId: bufToB64url(cred.rawId),
      type: cred.type,
      response: {
        attestationObject: bufToB64url(cred.response.attestationObject),
        clientDataJSON: bufToB64url(cred.response.clientDataJSON),
      },
    });
    window.location = data.redirect || '/profil';
  }

  const mfa = document.getElementById('wa-mfa');
  if (mfa) {
    if (!window.PublicKeyCredential) {
      mfa.hidden = true;
    } else {
      mfa.hidden = false;
      mfa.addEventListener('click', () => {
        mfa.disabled = true;
        connexion().catch((e) => { showErr(e.message); mfa.disabled = false; });
      });
    }
  }

  const add = document.getElementById('wa-add');
  if (add) {
    if (!window.PublicKeyCredential) {
      showErr('Ce navigateur ne gère pas les clés de sécurité.');
      add.disabled = true;
    } else {
      add.addEventListener('click', () => {
        const nomEl = document.getElementById('wa-nom');
        const nom = nomEl ? nomEl.value.trim() : '';
        add.disabled = true;
        enrolement(nom).catch((e) => { showErr(e.message); add.disabled = false; });
      });
    }
  }

  // Confirmation avant un retrait de clé (gestionnaire posé ici, pas en ligne : CSP stricte).
  document.querySelectorAll('form[data-confirm]').forEach((f) => {
    f.addEventListener('submit', (e) => {
      if (!window.confirm(f.getAttribute('data-confirm'))) e.preventDefault();
    });
  });
})();
