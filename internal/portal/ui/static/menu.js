// Menu latéral : le replier sur ses icônes (grand écran) ou l'ouvrir (petit écran).
// Le choix « replié » tient dans un cookie d'affichage : le serveur rend la page déjà repliée, sans
// saut à l'écran. Il ne porte aucun droit. Sans ce script, le menu reste simplement déplié.
(() => {
  'use strict';
  const app = document.querySelector('.app');
  const bouton = document.getElementById('replier');
  if (!app || !bouton) return;
  const etroit = matchMedia('(max-width: 820px)');
  const liens = app.querySelectorAll('nav a[href]');

  function decrire() {
    const ouvert = etroit.matches ? app.classList.contains('deplie') : !app.classList.contains('replie');
    bouton.setAttribute('aria-expanded', String(ouvert));
    bouton.setAttribute('aria-label', ouvert ? 'Replier le menu' : 'Déplier le menu');
    bouton.title = bouton.getAttribute('aria-label');
    // Replié, seule l'icône se voit : le nom s'affiche au survol.
    for (const a of liens) {
      const nom = a.querySelector('.nom');
      if (nom) a.title = ouvert ? '' : nom.textContent;
    }
  }

  bouton.addEventListener('click', () => {
    if (etroit.matches) {
      app.classList.toggle('deplie');
    } else {
      const replie = app.classList.toggle('replie');
      document.cookie = `__Host-menu=${replie ? 'replie' : ''}; Path=/; Secure; SameSite=Strict; Max-Age=${replie ? 31536000 : 0}`;
    }
    decrire();
  });
  etroit.addEventListener('change', decrire);
  app.classList.add('pilote');
  bouton.hidden = false;
  decrire();

  // Le menu du profil se referme avec Échap ou un clic ailleurs.
  const profil = app.querySelector('details.profil');
  if (!profil) return;
  document.addEventListener('click', e => { if (!profil.contains(e.target)) profil.open = false; });
  profil.addEventListener('keydown', e => {
    if (e.key === 'Escape' && profil.open) { profil.open = false; profil.querySelector('summary').focus(); }
  });
})();
