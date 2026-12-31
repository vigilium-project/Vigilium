// Fond de la page de connexion : « Remettre le fond par défaut » n'a pas besoin d'image. Sans ce
// script, le navigateur en réclamerait une ; le motif et le code restent exigés dans les deux cas.
(() => {
  'use strict';
  const bouton = document.querySelector('[data-sans-image]');
  const image = document.getElementById('ffich');
  if (!bouton || !image) return;
  bouton.addEventListener('click', () => { image.required = false; });
  image.addEventListener('change', () => { image.required = true; });
})();
