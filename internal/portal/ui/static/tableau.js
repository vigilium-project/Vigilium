// Actualise le tableau de bord toutes les 30 secondes. La lecture ne prolonge pas la session : après dix
// minutes sans personne, elle répond 401 et la page revient à la connexion. Sans ce script, les valeurs
// restent celles du chargement, avec leur heure.
(() => {
  'use strict';
  const PERIODE = 30 * 1000;
  const ETATS = ['ok', 'warn', 'bad'];
  const app = document.querySelector('.app');
  const alerte = document.getElementById('perime');
  if (!app || !alerte) return;
  const datees = {};
  let derniere = Date.now(), minuteur = 0, encours = false;
  // L'heure affichée est toujours celle du serveur : l'horloge du poste peut être fausse.
  const heure = () => document.querySelector('[data-v="heure"]')?.textContent || '';
  const initiale = heure();

  const classer = (e, c) => {
    for (const x of [...e.classList]) if (ETATS.includes(x) || x.startsWith('p-')) e.classList.remove(x);
    if (/^[a-z-]+$/.test(c || '')) e.classList.add(c);
  };

  function remplirLigne(l, donnees) {
    for (const e of [l, ...l.querySelectorAll('[data-t],[data-c],[data-h]')]) {
      const { t, c, h } = e.dataset;
      if (t) e.textContent = donnees.t[t] || '';
      if (c) classer(e, donnees.c[c]);
      if (h) {
        const adresse = donnees.h[h] || '';
        e.hidden = !/^\/[a-z]/.test(adresse); // une page du portail, rien d'autre
        if (e.hidden) e.removeAttribute('href'); else e.setAttribute('href', adresse);
      }
    }
  }

  function remplirListe(nom, lignes) {
    const liste = document.querySelector(`[data-liste="${nom}"]`), modele = document.querySelector(`template[data-modele="${nom}"]`);
    if (!liste || !modele) return true;
    // Une ligne ne change pas sous le curseur de la souris ou du clavier : on cliquerait sur une autre session.
    if (liste.matches(':hover') || liste.contains(document.activeElement)) return false;
    while (liste.children.length > lignes.length) liste.lastElementChild.remove();
    while (liste.children.length < lignes.length) liste.append(modele.content.firstElementChild.cloneNode(true));
    lignes.forEach((d, i) => remplirLigne(liste.children[i], d));
    const vide = document.querySelector(`[data-vide="${nom}"]`);
    if (vide) vide.hidden = lignes.length > 0;
    return true;
  }

  function appliquer(d) {
    document.dispatchEvent(new Event('vigilium:actualise')); // idle.js : ce qui suit n'est pas une activité
    for (const [nom, lignes] of Object.entries(d.listes)) {
      if (remplirListe(nom, lignes)) datees[nom] = d.v.heure;
      else if (nom === 'activite') d.v['l.compte'] += `, lignes de ${datees[nom] || initiale}`;
    }
    for (const e of document.querySelectorAll('[data-v]')) if (e.dataset.v in d.v) e.textContent = d.v[e.dataset.v];
    for (const e of document.querySelectorAll('[data-c]')) if (!e.closest('[data-liste]') && e.dataset.c in d.c) classer(e, d.c[e.dataset.c]);
    for (const e of document.querySelectorAll('.nb')) e.hidden = !('a.n' in d.v) || d.v['a.n'] === '0';
  }

  function perime(oui) {
    app.classList.toggle('perime', oui);
    const texte = oui ? `Actualisation impossible : données de ${heure()}.` : '';
    if (alerte.textContent !== texte) alerte.textContent = texte; // lu une seule fois par un lecteur d'écran
    alerte.hidden = !oui;
  }

  async function actualiser() {
    if (encours || document.hidden) return;
    encours = true;
    try {
      const r = await fetch('/tableau/etat' + location.search, { cache: 'no-store', redirect: 'error', signal: AbortSignal.timeout(15000) });
      if (r.status === 401) { location.replace('/login'); return; }
      if (!r.ok) throw new Error(String(r.status));
      appliquer(await r.json());
      derniere = Date.now();
      perime(false);
    } catch (e) {
      perime(true);
    } finally {
      encours = false;
    }
  }

  // Onglet masqué : plus aucune demande. À son retour, les valeurs sont relues aussitôt si elles ont vieilli.
  function rythmer() {
    clearInterval(minuteur);
    if (document.hidden) return;
    if (Date.now() - derniere >= PERIODE) actualiser();
    minuteur = setInterval(actualiser, PERIODE);
  }
  document.addEventListener('visibilitychange', rythmer);
  rythmer();
})();
