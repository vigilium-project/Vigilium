// Affiche seulement les champs utiles au type de cible choisi (VNC, SSH ou Web), et l'avertissement
// HTTP quand le protocole « http » est choisi pour une cible Web. Sans ce script, tous les champs
// restent visibles et le formulaire fonctionne quand même : le serveur valide selon le type.
// CSP stricte : script externe, aucun gestionnaire en ligne (addEventListener uniquement).
(function () {
  "use strict";
  // Port par défaut selon le type de cible. Web : 443 en HTTPS, 80 en HTTP.
  var PORTS = { vnc: 5900, ssh: 22 };
  function portDefaut(kind, scheme) {
    if (kind === "web") return scheme === "http" ? 80 : 443;
    return PORTS[kind] || "";
  }
  // Remplit le port avec le défaut du type. forcer=true : au changement de type/protocole, on
  // remplace même un port déjà présent (l'utilisateur vient de choisir un autre type). forcer=false :
  // seulement si le port est vide ou invalide (création), pour ne pas écraser le port d'une cible
  // existante à l'ouverture de sa fiche.
  function majPort(form, forcer) {
    var p = form.querySelector('input[name="port"]');
    if (!p) return;
    var sel = form.querySelector("select[data-kind]");
    var sc = form.querySelector("select[data-scheme]");
    var d = portDefaut(sel ? sel.value : "", sc ? sc.value : "");
    if (d === "") return;
    var v = parseInt(p.value, 10);
    if (forcer || !v || v < 1) p.value = d;
  }
  function appliquer(form) {
    var sel = form.querySelector("select[data-kind]");
    if (!sel) return;
    var kind = sel.value;
    form.querySelectorAll("[data-when]").forEach(function (el) {
      // data-when peut lister plusieurs types séparés par une virgule (ex. "vnc,ssh").
      el.hidden = el.getAttribute("data-when").split(",").indexOf(kind) < 0;
    });
    var sc = form.querySelector("select[data-scheme]");
    var note = form.querySelector("[data-http]");
    if (note) note.hidden = !(kind === "web" && sc && sc.value === "http");
  }
  document.querySelectorAll("select[data-kind]").forEach(function (sel) {
    var form = sel.closest("form");
    if (!form) return;
    appliquer(form);
    majPort(form, false);
    sel.addEventListener("change", function () { appliquer(form); majPort(form, true); });
    var sc = form.querySelector("select[data-scheme]");
    if (sc) sc.addEventListener("change", function () { appliquer(form); majPort(form, true); });
  });
})();
