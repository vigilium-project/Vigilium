#!/usr/bin/env python3
"""Rejoue les guides d'installation et de mise à jour, en collant leurs blocs dans un terminal root.

    python3 test/procedure.py preparer DOSSIER         construit et signe deux versions d'essai (Go requis)
    sudo python3 test/procedure.py jouer DOSSIER       installe, met à jour, revient en arrière, désinstalle

« jouer » modifie tout le système : seulement sur une machine jetable, avec VIGILIUM_MACHINE_JETABLE=oui.

Les blocs sont lus dans les guides et collés tels quels. Une seule ligne change : la clé publique (CLE=), car la
vraie clé privée n'est pas ici. github.com est joué par un petit serveur local, dans son propre espace réseau.
"""

import http.server
import os
import pathlib
import pty
import re
import select
import shutil
import ssl
import subprocess
import sys
import time

DEPOT = pathlib.Path(__file__).resolve().parent.parent
INSTALLATION = DEPOT / "INSTALLATION.md"
MISE_A_JOUR = DEPOT / "docs/procedures/upgrade.md"
SAUVEGARDE = DEPOT / "docs/procedures/backup.md"
V1, V2 = "v9.9.0", "v9.9.1"
ESPACE, ICI, GITHUB = "vigi-github", "198.51.100.1", "198.51.100.2"
CHEMIN = "/vigilium-project/Vigilium"


def cmd(*args, **options):
    return subprocess.run(args, check=True, text=True, **options)


def sortie(*args):
    return subprocess.run(args, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT).stdout


# ------------------------------------------------------------------------------------------ préparation


def preparer(dossier):
    dossier.mkdir(parents=True, exist_ok=True)
    for cle in ("cle", "intrus"):
        cmd("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", cle, "-f", str(dossier / cle))
    for version in (V1, V2):
        d = dossier / version
        cmd("bash", str(DEPOT / "outils/construire-archive.sh"), "--essai", version, str(d))
        signer(dossier / "cle", d)
    faux = dossier / "faux"
    shutil.copytree(dossier / V1, faux)
    (faux / "SHA256SUMS.sig").unlink()
    signer(dossier / "intrus", faux)
    cmd("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "3",
        "-subj", "/CN=github.com", "-addext", "subjectAltName=DNS:github.com",
        "-keyout", str(dossier / "tls.key"), "-out", str(dossier / "tls.crt"), stderr=subprocess.DEVNULL)


def signer(cle, dossier):
    cmd("ssh-keygen", "-q", "-Y", "sign", "-f", str(cle), "-n", "vigilium-release", str(dossier / "SHA256SUMS"))


# --------------------------------------------------------------------------------------------- faux GitHub


def servir(dossier):
    """Lancé dans son espace réseau : la dernière version est celle que nomme le fichier « derniere »."""

    class GitHub(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            nom, _, source = (dossier / "derniere").read_text().strip().partition(" ")
            fichier = None
            if self.path == f"{CHEMIN}/releases/latest":
                self.send_response(302)
                self.send_header("Location", f"https://github.com{CHEMIN}/releases/tag/{nom}")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            m = re.fullmatch(re.escape(CHEMIN) + r"/releases/download/(v[0-9.]+)/([A-Za-z0-9._-]+)", self.path)
            if m and m[1] == nom:
                fichier = dossier / (source or nom) / m[2]
            elif self.path not in (CHEMIN, f"{CHEMIN}/releases/tag/{nom}"):
                self.send_error(404)
                return
            corps = fichier.read_bytes() if fichier else b"page"
            self.send_response(200)
            self.send_header("Content-Length", str(len(corps)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(corps)

        do_HEAD = do_GET

        def log_message(self, *_):
            pass

    serveur = http.server.ThreadingHTTPServer((GITHUB, 443), GitHub)
    contexte = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    contexte.minimum_version = ssl.TLSVersion.TLSv1_2
    contexte.load_cert_chain(dossier / "tls.crt", dossier / "tls.key")
    serveur.socket = contexte.wrap_socket(serveur.socket, server_side=True)
    serveur.serve_forever()


def ouvrir_github(dossier):
    for c in (f"ip netns add {ESPACE}",
              f"ip link add vigi0 type veth peer name vigi1 netns {ESPACE}",
              f"ip addr add {ICI}/30 dev vigi0", "ip link set vigi0 up",
              f"ip -n {ESPACE} addr add {GITHUB}/30 dev vigi1", f"ip -n {ESPACE} link set vigi1 up"):
        cmd(*c.split())
    with open("/etc/hosts", "a", encoding="utf-8") as f:
        f.write(f"{GITHUB} github.com\n")
    shutil.copy(dossier / "tls.crt", "/usr/local/share/ca-certificates/vigilium-essai.crt")
    cmd("update-ca-certificates", stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return subprocess.Popen(["ip", "netns", "exec", ESPACE, sys.executable, __file__, "servir", str(dossier)])


# ------------------------------------------------------------------------------------------ blocs et terminal


def bloc(guide, titre, n=1):
    """Le n-ième bloc de commandes sous un titre."""
    trouves, dedans, lignes = [], False, None
    for ligne in guide.read_text(encoding="utf-8").splitlines():
        if lignes is not None:
            if ligne.startswith("```"):
                trouves.append("\n".join(lignes))
                lignes = None
            else:
                lignes.append(ligne)
        elif re.match("#+ ", ligne):
            dedans = ligne.lstrip("# ") == titre
        elif dedans and ligne == "```bash":
            lignes = []
    if len(trouves) < n:
        raise SystemExit(f"ÉCHEC  {guide.name} : pas de bloc {n} sous « {titre} »")
    return trouves[n - 1]


def coller(texte, reponses=(), delai=600):
    """Colle le texte dans un bash interactif, répond aux questions, et rend tout ce qui s'est affiché."""
    invite = "vigilium-essai-invite# "
    pid, tty = pty.fork()
    if pid == 0:
        env = {k: v for k, v in os.environ.items() if "proxy" not in k.lower()}
        env.update(PS1=invite, PS2="", TERM="dumb", HOME="/root", LC_ALL="C.UTF-8")
        os.chdir("/root")
        os.execvpe("bash", ["bash", "--norc", "--noprofile", "-i"], env)
    vu, lu, colle, fin = "", 0, False, time.time() + delai
    try:
        while True:
            if time.time() > fin:
                raise SystemExit("ÉCHEC  délai dépassé. Affiché :\n" + vu)
            if select.select([tty], [], [], 1)[0]:
                recu = os.read(tty, 65536).decode("utf-8", "replace")
                vu += recu
                sys.stdout.write(recu)
                sys.stdout.flush()
                continue
            reste = vu[lu:]
            if not colle:
                if reste.endswith(invite):
                    lu, colle = len(vu), True
                    # Par morceaux : un terminal ne garde que 4 Kio d'avance.
                    for ligne in texte.splitlines(keepends=True):
                        os.write(tty, ligne.encode())
                        time.sleep(0.01)
                    os.write(tty, b"\n")
                continue
            for motif, reponse in reponses:
                if re.search(motif + r"[^\n]* : $", reste):
                    lu = len(vu)
                    os.write(tty, reponse.encode() + b"\n")
                    break
            else:
                if reste.endswith(invite):
                    return vu
    finally:
        os.close(tty)
        os.waitpid(pid, 0)


# ------------------------------------------------------------------------------------------------- essais

faits = 0


def verifie(quoi, vrai, detail=""):
    global faits
    if not vrai:
        raise SystemExit(f"\nÉCHEC  {quoi}\n{detail}")
    faits += 1
    print(f"\nok     {quoi}", flush=True)


def affiche(vu, texte):
    """Vrai si une ligne du résultat commence par ce texte : le bloc collé, lui aussi affiché, ne compte pas."""
    return any(ligne.startswith(texte) for ligne in vu.replace("\r", "").split("\n"))


def laisser_passer():
    """La machine d'essai garde son propre accès au réseau (compte qui a lancé sudo), malgré l'ancien pare-feu."""
    if os.environ.get("SUDO_UID"):
        subprocess.run(["nft", "insert", "rule", "inet", "bastion", "sortie", "meta", "skuid",
                        os.environ["SUDO_UID"], "accept"], check=False)


def version():
    return sortie("/opt/bastion/bastion", "version").strip()


def portail_repond(nom="bastion.exemple.lan", *options):
    """Le certificat auto-signé est jugé, lui aussi : il doit valoir pour ce nom."""
    r = subprocess.run(["curl", *(options or ["-f"]), "-sS", "--cacert", "/etc/bastion/tls/cert.pem", "--noproxy", "*",
                        "--resolve", f"{nom}:443:127.0.0.1", f"https://{nom}/login", "-o", "/dev/null"], check=False)
    return r.returncode == 0


def jouer(dossier):
    if os.geteuid() != 0 or os.environ.get("VIGILIUM_MACHINE_JETABLE") != "oui":
        raise SystemExit("à lancer en root, sur une machine jetable, avec VIGILIUM_MACHINE_JETABLE=oui")
    publiee = dossier / "derniere"
    telecharger, n = re.subn(r"ssh-ed25519 [A-Za-z0-9+/=]+", " ".join((dossier / "cle.pub").read_text().split()[:2]),
                             bloc(INSTALLATION, "1. Télécharger et contrôler"))
    verifie("une seule ligne du guide est changée : la clé d'essai", n == 1)
    installer = bloc(INSTALLATION, "2. Installer")
    derniere = bloc(MISE_A_JOUR, "En bref")

    publiee.write_text(V1)
    github = ouvrir_github(dossier)
    try:
        time.sleep(1)
        publiee.write_text(f"{V1} faux")
        vu = coller(telecharger)
        verifie("version signée par un inconnu : refusée", affiche(vu, "ARRÊT : SIGNATURE REFUSÉE") and not affiche(vu, "RÉUSSI"))
        verifie("version refusée : rien d'extrait", not os.path.exists("/root/vigilium/derniere"))

        publiee.write_text(V1)
        vu = coller(telecharger)
        verifie("étape 1 : version authentique", affiche(vu, f"RÉUSSI : Vigilium {V1} est authentique"), vu)

        # Un pare-feu déjà en place doit rester tel quel : l'installation n'en pose et n'en change aucun.
        cmd("nft", "add table inet essai; add chain inet essai entree { type filter hook input priority 0; policy accept; }")
        # -s : sans les compteurs de paquets, qui avancent seuls dès que la machine d'essai en a.
        regles = sortie("nft", "-s", "list", "ruleset")
        dns, ntp = os.environ.get("VIGILIUM_ESSAI_DNS", ""), os.environ.get("VIGILIUM_ESSAI_NTP", "")
        questions = [("Taper OUI pour continuer", "OUI"), ("Nom du bastion", "bastion.exemple.lan"),
                     ("Adresse du serveur DNS interne", dns), ("Domaine interne", ""),
                     ("Nom ou adresse du serveur de temps", ntp), ("Pays", "France"), ("Identifiant", "")]
        vu = coller(installer, questions)
        verifie("étape 2 : installé", "VIGILIUM EST INSTALLÉ" in vu, vu)
        verifie("étape 2 : mot de passe provisoire donné", re.search(r"provisoire [^\s]{12,}", vu), vu)
        verifie("le portail répond", portail_repond())
        verifie("certificat valable pour les consoles et pour chaque équipement",
                portail_repond("console.bastion.exemple.lan", "-S") and portail_repond("c7.console.bastion.exemple.lan", "-S"))
        apres = sortie("nft", "-s", "list", "ruleset")
        verifie("aucune règle de pare-feu posée ni changée", apres == regles, f"AVANT\n{regles}\nAPRÈS\n{apres}")
        verifie("absence de filtrage : dite, avec les ports", "N'EST PAS FILTRÉ" in vu and "TCP 443 depuis les utilisateurs" in vu, vu)
        verifie("enregistrements DNS : donnés", "*.console.bastion.exemple.lan" in vu, vu)
        verifie("plage des équipements : à régler dans le portail", "page « Paramètres »" in vu and
                "BASTION_RESEAUX" not in sortie("systemctl", "show", "-p", "Environment", "bastion-gateway"), vu)
        verifie("fuseau du pays", sortie("timedatectl", "show", "-p", "Timezone", "--value").strip() == "Europe/Paris")
        if dns:
            verifie("DNS interne : réglé pour le domaine", f"Serveur DNS interne : {dns}, pour le domaine exemple.lan" in vu, vu)
        if ntp:
            verifie("serveur de temps interne : réglé", f"réglé sur {ntp}" in vu, vu)
        for f, droits in (("/etc/bastion", "700"), ("/etc/bastion/vault-key", "400"), ("/etc/bastion/tls/key.pem", "400")):
            verifie(f"{f} réservé à root", sortie("stat", "-c", "%a %U", f).strip() == f"{droits} root")

        cle = pathlib.Path("/etc/bastion/vault-key").read_text()
        verifie("relancer l'installation : refusé, sans rien changer",
                "déjà installé" in coller(installer) and pathlib.Path("/etc/bastion/vault-key").read_text() == cle)
        verifie("étape 4 : clé du coffre affichée", cle.strip() in coller(bloc(INSTALLATION, "4. Mettre la clé du coffre à l'abri")))
        vu = coller(bloc(INSTALLATION, "5. Vérifier"))
        verifie("étape 5 : journal intact et version", "journal intact" in vu and V1 in vu, vu)
        vu = coller(bloc(SAUVEGARDE, "Chaque nuit"))
        verifie("étape 6 : sauvegarde faite", affiche(vu, "RÉUSSI : sauvegarde faite"), vu)

        vu = coller(derniere)
        verifie("rien de nouveau : dit", f"Vigilium est à jour : {V1}" in vu, vu)

        # Un serveur d'avant l'installateur : pas de clé de signature, et l'ancien pare-feu, sans sortie vers GitHub.
        publiee.write_text(V2)
        os.unlink("/etc/bastion/signataires-autorises")
        ancien = (DEPOT / "deploy/bastion.nft").read_text().replace("192.168.1.0/24", "0.0.0.0/0")
        pathlib.Path("/etc/nftables.conf").write_text("flush ruleset\n" + ancien)
        cmd("nft", "-f", "/etc/nftables.conf")
        laisser_passer()
        verifie("serveur non préparé : refus clair", "recherche impossible" in coller(derniere))
        vu = coller(bloc(MISE_A_JOUR, "1. Préparer le serveur (une seule fois)"))
        verifie("section 1 : sortie ouverte", affiche(vu, "RÉUSSI : sortie ouverte."), vu)
        verifie("section 1 : version contrôlée", affiche(coller(telecharger), f"RÉUSSI : Vigilium {V2} est authentique"))
        vu = coller(bloc(MISE_A_JOUR, "1. Préparer le serveur (une seule fois)", 2))
        laisser_passer()
        verifie("section 1 : serveur prêt", affiche(vu, "RÉUSSI : serveur prêt"), vu)
        verifie("section 1 : sortie de root refermée", "skuid 0 " not in sortie("nft", "list", "ruleset"))

        vu = coller(bloc(MISE_A_JOUR, "2. Contrôler sans installer"))
        verifie("contrôle seul : rien n'est installé", "Contrôle seul" in vu and version() == V1, vu)
        vu = coller(derniere, [("pour continuer", V2)])
        verifie("mise à jour réussie", f"Mise à jour réussie : {V2}" in vu and version() == V2, vu)
        verifie("le portail répond après la mise à jour", portail_repond())
        verifie("clé du coffre inchangée", pathlib.Path("/etc/bastion/vault-key").read_text() == cle)
        time.sleep(1)
        vu = coller(bloc(MISE_A_JOUR, "5. Revenir en arrière"), [("pour continuer", "REVENIR")])
        verifie("retour arrière réussi", "Retour arrière réussi" in vu and version() == V1 and portail_repond(), vu)

        vu = coller(bloc(MISE_A_JOUR, "7. Mettre à jour depuis le portail (facultatif)"))
        verifie("mise à jour depuis le portail activée", affiche(vu, "RÉUSSI : la page") and portail_repond(), vu)
        coller(bloc(MISE_A_JOUR, "Suivre une installation demandée"))
        verifie("mise à jour depuis le portail retirée",
                "BASTION_MAJ_WEB" not in sortie("systemctl", "show", "-p", "Environment", "bastion-gateway") and portail_repond())

        empreinte = pathlib.Path("/etc/bastion/tls/cert.pem").read_text()
        vu = coller(bloc(INSTALLATION, "Nom du bastion"), [("Nom du bastion", "vigie.exemple.lan"), ("Taper OUI pour continuer", "OUI")])
        verifie("nouveau nom : le portail y répond", affiche(vu, "RÉUSSI : ouvrir https://vigie.exemple.lan") and
                portail_repond("vigie.exemple.lan"), vu)
        verifie("nouveau nom : ancien certificat gardé",
                any(f.read_text() == empreinte for f in pathlib.Path("/etc/bastion").glob("avant-nom-*/tls/cert.pem")))

        coller(bloc(INSTALLATION, "Désinstaller"))
        verifie("désinstallé : plus aucun service", "bastion-" not in sortie("systemctl", "list-units", "--plain", "--no-legend", "bastion-*"))
        verifie("désinstallé : données et secrets gardés", os.path.exists("/var/lib/bastion/bastion.db") and os.path.exists("/etc/bastion/vault-key"))
    finally:
        github.terminate()
        subprocess.run(["nft", "flush", "ruleset"], check=False)
    print(f"\n{faits} contrôles réussis")


if __name__ == "__main__":
    actions = {"preparer": preparer, "jouer": jouer, "servir": servir}
    if len(sys.argv) != 3 or sys.argv[1] not in actions:
        raise SystemExit(__doc__)
    actions[sys.argv[1]](pathlib.Path(sys.argv[2]).resolve())
