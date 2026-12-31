#!/usr/bin/env python3
"""SBOM CycloneDX d'une version : python3 -I outils/sbom.py VERSION SORTIE < `go version -m` du binaire.

Lancé par construire-archive.sh, depuis la racine du dépôt. Sans date ni numéro de série : la même
entrée donne le même fichier.

Les fichiers web copiés dans le dépôt ne portent pas tous leur version : elle est écrite ici, avec leur
empreinte. Remplacer un de ces fichiers sans revoir sa version fait échouer la construction.
"""
import hashlib
import json
import re
import sys

UI = "internal/portal/ui/static/"

# Nom, version, licence, identifiant du paquet, fichiers et empreintes SHA-256. Ces fichiers sont ceux
# des paquets npm nommés (pour xterm, à la ligne « sourceMappingURL » près, retirée).
FIGES = [
    ("@xterm/xterm", "5.5.0", "MIT", "pkg:npm/%40xterm/xterm@5.5.0", {
        "xterm/xterm.js":
            "7a88e46a58847d3f17109e3d48cc8aa056a01997d00ceb76035f63370712d858",
        "xterm/xterm.css":
            "ba8e6985669488981ccf40c0cefe3aba80722cb6c92de7ad628b0bd717faf2b6",
    }),
    ("@xterm/addon-fit", "0.10.0", "MIT", "pkg:npm/%40xterm/addon-fit@0.10.0", {
        "xterm/addon-fit.js":
            "3e9ae6f6965ee1269d5574b905cf1bf559c2f44c784255b0034a71387e7719c9",
    }),
    ("@fontsource/ibm-plex-mono", "5.3.2", "OFL-1.1", "pkg:npm/%40fontsource/ibm-plex-mono@5.3.2", {
        "fonts/ibm-plex-mono-latin-400-normal.woff2":
            "7ced53420784c93cecccb7c27237594f0e41e5a7990581565f0aef8eda9e9d2f",
    }),
    ("@fontsource/ibm-plex-sans", "5.3.1", "OFL-1.1", "pkg:npm/%40fontsource/ibm-plex-sans@5.3.1", {
        "fonts/ibm-plex-sans-latin-400-normal.woff2":
            "3b646991d30055a93a4ecc499713d4347953a74a947ecab435ab72070cbdab0e",
        "fonts/ibm-plex-sans-latin-500-normal.woff2":
            "0717336fb31fcdcde4b8deb3675bb4a0f7f6d484864afcd6751ac29975962203",
        "fonts/ibm-plex-sans-latin-600-normal.woff2":
            "8960851d691c054ed38e259bdcf1a6190d157b4203ed5bb32c632a863fb8ec2f",
    }),
]


def lue(fichier, motif):
    with open(UI + fichier, encoding="utf-8") as f:
        trouve = re.search(motif, f.read())
    if not trouve:
        sys.exit(f"SBOM : version introuvable dans {UI + fichier}")
    return trouve.group(1)


def composant(nom, version, purl, licence=None, type_="library"):
    c = {"type": type_, "bom-ref": purl, "name": nom, "version": version, "purl": purl}
    if licence:
        c["licenses"] = [{"license": {"id": licence}}]
    return c


def main():
    version, sortie = sys.argv[1], sys.argv[2]
    lignes = sys.stdin.read().splitlines()
    go = lignes[0].rsplit(" ", 1)[1].removeprefix("go")
    composants = [composant("stdlib", go, f"pkg:golang/stdlib@{go}", "BSD-3-Clause")]
    for ligne in lignes[1:]:
        champs = ligne.split("\t")[1:]
        if champs[0] == "=>":
            sys.exit("SBOM : module remplacé (replace) non géré")
        if champs[0] == "dep":
            c = composant(champs[1], champs[2], f"pkg:golang/{champs[1]}@{champs[2]}")
            if len(champs) > 3 and champs[3]:
                c["properties"] = [{"name": "go:sum", "value": champs[3]}]
            composants.append(c)

    novnc = lue("novnc/MODIFICATIONS.txt", r"noVNC ([0-9.]+[0-9])")
    composants.append(composant("@novnc/novnc", novnc, f"pkg:npm/%40novnc/novnc@{novnc}", "MPL-2.0"))
    pako = lue("novnc/vendor/pako/README.md", r"pako version ([0-9.]+[0-9])")
    composants.append(composant("pako", pako, f"pkg:npm/pako@{pako}", "MIT"))
    for nom, v, licence, purl, fichiers in FIGES:
        for fichier, attendue in fichiers.items():
            with open(UI + fichier, "rb") as f:
                if hashlib.sha256(f.read()).hexdigest() != attendue:
                    sys.exit(f"SBOM : {UI + fichier} a changé ; mettre à jour {nom} dans outils/sbom.py")
        composants.append(composant(nom, v, purl, licence))

    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {"component": composant("vigilium", version, f"pkg:golang/bastion@{version}", "AGPL-3.0-only", "application")},
        "components": sorted(composants, key=lambda c: c["bom-ref"]),
    }
    with open(sortie, "w", encoding="utf-8", newline="\n") as f:
        json.dump(bom, f, indent=2, sort_keys=True)
        f.write("\n")


main()
