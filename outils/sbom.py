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
    ("@fontsource/inter", "6.0.2", "OFL-1.1", "pkg:npm/%40fontsource/inter@6.0.2", {
        "fonts/inter-latin-400-normal.woff2":
            "96065785398c97f83cf8069603d8cf8ff16e07d84e0cc25858a8f4187c3969a1",
        "fonts/inter-latin-500-normal.woff2":
            "7cf76116ec98713cdf6e3b7e3c712abe1d294b05133da7002dc88a75a8f01865",
        "fonts/inter-latin-600-normal.woff2":
            "0b0d840f821fa16aafc28424001a07ceec54bf3ee0d28197ede3e3c092fa6809",
        "fonts/inter-latin-700-normal.woff2":
            "cb93c65d81cf7b6e65497772caad112d6ff9148e77e964e74b07c958bb040d98",
    }),
    ("lucide-static", "1.98.0", "ISC", "pkg:npm/lucide-static@1.98.0", {
        "icones/activity.svg":
            "74314e0dc25299cbc6257b415ef494a179cb18bfe5e0bca35db32dde1bc2cd7c",
        "icones/award.svg":
            "1480557ae79113d5a71decd09885a1364d8543406a46478bd56c4fb2150822e4",
        "icones/bell.svg":
            "88394153b6a5d1c2116a783d6058ac813032f514e164421a3b511c8d3ddfbef0",
        "icones/check.svg":
            "ae6a57dfbc8eee47f2a5d5bcebd2ac5473a88377113f90f22faba57900ad8ecf",
        "icones/chevron-left.svg":
            "add5d5b23f4bb85ce5cd3acbb1bf69c7cc383e3e8b44a57ee49ccee68596cfd6",
        "icones/chevron-right.svg":
            "83bfb5bb521d0c35b55a1b7f3b7c986ec8d2d65fa0edcd60e9f21c760639f5f0",
        "icones/chevron-up.svg":
            "88f79fd726110592d00ea31e2a3d0ea89f78f19a7e74cd11ed2d3ab2d7f31ec5",
        "icones/chevrons-left.svg":
            "5017dd566ae06641256a3c478738cf28fc9fd55568de0dbff2cea5221d1c1c18",
        "icones/clipboard.svg":
            "06945a874ce1b30866138485bd086f4f1203bdc8a25289cdc8ad3c0154fd70d3",
        "icones/clock.svg":
            "c53e0141430625e5b56ada76a91573084da36c8391e5da1c4793ffbddf819286",
        "icones/download.svg":
            "e59f05919323ec23483b8368d31425398b1955973259e427291f3df4a4e1d4df",
        "icones/fingerprint.svg":
            "1a398934c1e2c50ed23e60db340c68225abd4365ec50f540bbda488732858b87",
        "icones/folder.svg":
            "85ff4bc870d82e990c65398ab276fdeb6d781cfcae6c41795b5908978daaf034",
        "icones/funnel.svg":
            "d9de01a1b224d37c4e3bd94ebe5bfde2274b334254cffe117f3f4b8c6097b19a",
        "icones/globe.svg":
            "2e19a5d8d448f3c2d925bc5a5125ecf4b3c9fb9bd163127ff5467fe3adff8908",
        "icones/image.svg":
            "46d0b35839c8a2a239a6045eb7a7b7a9089768ae10121e95ef24b95864453132",
        "icones/key-round.svg":
            "80d3d988e03f80ec9273646a0409fda12873c55544971af8b6335b55ca7c8253",
        "icones/layout-dashboard.svg":
            "e466d71e95ed96f207d3397bb8dd8ea7607d83743b9f7cc76bdef492366f6495",
        "icones/link.svg":
            "3c587212e554dd93c924899279951581326b978b34be03bb9a70d8655f6a2960",
        "icones/lock.svg":
            "da136f872b7d826fd97d6c8bebad383404c4875baea6a8483a689914df4907dc",
        "icones/log-in.svg":
            "24f6b0c861cfb3f5d824b5e9d7a66a66c490687ac130d61a3d5a3f80df38abff",
        "icones/log-out.svg":
            "798933ca1d9687c4616f8e48678a97610f8202e105ef94d14f84e54d6bb1b0f7",
        "icones/mail.svg":
            "ceda1eac074da725f3d6293453364a446f1a89cc751daf9ea426986ecd232eb2",
        "icones/maximize.svg":
            "cedda3a9b648dad4c9f55532d4ce3fee45cb26fccf96564e98f2d24c1234468f",
        "icones/message-square.svg":
            "6ba4db3be546f86e990df6923953d18ea05843f21f0027606f2d9d4d4cb19f42",
        "icones/monitor.svg":
            "7a602cd07baa2675eb0e03aaf22010a5ea5ad3deb37112918d293969c8f0b7bb",
        "icones/network.svg":
            "4f0a848cf2a8eb105cf2a0895a0f686b43dd9772f744951e8d9b7f91948b3f53",
        "icones/play.svg":
            "34c9d4f00fd8705a006a463dd15ae12cae605f53fe5d936c60b19ab6b597706c",
        "icones/plus.svg":
            "bc8fd28a54460338cc14b617885d19dc2bb05f61efe0b146745a675ea5f94d45",
        "icones/power.svg":
            "0bb2d2894729543f76f957e269bfd644f9cc4a3321e124ad4b48813694db2da4",
        "icones/refresh-cw.svg":
            "dd1c2858cf11978a2712c0c932e65a29a02808e46beb49c619c24d801b6ee19f",
        "icones/scroll-text.svg":
            "d00f566e0de90e4b9eef42d2b5c5a6c79af5897084ba0d2220c5cc460b66926e",
        "icones/search.svg":
            "bb692c16a2b0b6dd100080eb59b5eecc829142d9e28a563d65e4abdd4d566810",
        "icones/server.svg":
            "7add5ca27da80294d8e53c06c003a79fdd016e88b006dd997230107aeedec4af",
        "icones/settings.svg":
            "f53364f0f4a980cc89e6699787fc96bcfef8b3c07d034ed76c0aeddbc84111f9",
        "icones/shield-alert.svg":
            "70c84c506a592dad01407d84fb65e271ec52cc8a3d1480b856a86009f00b5c8b",
        "icones/shield-check.svg":
            "b1e87a4fb2f2ca04151bde48dd8510e27c4d86ac455c2d694f1e81ed00e141f2",
        "icones/star.svg":
            "8ea284deab78a213760a75e1784234c73918d125fdbdd1a7adc34300b723dd4f",
        "icones/terminal.svg":
            "7e4cdf5b2ff33aa5f25f8bb94dd3637f83a1f8ecb4a27c2dd8820b576ff3b59d",
        "icones/trash-2.svg":
            "dc4fbee4594b53cd7a603316dded04b28fb9f21e6ccbd20b0435ce6187bc789f",
        "icones/triangle-alert.svg":
            "9c9496ac40012d3cfbcf29ae64520202e1ec180ea8d7ea22a7f922c17cb735a8",
        "icones/upload.svg":
            "7155e30507f45228740ab64186d7a2a5cc2ec9d67a1cd8e655cd2db5711e5840",
        "icones/user-plus.svg":
            "54e067505cb9ea2b5dc15449b76a499d90f7119fd4ff8ee1915d35aa09a9634c",
        "icones/user.svg":
            "dcbeefd506099cfbe398f43c7873a582ef4daba18e804b5064034b85b54b00be",
        "icones/users.svg":
            "ef7ed0599dffc6ade1fd6cc427d5cbce70e31975d65db2bf711b50796be25c75",
        "icones/x.svg":
            "914c971692b68aa89e9970fc1d493572f71fe5f6a0f621898f0b7759916c6b7a",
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
