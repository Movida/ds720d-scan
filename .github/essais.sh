#!/usr/bin/env bash
# Les essais du dépôt, tels que les joue le banc de l'hôte : .github/essais.sh [commit de base]
#
# Pourquoi ce fichier (D-2026-12-20-ds720d-scan-01, réponse A de David) : le banc de l'atelier ne
# joue que ce script, exécutable, à la racine du dépôt ; sans lui, chaque proposition sortait
# rouge (« ÉCHEC .github/essais.sh [absent…] »), quel que soit son contenu.
#
# Volontairement minimal. Le code C (src/, noyau/) se construit sous Windows, avec MSVC et le
# WDK (construire.cmd) : le banc est un Linux sans eux, il ne peut ni le compiler ni le lancer,
# et les essais sans matériel (out\essai_*.exe) restent ceux de Medabot. Ce qu'un Linux sait
# vérifier sans rien installer : que les outils Python du banc de test (bibliothèque standard
# seulement, CLAUDE.md) se compilent. On compile le texte en mémoire (compile()), sans importer
# ni exécuter les modules : aucun de ces outils ne tourne, rien n'est écrit (pas de __pycache__).
# Pourquoi pas `python3 -m py_compile` : il écrit des .pyc à côté des sources ; pourquoi pas
# un lint (pyflakes, ruff) : ce serait installer un outil tiers, que CLAUDE.md réserve à David.
#
# Protocole du banc (hote/LISEZMOI.md de Movida/architecte) : code 0 vert, autre code rouge ;
# une ligne « ÉCHEC <essai> » par essai en échec ; « ok    <essai> · <N> s » pour la durée.
# Le commit de base (premier argument) est ignoré : tout tourne, en moins d'une seconde.
set -uo pipefail
cd "$(dirname "$0")/.."

echecs=0

# Essai « python-banc » : chaque .py suivi par git se compile (syntaxe de Python 3).
debut=$SECONDS
echo "::group::python-banc"
if ! command -v python3 >/dev/null 2>&1; then
    echo "AssertionError: python3 absent du banc"
    ok=non
else
    ok=oui
    while IFS= read -r -d '' f; do
        # -I : mode isolé, ni le dossier courant ni les variables PYTHON* n'entrent.
        if ! python3 -I -c 'import sys; compile(open(sys.argv[1], "rb").read(), sys.argv[1], "exec")' "$f"; then
            echo "SyntaxError: $f ne se compile pas"
            ok=non
        fi
    done < <(git ls-files -z -- '*.py')
fi
echo "::endgroup::"
if [ "$ok" = oui ]; then
    echo "ok    python-banc · $((SECONDS - debut)) s"
else
    echo "ÉCHEC python-banc"
    echecs=$((echecs + 1))
fi

[ "$echecs" -eq 0 ]
