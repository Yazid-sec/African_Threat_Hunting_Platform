"""Corrections mecaniques du diagnostic (a lancer UNE fois, depuis la racine du depot).

1. Retire le decalage horaire "+01:00" des dates du JSON (format uniforme).
2. Dans le journal, remplace la reference "INT-2026-001" par l'identifiant reel
   du JSON "INT-DW-20261108-001" (meme renseignement : le groupe Sarcoma).

Rien d'autre n'est modifie. Annulation possible : git checkout -- exports docs
"""
import json
import re
from pathlib import Path

export = Path("exports/collecte_reelle_auto_20261204_103442.json")
donnees = json.loads(export.read_text(encoding="utf-8-sig"))
corrigees = 0
for entree in donnees:
    ancienne = entree.get("date_collecte", "")
    nouvelle = re.sub(r"[+-]\d{2}:\d{2}$", "", ancienne)
    if nouvelle != ancienne:
        entree["date_collecte"] = nouvelle
        corrigees += 1
export.write_text(json.dumps(donnees, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
print(f"Dates corrigees dans le JSON : {corrigees}")

journal = Path("docs/journal-collecte.md")
texte = journal.read_text(encoding="utf-8-sig")
if "(INT-2026-001)" in texte:
    journal.write_text(texte.replace("(INT-2026-001)", "(INT-DW-20261108-001)"), encoding="utf-8")
    print("Journal : INT-2026-001 remplace par INT-DW-20261108-001")
else:
    print("Journal : rien a remplacer")
