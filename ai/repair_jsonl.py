
import json
from pathlib import Path

path = Path("ai/datasets/publications.jsonl")
backup = Path("ai/datasets/publications.jsonl.bak")
temp = path.with_suffix(".jsonl.tmp")

if not backup.exists():
    raise FileNotFoundError("La sauvegarde est absente. Arrêt.")

content = path.read_text(encoding="utf-8-sig")

decoder = json.JSONDecoder()
publications = []
position = 0

# Lire les objets JSON les uns après les autres,
# même si deux objets sont collés sans saut de ligne.
while position < len(content):
    while position < len(content) and content[position].isspace():
        position += 1

    if position >= len(content):
        break

    try:
        publication, end = decoder.raw_decode(content, position)
    except json.JSONDecodeError as error:
        print("ERREUR : contenu JSON invalide.")
        print("Position :", error.pos)
        print("Ligne :", error.lineno)
        print("Colonne :", error.colno)
        print("Détail :", error.msg)
        raise

    if not isinstance(publication, dict):
        raise ValueError("Un élément JSON n'est pas un objet.")

    publications.append(publication)
    position = end

# Vérifier les identifiants
ids = [p.get("id") for p in publications]

if None in ids:
    raise ValueError("Une publication ne possède pas d'identifiant.")

if len(ids) != len(set(ids)):
    raise ValueError("Des identifiants en double ont été détectés.")

# Réécrire un objet JSON par ligne
with temp.open("w", encoding="utf-8", newline="\n") as file:
    for publication in publications:
        file.write(json.dumps(publication, ensure_ascii=False) + "\n")

# Remplacer le fichier seulement après validation
temp.replace(path)

print("Réparation terminée.")
print("Publications conservées :", len(publications))
print("Identifiants uniques :", len(set(ids)))
print("Sauvegarde disponible :", backup)
