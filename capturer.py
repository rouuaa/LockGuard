# -*- coding: utf-8 -*-
# =====================================================================
#  Capture du trafic + etiquette -> construit TON dataset local
#  Usage :  sudo python3 capturer.py Normal 20
#           sudo python3 capturer.py Attaque 20   (+ lance nmap a cote)
#  Ajoute les paquets au fichier  dataset_local.csv
# =====================================================================

import sys, os, subprocess, io
import joblib
import pandas as pd

LABEL = sys.argv[1] if len(sys.argv) > 1 else "Normal"
DUREE = int(sys.argv[2]) if len(sys.argv) > 2 else 20

colonnes = joblib.load("colonnes_ids.joblib")

def en_nombre(col):
    s = col.astype(str).str.strip()
    num = pd.to_numeric(s, errors="coerce")
    masque = num.isna() & s.str.startswith("0x")
    num[masque] = s[masque].apply(lambda x: int(x, 16))
    return num

# champs capturables
sortie = subprocess.run(["tshark", "-G", "fields"], capture_output=True, text=True).stdout
valides = {l.split("\t")[2] for l in sortie.splitlines() if len(l.split("\t")) >= 3}
champs = [c for c in colonnes if c in valides]

print(f"📸 Capture {DUREE}s avec l'etiquette '{LABEL}'... GENERE LE TRAFIC maintenant !")
cmd = ["tshark", "-i", "any", "-a", f"duration:{DUREE}", "-T", "fields",
       "-E", "separator=\t", "-E", "header=y", "-E", "occurrence=f"]
for c in champs:
    cmd += ["-e", c]
res = subprocess.run(cmd, capture_output=True, text=True)
data = pd.read_csv(io.StringIO(res.stdout), sep="\t", low_memory=False)

for c in colonnes:
    if c not in data.columns:
        data[c] = 0
X = data[colonnes].apply(en_nombre).fillna(0)
X["label"] = LABEL

fichier = "dataset_local.csv"
entete = not os.path.exists(fichier)
X.to_csv(fichier, mode="a", header=entete, index=False)
print(f"✅ {len(X)} paquets ajoutes a {fichier} (label = {LABEL})")
