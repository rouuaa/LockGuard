# -*- coding: utf-8 -*-
# =====================================================================
#  LockGuard - IDS sur TRAFIC REEL (version amelioree)
#  AMELIORATIONS :
#   - seuil de confiance : on ne croit une "Attaque" que si le modele est sur
#   - decision par fenetre : on alerte seulement si une GRANDE part du trafic
#     est une attaque (un scan = rafale ; du normal = quelques paquets isoles)
#  Lancer :  sudo python3 ids_live.py
# =====================================================================

import subprocess
import io
import joblib
import pandas as pd
import paho.mqtt.publish as publish
from collections import Counter

DUREE           = 15     # secondes de capture
SEUIL_CONFIANCE = 0.80   # on garde "Attaque" seulement si proba >= 80%
SEUIL_ALERTE    = 0.30   # on alerte si >30% des paquets sont une attaque

modele   = joblib.load("modele_ids.joblib")
colonnes = joblib.load("colonnes_ids.joblib")

def en_nombre(col):
    s = col.astype(str).str.strip()
    num = pd.to_numeric(s, errors="coerce")
    masque = num.isna() & s.str.startswith("0x")
    num[masque] = s[masque].apply(lambda x: int(x, 16))
    return num

# 1. Champs capturables
sortie = subprocess.run(["tshark", "-G", "fields"], capture_output=True, text=True).stdout
valides = {l.split("\t")[2] for l in sortie.splitlines() if len(l.split("\t")) >= 3}
champs = [c for c in colonnes if c in valides]

# 2. Capturer
print(f"📸 Capture {DUREE}s... GENERE DU TRAFIC / lance l'attaque maintenant")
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

# 3. Predire AVEC proba (seuil de confiance #5)
proba = modele.predict_proba(X)
pred  = modele.predict(X)
confiance = proba.max(axis=1)
# si pas assez sur -> on considere Normal
pred_sure = [p if (c >= SEUIL_CONFIANCE and p != "Normal") else "Normal"
             for p, c in zip(pred, confiance)]

# 4. Compter
total = len(pred_sure)
attaques = sum(1 for p in pred_sure if p != "Normal")
part = attaques / total if total else 0

print(f"\n✅ {total} paquets captures")
for classe, n in Counter(pred_sure).most_common():
    print(f"   {n:5d}  {classe}")

# 5. Decision par fenetre (#6) : un seul verdict
if part >= SEUIL_ALERTE:
    attaque = Counter(p for p in pred_sure if p != "Normal").most_common(1)[0][0]
    print(f"\n🚨 ALERTE : attaque detectee ({attaque}) - {part:.0%} du trafic")
    publish.single("securite/alerte",
                   f"Attaque detectee (live) : {attaque}",
                   hostname="localhost")
else:
    print(f"\n✅ Trafic NORMAL ({part:.0%} d'attaque) - pas d'alerte")
