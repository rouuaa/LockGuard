# -*- coding: utf-8 -*-
# =====================================================================
#  Entraine un modele sur TON dataset local (dataset_local.csv)
#  AMELIORATION : equilibrage des classes (downsample) -> moins de faux positifs
#  Usage :  python3 entrainer.py
# =====================================================================

import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report

colonnes = joblib.load("colonnes_ids.joblib")
df = pd.read_csv("dataset_local.csv")

print("Avant equilibrage :")
print(df["label"].value_counts(), "\n")

# --- EQUILIBRER : meme nombre d'exemples par classe (downsample) ---
n = df["label"].value_counts().min()
df = df.groupby("label", group_keys=False).sample(n=n, random_state=42)

print("Apres equilibrage :")
print(df["label"].value_counts(), "\n")

X = df[colonnes]
y = df["label"]

Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.2,
                                      random_state=42, stratify=y)
modele = RandomForestClassifier(n_estimators=100, class_weight="balanced",
                                n_jobs=-1, random_state=42)
modele.fit(Xtr, ytr)

print(classification_report(yte, modele.predict(Xte)))

joblib.dump(modele, "modele_ids.joblib")
print("✅ Modele equilibre sauvegarde (modele_ids.joblib)")
