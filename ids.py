import joblib
import pandas as pd
import paho.mqtt.publish as publish   # pour envoyer l'alerte

modele   = joblib.load("modele_ids.joblib")
colonnes = joblib.load("colonnes_ids.joblib")

data = pd.read_csv("echantillon_trafic.csv")
vrai = data["vrai_type"]
X    = data[colonnes]

pred = modele.predict(X)

print("🔮 Détecté            ✅ Réalité")
print("-" * 40)
for p, v in zip(pred, vrai):
    ok = "✔️" if p == v else "❌"
    print(f"{ok}  {p:20s} {v}")

    # Si c'est une ATTAQUE -> publier une alerte
    if p != "Normal":
        publish.single("securite/alerte",
                       f"Attaque detectee : {p}",
                       hostname="localhost")
        print(f"   🚨 ALERTE envoyee : {p}")
