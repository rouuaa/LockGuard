# -*- coding: utf-8 -*-
# =====================================================================
#  LockGuard - Tableau de bord (version 2 : ecoute l'etat + hors ligne)
#  Role : CLIENT du broker Mosquitto.
#    - PUBLIE "ouvrir" sur porte/commande       (comme avant)
#    - S'ABONNE a porte/etat et porte/heartbeat (NOUVEAU)
#      -> affiche l'etat reel (ouverte/fermee)
#      -> detecte l'absence de battement -> "serrure hors ligne"
#  Lancer :  python3 app.py   puis ouvrir http://localhost:5000
# =====================================================================

import sqlite3
import datetime
import time
import threading
import hmac          # pour calculer la signature
import hashlib       # l'algorithme de hachage (SHA-256)
from flask import Flask, request, redirect, url_for, session, render_template_string
import paho.mqtt.publish as publish          # pour PUBLIER (le bouton Ouvrir)
import paho.mqtt.client as mqtt              # pour S'ABONNER (etat + heartbeat)

# -------------------- Reglages --------------------
BROKER       = "localhost"      # le broker tourne sur ce meme PC
PORT         = 1883
TOPIC_CMD    = "porte/commande"
TOPIC_ETAT   = "porte/etat"
TOPIC_BEAT   = "porte/heartbeat"
TOPIC_ALERTE = "securite/alerte"   # alertes envoyees par l'IDS (ids.py)
UTILISATEUR  = "admin"
MOT_DE_PASSE = "lockguard"
SEUIL_HORS_LIGNE = 15           # secondes sans battement -> "hors ligne"
MAX_ECHECS       = 5            # nb d'echecs avant blocage
DUREE_BLOCAGE    = 30           # secondes de blocage apres 5 echecs
CLE_SECRETE      = b"cle-partagee-lockguard"   # MEME cle que dans l'ESP32 !

app = Flask(__name__)
app.secret_key = "a-changer-plus-tard"
DB = "journal.db"

# -------------------- Etat partage (mis a jour par l'abonne MQTT) --------------------
etat_porte        = "inconnu"   # dernier "ouverte"/"fermee" recu
dernier_heartbeat = 0.0         # heure du dernier battement de coeur
derniere_alerte   = ""          # derniere alerte recue de l'IDS
heure_alerte      = ""          # heure de cette alerte
echecs        = {}              # nb d'echecs de connexion, par adresse IP
bloque_jusqua = {}              # heure de fin de blocage, par adresse IP
dernier_numero_cmd = 0          # dernier numero envoye par le tableau de bord
attendu_echo       = -1         # numero de notre propre commande (echo a ignorer)


# -------------------- Le journal (SQLite) --------------------
def init_db():
    con = sqlite3.connect(DB)
    con.execute("""
        CREATE TABLE IF NOT EXISTS journal (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            horodatage TEXT NOT NULL,
            evenement  TEXT NOT NULL
        )""")
    con.commit()
    con.close()

def journaliser(evenement):
    con = sqlite3.connect(DB)
    con.execute(
        "INSERT INTO journal (horodatage, evenement) VALUES (?, ?)",
        (datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"), evenement),
    )
    con.commit()
    con.close()

def lire_journal():
    con = sqlite3.connect(DB)
    lignes = con.execute(
        "SELECT horodatage, evenement FROM journal ORDER BY id DESC LIMIT 20"
    ).fetchall()
    con.close()
    return lignes


# -------------------- L'abonne MQTT (tourne en arriere-plan) --------------------
# Ce client ECOUTE le broker en permanence et met a jour l'etat partage.
def sur_message_mqtt(client, userdata, msg):
    global etat_porte, dernier_heartbeat, derniere_alerte, heure_alerte, attendu_echo
    contenu = msg.payload.decode()
    if msg.topic == TOPIC_ETAT:
        etat_porte = contenu                 # "ouverte" ou "fermee"
    elif msg.topic == TOPIC_BEAT:
        dernier_heartbeat = time.time()      # on note l'heure du battement
    elif msg.topic == TOPIC_ALERTE:
        derniere_alerte = contenu            # ex. "Attaque detectee : Password"
        heure_alerte = datetime.datetime.now().strftime("%H:%M:%S")
        journaliser("ALERTE IDS : " + contenu)   # on garde une trace au journal
    elif msg.topic == TOPIC_CMD:
        # Detection de rejeu : un vieux numero qui repasse = attaque
        parts = contenu.split("|")
        if len(parts) >= 2:
            try:
                num = int(parts[1])
            except ValueError:
                num = -1
            if num == attendu_echo:
                attendu_echo = -1            # echo de NOTRE propre commande -> normal
            elif num != -1 and num <= dernier_numero_cmd:
                derniere_alerte = "Rejeu detecte - vieux message refuse"
                heure_alerte = datetime.datetime.now().strftime("%H:%M:%S")
                journaliser("ALERTE rejeu : vieux message rejoue")

def demarrer_abonne_mqtt():
    client = mqtt.Client()                   # id aleatoire -> pas de conflit
    client.on_message = sur_message_mqtt
    client.connect(BROKER, PORT, 60)
    client.subscribe(TOPIC_ETAT)
    client.subscribe(TOPIC_BEAT)
    client.subscribe(TOPIC_ALERTE)           # on ecoute aussi les alertes de l'IDS
    client.subscribe(TOPIC_CMD)              # pour detecter un rejeu de commande
    client.loop_start()                      # boucle dans un thread de fond

def serrure_en_ligne():
    # En ligne = on a recu un battement il y a moins de SEUIL_HORS_LIGNE secondes
    return (time.time() - dernier_heartbeat) < SEUIL_HORS_LIGNE

def signer(message):
    # Calcule une signature secrete du message (anti-rejeu)
    return hmac.new(CLE_SECRETE, message.encode(), hashlib.sha256).hexdigest()[:16]


# -------------------- Les pages (HTML) --------------------
PAGE_LOGIN = """
<!doctype html><meta charset="utf-8">
<title>LockGuard - Connexion</title>
<style>
 body{font-family:sans-serif;background:#0f2436;color:#eee;display:flex;
      height:100vh;align-items:center;justify-content:center;margin:0}
 .carte{background:#16324f;padding:30px 34px;border-radius:10px;width:280px}
 h1{font-size:19px;margin:0 0 16px} input{width:100%;padding:9px;margin:6px 0;
      border:none;border-radius:6px;box-sizing:border-box}
 button{width:100%;padding:10px;margin-top:10px;border:none;border-radius:6px;
      background:#256A9C;color:#fff;font-size:15px;cursor:pointer}
 .err{color:#ff8a8a;font-size:13px}
</style>
<div class="carte">
  <h1>LockGuard</h1>
  {% if erreur %}<p class="err">{{ erreur }}</p>{% endif %}
  <form method="post" action="/login">
    <input name="utilisateur" placeholder="Identifiant" autofocus>
    <input name="motdepasse" type="password" placeholder="Mot de passe">
    <button>Se connecter</button>
  </form>
</div>
"""

PAGE_DASHBOARD = """
<!doctype html><meta charset="utf-8">
<title>LockGuard - Tableau de bord</title>
<style>
 body{font-family:sans-serif;background:#0f2436;color:#eee;margin:0;padding:30px}
 h1{font-size:21px} a{color:#9ec9ee;float:right}
 .statut{padding:12px 16px;border-radius:8px;margin:14px 0;font-size:16px;font-weight:bold}
 .en-ligne{background:#143d2a;color:#7CF0B0;border:1px solid #2E8B57}
 .hors-ligne{background:#4a1515;color:#ff9a9a;border:1px solid #c0392b}
 .etat{font-weight:normal;opacity:.85;font-size:14px}
 /* Voyant LED visuel */
 .led-box{display:flex;align-items:center;gap:14px;margin:16px 0;
      background:#16324f;padding:14px 18px;border-radius:8px}
 .led{width:46px;height:46px;border-radius:50%;transition:all .3s}
 .led-on{background:#ffd43b;box-shadow:0 0 20px 5px rgba(255,212,59,.8)}
 .led-off{background:#2a2a2a;border:1px solid #555}
 .led-txt{font-size:16px;font-weight:bold}
 /* Bandeau d'alerte IDS */
 .alerte{background:#5a1a1a;color:#ffb3b3;border:2px solid #e24b4a;
      padding:14px 18px;border-radius:8px;margin:14px 0;font-size:17px;
      font-weight:bold;display:none}
 .bouton-ouvrir{padding:14px 30px;font-size:17px;border:none;border-radius:8px;
      background:#2E8B57;color:#fff;cursor:pointer}
 .barre{display:flex;justify-content:space-between;align-items:center;margin-top:24px}
 .bouton-effacer{padding:8px 16px;font-size:13px;border:none;border-radius:6px;
      background:#7a2e2e;color:#fff;cursor:pointer}
 table{width:100%;border-collapse:collapse;margin-top:10px;background:#16324f;
      border-radius:8px;overflow:hidden} th,td{padding:9px 12px;text-align:left}
 th{background:#256A9C} tr:nth-child(even){background:#1b3a59}
</style>
<h1>Serrure - Tableau de bord <a href="/logout">Deconnexion</a></h1>

<!-- Bandeau d'alerte : s'affiche quand l'IDS detecte une attaque -->
<div id="alerte" class="alerte"></div>

<div id="statut" class="statut {{ 'en-ligne' if en_ligne else 'hors-ligne' }}">
  {% if en_ligne %}
     🟢 Serrure EN LIGNE <span class="etat">— porte : {{ etat }}</span>
  {% else %}
     🔴 Serrure HORS LIGNE <span class="etat">— aucun battement de coeur recu</span>
  {% endif %}
</div>

<!-- Voyant LED : jaune = porte ouverte, eteint = fermee -->
<div class="led-box">
  <div id="led" class="led {{ 'led-on' if led_allumee else 'led-off' }}"></div>
  <span id="led-txt" class="led-txt">
    LED {{ 'ALLUMEE - porte ouverte' if led_allumee else 'ETEINTE - porte fermee' }}
  </span>
</div>

<form method="post" action="/ouvrir">
  <button class="bouton-ouvrir">Ouvrir</button>
</form>

<div class="barre">
  <strong>Historique</strong>
  <form method="post" action="/effacer"
        onsubmit="return confirm('Effacer tout l historique ?');">
    <button class="bouton-effacer">Effacer l'historique</button>
  </form>
</div>

<table>
  <tr><th>Horodatage</th><th>Evenement</th></tr>
  {% for ligne in journal %}
    <tr><td>{{ ligne[0] }}</td><td>{{ ligne[1] }}</td></tr>
  {% endfor %}
</table>

<script>
// Interroge l'etat toutes les secondes et met a jour le voyant SUR PLACE
// (pas de rechargement de page -> quasi temps reel)
async function majEtat() {
  try {
    const r = await fetch('/etat');
    if (!r.ok) return;
    const d = await r.json();
    // Voyant LED
    document.getElementById('led').className = 'led ' + (d.led ? 'led-on' : 'led-off');
    document.getElementById('led-txt').textContent =
      d.led ? 'LED ALLUMEE - porte ouverte' : 'LED ETEINTE - porte fermee';
    // Bandeau de statut
    const s = document.getElementById('statut');
    if (d.en_ligne) {
      s.className = 'statut en-ligne';
      s.innerHTML = '🟢 Serrure EN LIGNE <span class="etat">— porte : ' + d.etat + '</span>';
    } else {
      s.className = 'statut hors-ligne';
      s.innerHTML = '🔴 Serrure HORS LIGNE <span class="etat">— aucun battement de coeur recu</span>';
    }
    // Bandeau d'alerte IDS
    const a = document.getElementById('alerte');
    if (d.alerte) {
      a.style.display = 'block';
      a.textContent = '🚨 ' + d.alerte + '  (' + d.heure_alerte + ')';
    } else {
      a.style.display = 'none';
    }
  } catch (e) {}
}
setInterval(majEtat, 500);   // toutes les 0,5 s -> suivi quasi instantane
majEtat();
</script>
"""


# -------------------- Les routes --------------------
@app.route("/")
def accueil():
    if not session.get("connecte"):
        return redirect(url_for("page_login"))
    en_ligne = serrure_en_ligne()
    return render_template_string(
        PAGE_DASHBOARD,
        journal=lire_journal(),
        en_ligne=en_ligne,
        etat=etat_porte,
        led_allumee=(en_ligne and etat_porte == "ouverte"),
    )

@app.route("/login", methods=["GET", "POST"])
def page_login():
    global derniere_alerte, heure_alerte
    ip = request.remote_addr          # l'adresse IP de celui qui tente
    if request.method == "POST":
        # 1. Cette IP est-elle encore bloquee ?
        reste = bloque_jusqua.get(ip, 0) - time.time()
        if reste > 0:
            return render_template_string(PAGE_LOGIN,
                erreur=f"Compte bloque. Reessayez dans {int(reste)} s.")

        # 2. Verifier le mot de passe
        u = request.form.get("utilisateur", "")
        p = request.form.get("motdepasse", "")
        if u == UTILISATEUR and p == MOT_DE_PASSE:
            echecs[ip] = 0            # succes -> on remet le compteur a zero
            session["connecte"] = True
            return redirect(url_for("accueil"))

        # 3. Echec -> on compte
        echecs[ip] = echecs.get(ip, 0) + 1
        if echecs[ip] >= MAX_ECHECS:
            bloque_jusqua[ip] = time.time() + DUREE_BLOCAGE   # on bloque l'IP
            echecs[ip] = 0
            journaliser(f"ALERTE force brute : {ip} bloquee {DUREE_BLOCAGE}s")
            # -> bandeau rouge sur le tableau de bord
            derniere_alerte = f"Force brute detectee - IP {ip} bloquee"
            heure_alerte = datetime.datetime.now().strftime("%H:%M:%S")
            return render_template_string(PAGE_LOGIN,
                erreur=f"Trop d'echecs ! Compte bloque {DUREE_BLOCAGE} s.")
        restant = MAX_ECHECS - echecs[ip]
        return render_template_string(PAGE_LOGIN,
            erreur=f"Identifiants incorrects. {restant} essai(s) restant(s).")
    return render_template_string(PAGE_LOGIN, erreur=None)

@app.route("/ouvrir", methods=["POST"])
def ouvrir():
    if not session.get("connecte"):
        return redirect(url_for("page_login"))
    global dernier_numero_cmd, attendu_echo
    numero  = int(time.time())               # un numero qui augmente (l'heure)
    dernier_numero_cmd = numero              # on memorise notre dernier numero
    attendu_echo = numero                    # on ignorera l'echo de cette commande
    message = f"ouvrir|{numero}"             # ex. "ouvrir|1764180000"
    commande = f"{message}|{signer(message)}"  # on ajoute la signature
    publish.single(TOPIC_CMD, commande, hostname=BROKER, port=PORT)
    journaliser("Ouverture demandee")
    return redirect(url_for("accueil"))

@app.route("/etat")
def etat_json():
    # Renvoie l'etat courant en JSON (interroge par le script toutes les secondes)
    if not session.get("connecte"):
        return {"ok": False}, 401
    en_ligne = serrure_en_ligne()
    return {
        "en_ligne": en_ligne,
        "etat": etat_porte,
        "led": (en_ligne and etat_porte == "ouverte"),
        "alerte": derniere_alerte,
        "heure_alerte": heure_alerte,
    }

@app.route("/effacer", methods=["POST"])
def effacer():
    if not session.get("connecte"):
        return redirect(url_for("page_login"))
    con = sqlite3.connect(DB)
    con.execute("DELETE FROM journal")       # vide tout le journal
    con.commit()
    con.close()
    return redirect(url_for("accueil"))

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("page_login"))


if __name__ == "__main__":
    init_db()
    demarrer_abonne_mqtt()      # on lance l'ecoute du broker en arriere-plan
    # threaded=True : traite plusieurs requetes en meme temps (sinon l'UI fige)
    app.run(host="0.0.0.0", port=5000, debug=True, use_reloader=False, threaded=True)
