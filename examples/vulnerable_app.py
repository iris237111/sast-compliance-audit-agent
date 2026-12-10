"""Petit échantillon volontairement vulnérable pour la démonstration SAST.

Ne pas utiliser en production. Le code n'est jamais exécuté par le projet.
"""

import subprocess


def load_profile(cursor, user_id):
    # Vulnérable : concaténation directe d'une valeur dans une requête SQL.
    return cursor.execute("SELECT * FROM profiles WHERE id = " + user_id)


def run_search(user_term):
    # Vulnérable : shell=True avec une commande qui contient une donnée fournie.
    command = "echo " + user_term
    return subprocess.run(command, shell=True, capture_output=True, text=True)
