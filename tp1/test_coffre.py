import pytest
from cryptography.exceptions import InvalidTag
from coffre import chiffrer, dechiffrer

def test_aller_retour():
    """1. Test d'aller-retour : On retrouve exactement les données (Correction)."""
    mdp = "MotDePasseRobuste123*"
    nom = "rapport.txt"
    contenu = b"Contenu confidentiel du rapport d'ingenierie."
    
    blob = chiffrer(mdp, nom, contenu)
    recupere = dechiffrer(mdp, nom, blob)
    assert recupere == contenu

def test_chiffrement_probabiliste():
    """2. Chiffrer deux fois le même fichier : Deux résultats différents (sel et nonce neufs)."""
    mdp = "SecretPass"
    nom = "donnees.bin"
    contenu = b"Valeur fixe"
    
    blob1 = chiffrer(mdp, nom, contenu)
    blob2 = chiffrer(mdp, nom, contenu)
    assert blob1 != blob2

def test_mauvais_mot_de_passe():
    """3. Mauvais mot de passe : Exception InvalidTag (Authentification de la clé)."""
    blob = chiffrer("BonMotDePasse", "test.txt", b"secret")
    with pytest.raises(InvalidTag):
        dechiffrer("MauvaisMotDePasse", "test.txt", blob)

def test_alteration_chiffre():
    """4. Un octet du chiffré modifié : Exception InvalidTag (Intégrité)."""
    blob = bytearray(chiffrer("Pass123", "image.png", b"donnees binaires"))
    blob[50] ^= 0xFF  # Modification d'un octet dans la partie chiffrée
    with pytest.raises(InvalidTag):
        dechiffrer("Pass123", "image.png", bytes(blob))

def test_renommage_fichier():
    """5. Fichier chiffré renommé (nom échangé) : Exception InvalidTag (Liaison au contexte)."""
    blob = chiffrer("Pass123", "contrat_A.pdf", b"texte sensible")
    with pytest.raises(InvalidTag):
        dechiffrer("Pass123", "contrat_B.pdf", blob)
