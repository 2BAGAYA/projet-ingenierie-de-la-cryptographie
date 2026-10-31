import os
import struct
from argon2.low_level import hash_secret_raw, Type
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# Constantes de format
FORMAT_ID = b"CFR1"  
SALT_SIZE = 16
NONCE_SIZE = 12
HEADER_SIZE = 4 + 12 + SALT_SIZE + NONCE_SIZE 

# Paramètres Argon2id par défau
T, M, P = 7, 256 * 1024, 4 # temps, memoire (Kio), parallelisme

def empaqueter_parametres(t: int, m: int, p: int) -> bytes:
    """Emballe t, m, p dans 12 octets"""
    return struct.pack("!III", t, m, p)

def depaqueter_parametres(data: bytes) -> tuple[int, int, int]:
    """Déballe 12 octets pour retrouver (t, m, p)."""
    return struct.unpack("!III", data)

def cle_maitresse(mot_de_passe: str, sel: bytes, t: int = T, m: int = M, p: int = P) -> bytes:
    """Dérive une clé maîtresse de 32 octets via Argon2id."""
    return hash_secret_raw(
        secret=mot_de_passe.encode("utf-8"),
        salt=sel,
        time_cost=t,
        memory_cost=m,
        parallelism=p,
        hash_len=32,
        type=Type.ID
    )

def sous_cle(maitresse: bytes, usage: bytes) -> bytes:
    """Dérive une sous-clé de 32 octets via HKDF-SHA256 avec un contexte d'usage."""
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"coffre-v1 " + usage,
    )
    return hkdf.derive(maitresse)

def chiffrer(mot_de_passe: str, nom: str, donnees: bytes, t: int = T, m: int = M, p: int = P) -> bytes:
    """Chiffre les données en mode AES-GCM."""
    sel = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)
    
    k_maitresse = cle_maitresse(mot_de_passe, sel, t, m, p)
    k_chiffrement = sous_cle(k_maitresse, b"chiffrement")
    
    en_tete = FORMAT_ID + empaqueter_parametres(t, m, p) + sel + nonce
    ad = en_tete + nom.encode("utf-8")
    
    aesgcm = AESGCM(k_chiffrement)
    chiffre_et_tag = aesgcm.encrypt(nonce, donnees, ad)
    
    return en_tete + chiffre_et_tag

def dechiffrer(mot_de_passe: str, nom: str, blob: bytes) -> bytes:
    """Déchiffre le blob en vérifiant le format, l'en-tête et l'intégrité."""
    if len(blob) < HEADER_SIZE:
        raise ValueError("Blob invalide : trop court.")
    
    if blob[:4] != FORMAT_ID:
        raise ValueError(f"Identifiant de format inconnu : {blob[:4]}")
    
    t, m, p = depaqueter_parametres(blob[4:16])
    sel = blob[16:32]
    nonce = blob[32:44]
    chiffre_et_tag = blob[44:]
    
    en_tete = blob[:HEADER_SIZE]
    ad = en_tete + nom.encode("utf-8")
    
    k_maitresse = cle_maitresse(mot_de_passe, sel, t, m, p)
    k_chiffrement = sous_cle(k_maitresse, b"chiffrement")
    
    aesgcm = AESGCM(k_chiffrement)
    return aesgcm.decrypt(nonce, chiffre_et_tag, ad)

def rechiffrer(ancien_mdp: str, nouveau_mdp: str, nom: str, blob: bytes) -> bytes:
    """Déchiffre un fichier avec l'ancien mot de passe et le rechiffre."""
    donnees = dechiffrer(ancien_mdp, nom, blob)
    return chiffrer(nouveau_mdp, nom, donnees)
