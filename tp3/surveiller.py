#!/usr/bin/env python3
"""surveiller.py - Supervision des dates d'expiration de certificats X.509.

Usage : python3 surveiller.py [-r] [--alerte 30] [--critique 7] CHEMIN [CHEMIN ...]

Codes de sortie (convention des outils de supervision) :
  0 : tous les certificats sont OK
  1 : au moins un certificat en ALERTE (moins de --alerte jours)
  2 : au moins un certificat CRITIQUE (moins de --critique jours, ou expire)
"""
import argparse
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

from cryptography import x509
from cryptography.x509.oid import NameOID

OK, ALERTE, CRITIQUE = 0, 1, 2
NOMS = {OK: "OK", ALERTE: "ALERTE", CRITIQUE: "CRITIQUE"}
EXTENSIONS = {".crt", ".pem", ".cer", ".der"}
DOSSIERS_IGNORES = {"newcerts", "private"}  # copies des certificats emis, cles
PEM_RE = re.compile(
    rb"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", re.DOTALL)


def fin_validite(cert: x509.Certificate) -> datetime:
    """Date de fin de validite en UTC (compatible anciennes versions)."""
    try:
        return cert.not_valid_after_utc
    except AttributeError:  # cryptography < 42
        return cert.not_valid_after.replace(tzinfo=timezone.utc)


def nom_sujet(cert: x509.Certificate) -> str:
    cn = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    return cn[0].value if cn else cert.subject.rfc4514_string()


def charger(chemin: Path) -> list[x509.Certificate]:
    """Retourne les certificats du fichier (PEM, y compris chaines, ou DER).
    Retourne une liste vide si le fichier n'est pas un certificat."""
    donnees = chemin.read_bytes()
    blocs = PEM_RE.findall(donnees)  # gere aussi le texte precedant le PEM
    if blocs:
        try:
            return [x509.load_pem_x509_certificate(b) for b in blocs]
        except ValueError:
            return []
    try:
        return [x509.load_der_x509_certificate(donnees)]
    except ValueError:
        return []

def niveau(jours: int, seuil_alerte: int, seuil_critique: int) -> int:
    if jours < seuil_critique:
        return CRITIQUE
    if jours < seuil_alerte:
        return ALERTE
    return OK


def lister_fichiers(chemins: list[str], recursif: bool) -> list[Path]:
    fichiers = []
    for c in map(Path, chemins):
        if c.is_file():
            fichiers.append(c)
        elif c.is_dir():
            candidats = c.rglob("*") if recursif else c.glob("*")
            for f in sorted(candidats):
                if (f.is_file() and f.suffix.lower() in EXTENSIONS
                        and not (set(f.parts) & DOSSIERS_IGNORES)):
                    fichiers.append(f)
        else:
            print(f"Chemin introuvable : {c}", file=sys.stderr)
    return fichiers


def main() -> int:
    p = argparse.ArgumentParser(description="Supervision des expirations de certificats")
    p.add_argument("chemins", nargs="+", help="dossiers ou fichiers a examiner")
    p.add_argument("-r", "--recursif", action="store_true", help="parcourir les sous-dossiers")
    p.add_argument("--alerte", type=int, default=30, help="seuil ALERTE en jours (defaut 30)")
    p.add_argument("--critique", type=int, default=7, help="seuil CRITIQUE en jours (defaut 7)")
    args = p.parse_args()

    maintenant = datetime.now(timezone.utc)
    pire = OK
    nb_certs = 0

    print(f"{'NIVEAU':<9} {'JOURS':>6}  {'EXPIRE LE':<10}  {'SUJET':<20} FICHIER")
    for fichier in lister_fichiers(args.chemins, args.recursif):
        certs = charger(fichier)
        for i, cert in enumerate(certs, start=1):
            nb_certs += 1
            fin = fin_validite(cert)
            jours = (fin - maintenant).days  # partie entiere, negatif si expire
            n = niveau(jours, args.alerte, args.critique)
            pire = max(pire, n)
            etiquette = f"{fichier}[{i}]" if len(certs) > 1 else str(fichier)
            reste = "EXPIRE" if jours < 0 else str(jours)
            print(f"{NOMS[n]:<9} {reste:>6}  {fin:%Y-%m-%d}  {nom_sujet(cert):<20} {etiquette}")

    if nb_certs == 0:
        print("Aucun certificat trouve.", file=sys.stderr)
        return CRITIQUE  # une supervision muette est une anomalie
    return pire


if __name__ == "__main__":
    sys.exit(main())
