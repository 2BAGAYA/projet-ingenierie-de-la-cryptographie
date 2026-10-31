#!/usr/bin/env bash
# renouveler.sh - Renouvellement du certificat serveur www.tp.local
# Usage : sudo ./renouveler.sh [--force]
#   Sans option : ne renouvelle que si le certificat expire dans moins de SEUIL_JOURS jours.
#   --force     : renouvelle immediatement.
set -euo pipefail
umask 077
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin   # PATH minimal sous cron

PKI="${PKI:-$(cd "$(dirname "$0")" && pwd)}"   # dossier du TP 2 (racine/, inter/, serveur/...)
NOM="www.tp.local"
SEUIL_JOURS="${SEUIL_JOURS:-30}"
VALIDITE_JOURS=90
DEST=/etc/nginx/tls
ARCHIVE="$DEST/archive"
STAMP=$(date +%Y%m%d-%H%M%S)
TRAVAIL="$PKI/renouvellements/$STAMP"
FORCE=0
[ "${1:-}" = "--force" ] && FORCE=1

log() { echo "$(date '+%F %T') [renouveler] $*"; }
die() { log "ERREUR : $*"; exit 1; }

[ "$EUID" -eq 0 ] || die "a lancer avec sudo (ecriture dans $DEST et rechargement de nginx)"
cd "$PKI"

# Les fichiers crees par root dans le PKI sont rendus a leur proprietaire a la sortie
PROPRIO=$(stat -c '%U:%G' "$PKI")
trap 'chown -R "$PROPRIO" "$PKI/inter" "$PKI/serveur" "$PKI/renouvellements" 2>/dev/null || true' EXIT

# --- 0. Faut-il renouveler ? -------------------------------------------------
if [ "$FORCE" -eq 0 ] && openssl x509 -in "$DEST/serveur_chaine.crt" -noout \
     -checkend $((SEUIL_JOURS * 86400)) >/dev/null 2>&1; then
  log "certificat valide plus de $SEUIL_JOURS jours : rien a faire"
  exit 0
fi
log "renouvellement de $NOM"

# --- 1. Nouvelle cle + nouvelle demande --------------------------------------
mkdir -p "$TRAVAIL"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$TRAVAIL/serveur.key"
openssl req -new -key "$TRAVAIL/serveur.key" -subj "/CN=$NOM" \
  -addext "subjectAltName=DNS:$NOM,DNS:tp.local" -out "$TRAVAIL/serveur.csr"

# --- 2. Signature par l'intermediaire ----------------------------------------
# Sans cette option, openssl ca refuse un 2e certificat pour le meme sujet
grep -qs '^unique_subject *= *no' inter/index.txt.attr \
  || echo 'unique_subject = no' > inter/index.txt.attr
openssl ca -batch -notext -config inter.cnf -extensions ext_serveur \
  -days "$VALIDITE_JOURS" -in "$TRAVAIL/serveur.csr" -out "$TRAVAIL/serveur.crt"

# --- 3. Verification AVANT deploiement ---------------------------------------
openssl verify -CAfile racine/racine.crt -untrusted inter/inter.crt \
  -purpose sslserver -verify_hostname "$NOM" "$TRAVAIL/serveur.crt" >/dev/null \
  || die "chaine invalide : aucun deploiement"
[ "$(openssl x509 -in "$TRAVAIL/serveur.crt" -noout -pubkey)" = \
  "$(openssl pkey -in "$TRAVAIL/serveur.key" -pubout)" ] \
  || die "la cle ne correspond pas au certificat : aucun deploiement"
cat "$TRAVAIL/serveur.crt" inter/inter.crt > "$TRAVAIL/serveur_chaine.crt"
log "chaine verifiee"

# --- 4. Archivage de l'ancien couple (pour le retour arriere) ---------------
mkdir -p "$ARCHIVE/$STAMP"; chmod 700 "$ARCHIVE" "$ARCHIVE/$STAMP"
cp -p "$DEST/serveur.key" "$DEST/serveur_chaine.crt" "$ARCHIVE/$STAMP/"

restaurer() {
  log "RETOUR ARRIERE vers l'ancien certificat"
  install -m 600 "$ARCHIVE/$STAMP/serveur.key" "$DEST/serveur.key"
  install -m 644 "$ARCHIVE/$STAMP/serveur_chaine.crt" "$DEST/serveur_chaine.crt"
  nginx -t && systemctl reload nginx
}

# --- 5. Installation, test, rechargement sans interruption -------------------
install -m 600 "$TRAVAIL/serveur.key" "$DEST/serveur.key"
install -m 644 "$TRAVAIL/serveur_chaine.crt" "$DEST/serveur_chaine.crt"
if ! nginx -t; then restaurer; die "nginx -t a echoue"; fi
systemctl reload nginx
sleep 1

# --- 6. Controle : nginx sert-il bien le nouveau certificat ? ----------------
attendu=$(openssl x509 -in "$TRAVAIL/serveur.crt" -noout -fingerprint -sha256)
servi=$(openssl s_client -connect "$NOM:443" -servername "$NOM" </dev/null 2>/dev/null \
        | openssl x509 -noout -fingerprint -sha256 || true)
if [ "${SIMULER_ECHEC:-0}" = 1 ] || [ "$servi" != "$attendu" ]; then
  restaurer; die "le certificat servi n'est pas le nouveau"
fi

# Copie de reference dans le dossier serveur/ du PKI
install -m 600 "$TRAVAIL/serveur.key" "$PKI/serveur/serveur.key"
install -m 644 "$TRAVAIL/serveur.crt" "$PKI/serveur/serveur.crt"
install -m 644 "$TRAVAIL/serveur_chaine.crt" "$PKI/serveur/serveur_chaine.crt"
log "SUCCES : nouveau certificat en service ($(openssl x509 -in "$TRAVAIL/serveur.crt" -noout -enddate))"
