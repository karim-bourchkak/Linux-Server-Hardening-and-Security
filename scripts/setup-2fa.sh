#!/usr/bin/env bash
#
# setup-2fa.sh - TOTP-Zwei-Faktor fuer einen Benutzer vorbereiten und testen
#
# Erzeugt ein Zeit-basiertes Einmalpasswort (TOTP) nach RFC 6238 mit
# pam_google_authenticator, legt einen lokalen PAM-Testdienst an und weist
# per pamtester nach, dass ein gueltiger Code akzeptiert und ein falscher
# abgelehnt wird.
#
# Bewusst NICHT automatisch gemacht: das Eintragen in /etc/pam.d/sshd. Ein
# falsch konfigurierter PAM-Stack sperrt den Fernzugriff aus. Der noetige
# Schnipsel wird am Ende ausgegeben und muss bewusst von Hand gesetzt werden.
#
set -euo pipefail
IFS=$'\n\t'

readonly PAM_TEST_SERVICE=/etc/pam.d/ga-test

TARGET_USER="${SUDO_USER:-}"
DO_TEST=1
FORCE=0
DRY_RUN=0
ASSUME_YES=0

log()  { local IFS=' '; printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*"; }
warn() { local IFS=' '; printf '[%s] WARNUNG: %s\n' "$(date +%H:%M:%S)" "$*" >&2; }
die()  { local IFS=' '; printf '[%s] FEHLER: %s\n' "$(date +%H:%M:%S)" "$*" >&2; exit 1; }
run()  { local IFS=' '; if (( DRY_RUN )); then printf '  [dry-run] %s\n' "$*"; else "$@"; fi; }

usage() {
    cat <<'EOF'
setup-2fa.sh - TOTP fuer einen Benutzer einrichten (Ubuntu/Debian)

  --user NAME     Zielbenutzer (Standard: aufrufender sudo-Benutzer)
  --force         Vorhandenes Geheimnis neu erzeugen (alter QR-Code wird ungueltig)
  --skip-test     PAM-Test ueberspringen
  --dry-run       Nur anzeigen, nichts aendern
  -y, --yes       Ohne Rueckfrage ausfuehren
  -h, --help      Diese Hilfe

Sicherheit:
  Das Geheimnis liegt in ~/.google_authenticator (Modus 0400). Es gehoert
  nicht ins Repository und nicht in Screenshots. Die SSH-Einbindung erfolgt
  bewusst manuell, siehe Ausgabe am Ende.
EOF
}

parse_args() {
    while (( $# )); do
        case "$1" in
            --user)       TARGET_USER="${2:?Benutzername fehlt}"; shift 2 ;;
            --force)      FORCE=1; shift ;;
            --skip-test)  DO_TEST=0; shift ;;
            --dry-run)    DRY_RUN=1; shift ;;
            -y|--yes)     ASSUME_YES=1; shift ;;
            -h|--help)    usage; exit 0 ;;
            *)            die "Unbekannte Option: $1 (siehe --help)" ;;
        esac
    done
}

confirm() {
    (( ASSUME_YES || DRY_RUN )) && return 0
    local answer
    read -r -p "TOTP fuer '${TARGET_USER}' einrichten? [j/N] " answer
    [[ "$answer" =~ ^[jJyY]$ ]] || die "Abgebrochen."
}

preflight() {
    (( EUID == 0 )) || die "Bitte mit sudo ausfuehren."
    [[ -n "$TARGET_USER" ]] || die "Kein Benutzer erkannt. Bitte --user NAME angeben."
    getent passwd "$TARGET_USER" >/dev/null \
        || die "Benutzer existiert nicht: $TARGET_USER"
    if [[ "$TARGET_USER" == root ]]; then
        warn "TOTP fuer root ist moeglich, aber fuer den Alltag ungeeignet."
    fi
}

install_packages() {
    local missing=()
    local pkg
    for pkg in libpam-google-authenticator oathtool pamtester; do
        dpkg -s "$pkg" >/dev/null 2>&1 || missing+=("$pkg")
    done
    if (( ${#missing[@]} == 0 )); then
        log "Pakete bereits installiert: libpam-google-authenticator, oathtool, pamtester"
        return 0
    fi
    log "Paketlisten aktualisieren"
    run env DEBIAN_FRONTEND=noninteractive apt-get update -qq
    log "Pakete installieren: ${missing[*]}"
    run env DEBIAN_FRONTEND=noninteractive \
        apt-get install -y --no-install-recommends "${missing[@]}"
}

secret_file() {
    local home
    home="$(getent passwd "$TARGET_USER" | cut -d: -f6)"
    printf '%s/.google_authenticator' "$home"
}

generate_secret() {
    local file="$1"
    if [[ -s "$file" ]] && (( ! FORCE )); then
        log "Geheimnis existiert bereits: ${file} (mit --force neu erzeugen)"
        return 0
    fi

    if (( DRY_RUN )); then
        log "[dry-run] TOTP-Geheimnis fuer ${TARGET_USER} erzeugen: ${file}"
        return 0
    fi

    log "TOTP-Geheimnis erzeugen (30 Sekunden, 6 Stellen, 3 Fehlversuche erlaubt)"
    sudo -u "$TARGET_USER" google-authenticator \
        -t -d -f -C -q -r 3 -R 30 -w 3 -e 5 < /dev/null
    chown "$TARGET_USER":"$(id -gn "$TARGET_USER")" "$file"
    chmod 0400 "$file"
    log "geschrieben: ${file} (Modus 0400)"

    local secret label
    secret="$(head -1 "$file")"
    label="${TARGET_USER}@$(hostname)"
    cat <<EOF

  Einmalige Anzeige des otpauth-Links (jetzt in der Authenticator-App erfassen):
  otpauth://totp/${label}?secret=${secret}&issuer=Linux-Labor&algorithm=SHA1&digits=6&period=30

  Notfallcodes stehen in ${file} (Zeilen 3-7). Nicht weitergeben.
EOF
}

install_pam_test() {
    local file="$1"
    if (( DRY_RUN )); then
        log "[dry-run] PAM-Testdienst ${PAM_TEST_SERVICE} schreiben"
        return 0
    fi
    cat > "$PAM_TEST_SERVICE" <<EOF
# Verwaltet von setup-2fa.sh - nur fuer den lokalen Nachweis mit pamtester.
# Kein Dienst nutzt diesen Stack; er ist bewusst nicht in sshd eingebunden.
auth required pam_google_authenticator.so secret=${file}
account required pam_permit.so
EOF
    chmod 0644 "$PAM_TEST_SERVICE"
    log "geschrieben: ${PAM_TEST_SERVICE}"
}

pam_test() {
    local file="$1"
    if (( ! DO_TEST )); then
        log "PAM-Test uebersprungen (--skip-test)"
        return 0
    fi
    if (( DRY_RUN )); then
        log "[dry-run] pamtester ga-test ${TARGET_USER} authenticate"
        return 0
    fi

    local secret code
    secret="$(head -1 "$file")"
    code="$(oathtool --totp -b "$secret")"

    log "Positiver Test: gueltiger Code wird erwartet"
    if printf '%s\n' "$code" | pamtester ga-test "$TARGET_USER" authenticate; then
        log "gueltiger Code akzeptiert"
    else
        die "gueltiger Code wurde abgelehnt. PAM-Konfiguration pruefen."
    fi

    log "Negativer Test: falscher Code muss abgelehnt werden"
    if printf '%s\n' 000000 | pamtester ga-test "$TARGET_USER" authenticate >/dev/null 2>&1; then
        die "falscher Code wurde akzeptiert. Konfiguration ist unsicher."
    else
        log "falscher Code abgelehnt"
    fi
}

summary() {
    cat <<'EOF'

Einbindung in SSH (bewusst manuell, nicht automatisch gesetzt)
  1. /etc/pam.d/sshd ergaenzen - als erste auth-Zeile:
       auth required pam_google_authenticator.so nullok
  2. /etc/ssh/sshd_config.d/50-2fa.conf anlegen:
       KbdInteractiveAuthentication yes
       AuthenticationMethods publickey,keyboard-interactive
  3. Vor dem Schliessen der Sitzung testen:
       sudo sshd -t && sudo systemctl reload ssh
       ssh -p 2222 <benutzer>@<server>   # in einer ZWEITEN Sitzung
  4. Erst danach die alte Sitzung schliessen.

"nullok" laesst Benutzer ohne Geheimnis weiter zu. Wer das nicht will, entfernt
es - dann muessen alle Benutzer vorher mit diesem Skript ausgestattet werden.
EOF
    if [[ -r /proc/version ]] && grep -qi microsoft /proc/version; then
        cat <<'EOF'

Hinweis: In dieser WSL2-Umgebung laeuft kein sshd. Der PAM-Nachweis oben gilt
fuer den lokalen Testdienst "ga-test", nicht fuer einen echten SSH-Login.
EOF
    fi
}

main() {
    parse_args "$@"
    preflight
    confirm

    install_packages
    local file
    file="$(secret_file)"
    generate_secret "$file"
    install_pam_test "$file"
    pam_test "$file"

    log "Fertig."
    summary
}

main "$@"
