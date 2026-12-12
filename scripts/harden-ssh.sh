#!/usr/bin/env bash
#
# harden-ssh.sh - SSH-Baseline fuer Ubuntu/Debian mit Rollback-Schutz
#
# Warum dieses Skript so aufgebaut ist:
#   Ein falsch konfigurierter SSH-Dienst sperrt den Administrator aus.
#   Deshalb gilt hier: erst pruefen, dann schreiben, dann validieren,
#   dann starten - und bei Problemen automatisch zurueckrollen.
#
#   Port 22 bleibt waehrend der Umstellung aktiv. Erst nach erfolgreichem
#   Test wird er mit --finalize entfernt.
#
set -euo pipefail
IFS=$'\n\t'

readonly SSH_DIR=/etc/ssh
readonly DROPIN="${SSH_DIR}/sshd_config.d/99-hardening.conf"
readonly SOCKET_DROPIN=/etc/systemd/system/ssh.socket.d/10-hardening-port.conf
readonly BACKUP_DIR=/var/backups/ssh-hardening
readonly ROLLBACK_BIN=/usr/local/sbin/ssh-hardening-rollback
readonly TIMER_UNIT=ssh-rollback

TARGET_PORT=2222
KEEP_LEGACY_PORT=1
DISABLE_PASSWORD=1
ROLLBACK_MINUTES=10
DRY_RUN=0
ASSUME_YES=0
FINALIZE=0
SOCKET_MODE=0

log()  { local IFS=' '; printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*"; }
warn() { local IFS=' '; printf '[%s] WARNUNG: %s\n' "$(date +%H:%M:%S)" "$*" >&2; }
die()  { local IFS=' '; printf '[%s] FEHLER: %s\n' "$(date +%H:%M:%S)" "$*" >&2; exit 1; }
run()  { local IFS=' '; if (( DRY_RUN )); then printf '  [dry-run] %s\n' "$*"; else "$@"; fi; }

usage() {
    cat <<'EOF'
harden-ssh.sh - SSH haerten (Ubuntu/Debian)

  --port N              Zielport (Standard: 2222)
  --allow-password      Passwort-Anmeldung beibehalten
  --no-legacy-port      Port 22 sofort entfernen (nicht empfohlen)
  --rollback-minutes N  Zeitfenster fuer den Rollback (Standard: 10)
  --finalize            Port 22 entfernen und Rollback-Timer stoppen
  --dry-run             Nur anzeigen, nichts aendern
  -y, --yes             Ohne Rueckfrage ausfuehren
  -h, --help            Diese Hilfe

Sicherheitsnetz:
  Der neue Port wird zusaetzlich geoeffnet, Port 22 bleibt zunaechst aktiv.
  Nach dem Start laeuft ein Timer. Wird die Aenderung nicht mit --finalize
  bestaetigt, stellt das Skript den vorherigen Zustand automatisch wieder her.
EOF
}

parse_args() {
    while (( $# )); do
        case "$1" in
            --port)              TARGET_PORT="${2:?Port fehlt}"; shift 2 ;;
            --allow-password)    DISABLE_PASSWORD=0; shift ;;
            --no-legacy-port)    KEEP_LEGACY_PORT=0; shift ;;
            --rollback-minutes)  ROLLBACK_MINUTES="${2:?Minuten fehlen}"; shift 2 ;;
            --finalize)          FINALIZE=1; shift ;;
            --dry-run)           DRY_RUN=1; shift ;;
            -y|--yes)            ASSUME_YES=1; shift ;;
            -h|--help)           usage; exit 0 ;;
            *)                   die "Unbekannte Option: $1 (siehe --help)" ;;
        esac
    done
}

preflight() {
    (( EUID == 0 )) || die "Bitte mit sudo ausfuehren."
    command -v sshd >/dev/null 2>&1 || [[ -x /usr/sbin/sshd ]] || die "sshd nicht gefunden."
    [[ -d "${SSH_DIR}/sshd_config.d" ]] || die "${SSH_DIR}/sshd_config.d fehlt. Dieses Skript ist fuer Ubuntu/Debian mit Drop-in-Unterstuetzung gedacht."
    command -v systemd-run >/dev/null 2>&1 || die "systemd-run fehlt (wird fuer den Rollback-Timer gebraucht)."

    [[ "$TARGET_PORT" =~ ^[0-9]+$ ]] || die "Port ist keine Zahl: $TARGET_PORT"
    (( TARGET_PORT >= 1 && TARGET_PORT <= 65535 )) || die "Port ausserhalb 1-65535: $TARGET_PORT"

    if systemctl is-active --quiet ssh.socket 2>/dev/null \
       || [[ "$(systemctl is-enabled ssh.socket 2>/dev/null || true)" == "enabled" ]]; then
        SOCKET_MODE=1
    fi

    local login_user="${SUDO_USER:-root}"
    local home_dir auth_keys
    home_dir="$(getent passwd "$login_user" | cut -d: -f6)"
    auth_keys="${home_dir}/.ssh/authorized_keys"
    if (( DISABLE_PASSWORD )) && [[ ! -s "$auth_keys" ]]; then
        die "Kein SSH-Key fuer '${login_user}' (${auth_keys}). Passwort-Anmeldung zu deaktivieren wuerde dich aussperren. Richte zuerst einen Key ein oder nutze --allow-password."
    fi

    local conflicts
    conflicts="$(grep -RlsE '^[[:space:]]*Port[[:space:]]' \
        "$SSH_DIR/sshd_config" "$SSH_DIR/sshd_config.d" 2>/dev/null \
        | grep -vF "$DROPIN" || true)"
    if [[ -n "$conflicts" ]]; then
        warn "Weitere Port-Definitionen gefunden (erste gewinnt):"
        printf '         %s\n' $conflicts
    fi

    log "Zielport: ${TARGET_PORT}"
    if (( FINALIZE )); then
        log "Modus: Finalisieren - Port 22 wird entfernt"
    else
        log "Port 22 bleibt aktiv: $( (( KEEP_LEGACY_PORT )) && echo ja || echo nein )"
    fi
    log "Passwort-Anmeldung: $( (( DISABLE_PASSWORD )) && echo nein || echo ja )"
    log "Startweg: $( (( SOCKET_MODE )) && echo 'ssh.socket (Socket-Aktivierung)' || echo 'ssh.service' )"
}

confirm() {
    (( ASSUME_YES || DRY_RUN )) && return 0
    local answer
    read -r -p "Aenderungen jetzt anwenden? [j/N] " answer
    [[ "$answer" =~ ^[jJyY]$ ]] || die "Abgebrochen."
}

vendor_dir() {
    printf '%s' "${SSH_DIR}/sshd_config.d"
}

dropin_content() {
    local pw=no
    (( DISABLE_PASSWORD )) || pw=yes
    printf '%s\n' \
        "# Verwaltet von harden-ssh.sh - $(date -Iseconds)" \
        "# Manueller Rueckfall: sudo ${ROLLBACK_BIN}" \
        "Port ${TARGET_PORT}"
    if (( KEEP_LEGACY_PORT )); then
        printf '%s\n' "Port 22"
    fi
    printf '%s\n' \
        "PermitRootLogin no" \
        "PasswordAuthentication ${pw}" \
        "KbdInteractiveAuthentication no" \
        "PubkeyAuthentication yes" \
        "PermitEmptyPasswords no" \
        "MaxAuthTries 3" \
        "LoginGraceTime 30" \
        "ClientAliveInterval 300" \
        "ClientAliveCountMax 2" \
        "X11Forwarding no"
}

socket_content() {
    printf '%s\n' \
        "# Verwaltet von harden-ssh.sh" \
        "[Socket]" \
        "ListenStream=" \
        "ListenStream=${TARGET_PORT}"
    if (( KEEP_LEGACY_PORT )); then
        printf '%s\n' "ListenStream=22"
    fi
}

backup_state() {
    if (( DRY_RUN )); then
        log "[dry-run] Sicherung nach ${BACKUP_DIR} ueberspringen"
        return 0
    fi
    install -d -m 0700 "$BACKUP_DIR"
    rm -f "$BACKUP_DIR/99-hardening.conf" "$BACKUP_DIR/10-hardening-port.conf"
    if [[ -f "$DROPIN" ]]; then
        cp -a "$DROPIN" "$BACKUP_DIR/99-hardening.conf"
        log "Sicherung: ${DROPIN}"
    fi
    if [[ -f "$SOCKET_DROPIN" ]]; then
        cp -a "$SOCKET_DROPIN" "$BACKUP_DIR/10-hardening-port.conf"
        log "Sicherung: ${SOCKET_DROPIN}"
    fi
}

write_config() {
    local dir
    dir="$(vendor_dir)"
    if (( DRY_RUN )); then
        log "[dry-run] ${dir}/99-hardening.conf:"
        dropin_content | sed 's/^/         /'
    else
        install -d -m 0755 "$dir"
        dropin_content > "$DROPIN"
        chmod 0644 "$DROPIN"
        log "geschrieben: ${DROPIN}"
    fi

    if (( SOCKET_MODE )); then
        if (( DRY_RUN )); then
            log "[dry-run] ${SOCKET_DROPIN}:"
            socket_content | sed 's/^/         /'
        else
            install -d -m 0755 "$(dirname "$SOCKET_DROPIN")"
            socket_content > "$SOCKET_DROPIN"
            chmod 0644 "$SOCKET_DROPIN"
            log "geschrieben: ${SOCKET_DROPIN}"
        fi
    fi
}

install_rollback() {
    if (( DRY_RUN )); then
        log "[dry-run] Rollback-Helfer und Timer wuerden installiert"
        return 0
    fi
    cat > "$ROLLBACK_BIN" <<'ROLLBACK'
#!/usr/bin/env bash
# Automatisch erzeugt von harden-ssh.sh
set -euo pipefail

BACKUP_DIR=/var/backups/ssh-hardening
DROPIN=/etc/ssh/sshd_config.d/99-hardening.conf
SOCKET_DROPIN=/etc/systemd/system/ssh.socket.d/10-hardening-port.conf

restore() {
    if [[ -f "$1" ]]; then
        cp -a "$1" "$2"
    else
        rm -f "$2"
    fi
}

restore "${BACKUP_DIR}/99-hardening.conf" "$DROPIN"
restore "${BACKUP_DIR}/10-hardening-port.conf" "$SOCKET_DROPIN"

systemctl daemon-reload
if systemctl is-enabled --quiet ssh.socket 2>/dev/null; then
    systemctl restart ssh.socket
else
    systemctl restart ssh
fi

logger -t ssh-hardening "Rollback ausgefuehrt (Konfiguration wiederhergestellt)"
echo "Rollback ausgefuehrt: vorherige SSH-Konfiguration ist wieder aktiv."
ROLLBACK
    chmod 0755 "$ROLLBACK_BIN"
    log "Rollback-Helfer: ${ROLLBACK_BIN}"

    systemctl stop "${TIMER_UNIT}.timer" 2>/dev/null || true
    systemctl reset-failed "${TIMER_UNIT}.timer" "${TIMER_UNIT}.service" 2>/dev/null || true
    systemd-run --unit="$TIMER_UNIT" --on-active="${ROLLBACK_MINUTES}min" \
        "$ROLLBACK_BIN" >/dev/null
    log "Rollback-Timer aktiv: ${ROLLBACK_MINUTES} Minuten (${TIMER_UNIT}.timer)"
}

validate_config() {
    if (( DRY_RUN )); then
        log "[dry-run] sshd -t uebersprungen"
        return 0
    fi
    if ! sshd -t; then
        die "sshd -t meldet Fehler. Es wurde nichts neu gestartet."
    fi
    log "sshd -t: Konfiguration syntaktisch gueltig"
}

apply_config() {
    if (( SOCKET_MODE )); then
        run systemctl daemon-reload
        run systemctl restart ssh.socket
    else
        run systemctl restart ssh
    fi
}

listening_ports() {
    ss -ltnH 2>/dev/null | awk '{print $4}' | sed 's/.*[:.]//' | sort -un
}

wait_for_port() {
    local port="$1" tries=20
    while (( tries > 0 )); do
        if listening_ports | grep -qx "$port"; then
            return 0
        fi
        sleep 0.5
        tries=$(( tries - 1 ))
    done
    return 1
}

finalize() {
    KEEP_LEGACY_PORT=0
    log "Finalisieren: Port 22 wird entfernt."
    backup_state
    write_config
    validate_config
    apply_config

    if (( ! DRY_RUN )); then
        systemctl stop "${TIMER_UNIT}.timer" 2>/dev/null || true
    fi

    wait_for_port "$TARGET_PORT" || die "sshd lauscht nicht auf ${TARGET_PORT}."
    if listening_ports | grep -qx 22; then
        warn "sshd lauscht weiterhin auf Port 22 - andere Konfiguration pruefen."
    else
        log "Port 22 ist geschlossen. Aktiv: ${TARGET_PORT}"
    fi
    log "Rollback-Timer gestoppt. Aenderung ist dauerhaft."
}

summary() {
    cat <<EOF

Naechste Schritte
  1. In einer ZWEITEN Sitzung testen (alte Sitzung nicht schliessen):
       ssh -p ${TARGET_PORT} ${SUDO_USER:-root}@<server-ip>
  2. Wenn der Login funktioniert, dauerhaft uebernehmen:
       sudo $0 --finalize --port ${TARGET_PORT}
  3. Firewall anpassen (Port ${TARGET_PORT} erlauben, Port 22 schliessen):
       sudo ./scripts/harden-firewall.sh --ssh-port ${TARGET_PORT} --close-legacy

Ohne Schritt 2 wird die Aenderung nach ${ROLLBACK_MINUTES} Minuten automatisch
zurueckgenommen.
EOF
}

main() {
    parse_args "$@"
    preflight

    if (( FINALIZE )); then
        finalize
        exit 0
    fi

    confirm
    backup_state
    write_config
    validate_config
    apply_config

    if (( ! DRY_RUN )); then
        if ! wait_for_port "$TARGET_PORT"; then
            warn "sshd lauscht nicht auf ${TARGET_PORT} - Rollback wird ausgefuehrt."
            "$ROLLBACK_BIN"
            die "Start fehlgeschlagen, vorheriger Zustand wiederhergestellt."
        fi
        install_rollback
    fi

    log "Fertig. Port ${TARGET_PORT} aktiv$( (( KEEP_LEGACY_PORT )) && echo ', Port 22 ebenfalls' )."
    summary
}

main "$@"
