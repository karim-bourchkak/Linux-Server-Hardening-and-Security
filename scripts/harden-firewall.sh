#!/usr/bin/env bash
#
# harden-firewall.sh - UFW-Regeln und Fail2ban fuer den gehaerteten SSH-Zugang
#
# Grundregel: Der SSH-Port muss ERLAUBT sein, bevor UFW aktiviert wird.
# Genau diese Reihenfolge fehlte in der ersten Version und hat den
# Administrator ausgesperrt.
#
set -euo pipefail
IFS=$'\n\t'

readonly JAIL_FILE=/etc/fail2ban/jail.d/99-ssh-hardening.local

SSH_PORT=""
WITH_HTTP=0
WITH_FAIL2BAN=1
ENABLE_UFW=1
CLOSE_LEGACY=0
DRY_RUN=0
ASSUME_YES=0

log()  { local IFS=' '; printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*"; }
warn() { local IFS=' '; printf '[%s] WARNUNG: %s\n' "$(date +%H:%M:%S)" "$*" >&2; }
die()  { local IFS=' '; printf '[%s] FEHLER: %s\n' "$(date +%H:%M:%S)" "$*" >&2; exit 1; }
run()  { local IFS=' '; if (( DRY_RUN )); then printf '  [dry-run] %s\n' "$*"; else "$@"; fi; }

usage() {
    cat <<'EOF'
harden-firewall.sh - UFW und Fail2ban konfigurieren

  --ssh-port N     Port, der fuer SSH erlaubt wird (Standard: aus sshd -T)
  --with-http      Zusaetzlich 80/tcp und 443/tcp erlauben
  --no-fail2ban    Fail2ban nicht anfassen
  --close-legacy   Regel fuer Port 22 entfernen (nur wenn sshd dort nicht lauscht)
  --no-enable      Regeln setzen, UFW aber nicht aktivieren
  --dry-run        Nur anzeigen
  -y, --yes        Ohne Rueckfrage
  -h, --help       Hilfe
EOF
}

parse_args() {
    while (( $# )); do
        case "$1" in
            --ssh-port)     SSH_PORT="${2:?Port fehlt}"; shift 2 ;;
            --with-http)    WITH_HTTP=1; shift ;;
            --no-fail2ban)  WITH_FAIL2BAN=0; shift ;;
            --close-legacy) CLOSE_LEGACY=1; shift ;;
            --no-enable)    ENABLE_UFW=0; shift ;;
            --dry-run)      DRY_RUN=1; shift ;;
            -y|--yes)       ASSUME_YES=1; shift ;;
            -h|--help)      usage; exit 0 ;;
            *)              die "Unbekannte Option: $1 (siehe --help)" ;;
        esac
    done
}

listening_ports() {
    ss -ltnH 2>/dev/null | awk '{print $4}' | sed 's/.*[:.]//' | sort -un
}

detect_ssh_port() {
    local port
    port="$(sshd -T 2>/dev/null | awk '$1 == "port" { print $2; exit }')"
    printf '%s' "${port:-22}"
}

preflight() {
    (( EUID == 0 )) || die "Bitte mit sudo ausfuehren."

    if [[ -z "$SSH_PORT" ]]; then
        SSH_PORT="$(detect_ssh_port)"
        log "SSH-Port aus sshd -T uebernommen: ${SSH_PORT}"
    fi
    [[ "$SSH_PORT" =~ ^[0-9]+$ ]] || die "Ungueltiger Port: $SSH_PORT"

    if ! command -v ufw >/dev/null 2>&1; then
        log "UFW wird installiert."
        run apt-get update -qq
        run apt-get install -y ufw
    fi

    if ! listening_ports | grep -qx "$SSH_PORT"; then
        die "sshd lauscht nicht auf Port ${SSH_PORT}. Erst harden-ssh.sh ausfuehren - sonst droht Aussperrung."
    fi

    log "SSH-Port: ${SSH_PORT} (lauscht)"
    log "HTTP/HTTPS: $( (( WITH_HTTP )) && echo ja || echo nein )"
    log "Fail2ban: $( (( WITH_FAIL2BAN )) && echo ja || echo nein )"
}

confirm() {
    (( ASSUME_YES || DRY_RUN )) && return 0
    local answer
    read -r -p "Firewall-Regeln jetzt anwenden? [j/N] " answer
    [[ "$answer" =~ ^[jJyY]$ ]] || die "Abgebrochen."
}

configure_ufw() {
    run ufw default deny incoming
    run ufw default allow outgoing
    run ufw allow "${SSH_PORT}/tcp" comment 'SSH (gehaertet)'
    if (( WITH_HTTP )); then
        run ufw allow 80/tcp comment 'HTTP'
        run ufw allow 443/tcp comment 'HTTPS'
    fi

    if (( ENABLE_UFW )) && (( ! DRY_RUN )); then
        # Kontrolle vor dem Aktivieren: Regel muss existieren.
        if ! ufw show added | grep -qE "${SSH_PORT}/tcp"; then
            die "Regel fuer ${SSH_PORT}/tcp fehlt - UFW wird nicht aktiviert."
        fi
        run ufw --force enable
    fi

    if (( CLOSE_LEGACY )); then
        if listening_ports | grep -qx 22; then
            die "sshd lauscht noch auf Port 22. Erst 'harden-ssh.sh --finalize' ausfuehren."
        fi
        if ufw status | grep -qE '^22/tcp'; then
            run ufw delete allow 22/tcp
            log "Regel fuer Port 22 entfernt."
        else
            log "Keine Regel fuer Port 22 vorhanden."
        fi
    fi
}

configure_fail2ban() {
    if ! command -v fail2ban-client >/dev/null 2>&1; then
        log "Fail2ban wird installiert."
        run apt-get install -y fail2ban python3-systemd
    fi

    if (( DRY_RUN )); then
        log "[dry-run] ${JAIL_FILE}:"
        jail_content | sed 's/^/         /'
        return 0
    fi

    install -d -m 0755 "$(dirname "$JAIL_FILE")"
    jail_content > "$JAIL_FILE"
    chmod 0644 "$JAIL_FILE"
    log "geschrieben: ${JAIL_FILE}"

    systemctl enable --now fail2ban >/dev/null 2>&1 || true
    systemctl restart fail2ban

    sleep 2
    if fail2ban-client status sshd >/dev/null 2>&1; then
        log "Fail2ban-Jail 'sshd' aktiv (Port ${SSH_PORT})."
    else
        warn "Jail 'sshd' nicht aktiv - 'journalctl -u fail2ban' pruefen."
    fi
}

jail_content() {
    cat <<EOF
# Verwaltet von harden-firewall.sh
[DEFAULT]
bantime  = 1h
findtime = 10m
maxretry = 4
banaction = ufw
backend = systemd

[sshd]
enabled = true
port = ${SSH_PORT}
# Debian setzt in jail.d/defaults-debian.conf ein veraltetes journalmatch
# (_SYSTEMD_UNIT=ssh.service + _COMM=sshd). Seit OpenSSH 9.8 laeuft jede
# Verbindung als eigener Prozess "sshd-session" und wird davon nicht erfasst.
# Diese Zeile deckt beide Prozessnamen unabhaengig von der systemd-Unit ab.
journalmatch = _COMM=sshd + _COMM=sshd-session
EOF
}

status_report() {
    log "UFW-Status:"
    if (( DRY_RUN )); then
        printf '  [dry-run] ufw status verbose\n'
    else
        ufw status verbose | sed 's/^/         /'
    fi
}

main() {
    parse_args "$@"
    preflight
    confirm
    configure_ufw
    (( WITH_FAIL2BAN )) && configure_fail2ban
    status_report

    cat <<EOF

Naechste Schritte
  - Zugriff aus einer zweiten Sitzung pruefen: ssh -p ${SSH_PORT} <user>@<server-ip>
  - Danach optional Port 22 schliessen:
      sudo $0 --ssh-port ${SSH_PORT} --close-legacy
  - Pruefbericht erzeugen:
      sudo ./scripts/verify-hardening.sh
EOF
}

main "$@"
