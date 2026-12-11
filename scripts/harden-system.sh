#!/usr/bin/env bash
#
# harden-system.sh - System-Baseline: Updates, Kernel-Parameter, Zeitsync
#
# Bewusst zurueckhaltend: keine Deinstallation von Diensten, keine
# Aenderung an Netzwerkadressen. Jede Aenderung ist umkehrbar.
#
set -euo pipefail
IFS=$'\n\t'

readonly SYSCTL_FILE=/etc/sysctl.d/99-hardening.conf
readonly AUTO_UPGRADES=/etc/apt/apt.conf.d/20auto-upgrades

DO_UPGRADE=1
DRY_RUN=0
ASSUME_YES=0

log()  { local IFS=' '; printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*"; }
warn() { local IFS=' '; printf '[%s] WARNUNG: %s\n' "$(date +%H:%M:%S)" "$*" >&2; }
die()  { local IFS=' '; printf '[%s] FEHLER: %s\n' "$(date +%H:%M:%S)" "$*" >&2; exit 1; }
run()  { local IFS=' '; if (( DRY_RUN )); then printf '  [dry-run] %s\n' "$*"; else "$@"; fi; }

usage() {
    cat <<'EOF'
harden-system.sh - System-Baseline (Ubuntu/Debian)

  --no-upgrade    Paketlisten aktualisieren, aber keine Upgrades installieren
  --dry-run       Nur anzeigen
  -y, --yes       Ohne Rueckfrage
  -h, --help      Hilfe
EOF
}

parse_args() {
    while (( $# )); do
        case "$1" in
            --no-upgrade) DO_UPGRADE=0; shift ;;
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
    read -r -p "System-Baseline jetzt anwenden? [j/N] " answer
    [[ "$answer" =~ ^[jJyY]$ ]] || die "Abgebrochen."
}

install_updates() {
    log "Paketlisten aktualisieren"
    run env DEBIAN_FRONTEND=noninteractive apt-get update -qq

    if (( DO_UPGRADE )); then
        if [[ -z "${DEBIAN_FRONTEND:-}" ]]; then
            export DEBIAN_FRONTEND=noninteractive
        fi
        log "Sicherheitsupdates installieren (kann einige Minuten dauern)"
        run apt-get -y -o Dpkg::Options::=--force-confdef \
            -o Dpkg::Options::=--force-confold upgrade
    else
        log "Upgrades uebersprungen (--no-upgrade)"
    fi
}

configure_unattended_upgrades() {
    log "Automatische Sicherheitsupdates konfigurieren"
    if ! dpkg -s unattended-upgrades >/dev/null 2>&1; then
        run apt-get install -y unattended-upgrades
    fi
    if (( DRY_RUN )); then
        log "[dry-run] ${AUTO_UPGRADES} aktivieren"
        return 0
    fi
    cat > "$AUTO_UPGRADES" <<'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT::Periodic::AutocleanInterval "7";
EOF
    chmod 0644 "$AUTO_UPGRADES"
    systemctl enable --now unattended-upgrades >/dev/null 2>&1 || true
    log "geschrieben: ${AUTO_UPGRADES}"
}

sysctl_content() {
    cat <<'EOF'
# Verwaltet von harden-system.sh
# Reverse-Path-Filter: verwirft Pakete mit gefaelschter Quelladresse
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
# Keine ICMP-Redirects annehmen (Router-Manipulation)
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.secure_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
# Keine Quell-Routen und keine Router-Advertisements
net.ipv4.conf.all.accept_source_route = 0
net.ipv6.conf.all.accept_ra = 0
# Gefaelschte Pakete protokollieren
net.ipv4.conf.all.log_martians = 1
# Schutz gegen SYN-Flood
net.ipv4.tcp_syncookies = 1
# Keine Antwort auf Broadcast-Ping (Smurf-Amplification)
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1
# Speicher-Adresslayout randomisieren (ASLR)
kernel.randomize_va_space = 2
EOF
}

configure_sysctl() {
    log "Kernel-Parameter setzen"
    if (( DRY_RUN )); then
        log "[dry-run] ${SYSCTL_FILE}:"
        sysctl_content | sed 's/^/         /'
        return 0
    fi
    install -d -m 0755 "$(dirname "$SYSCTL_FILE")"
    sysctl_content > "$SYSCTL_FILE"
    chmod 0644 "$SYSCTL_FILE"

    if ! sysctl -q -p "$SYSCTL_FILE"; then
        warn "Einige Parameter konnten nicht gesetzt werden (Container oder fehlendes Modul?)."
    fi
    log "geschrieben: ${SYSCTL_FILE}"
}

configure_time_sync() {
    log "Zeitsynchronisation pruefen"
    if systemctl is-active --quiet systemd-timesyncd 2>/dev/null; then
        log "systemd-timesyncd laeuft."
        return 0
    fi
    if command -v chronyc >/dev/null 2>&1; then
        log "chrony ist installiert."
        return 0
    fi
    run systemctl enable --now systemd-timesyncd 2>/dev/null || \
        warn "Keine Zeitsynchronisation aktiv. Kerberos und Logs brauchen korrekte Zeit."
}

main() {
    (( EUID == 0 )) || die "Bitte mit sudo ausfuehren."
    parse_args "$@"
    confirm

    install_updates
    configure_unattended_upgrades
    configure_sysctl
    configure_time_sync

    log "System-Baseline abgeschlossen."
    cat <<'EOF'

Hinweis: Der Reverse-Path-Filter (rp_filter = 1) ist auf Servern mit
asymmetrischem Routing problematisch. In diesem Labor gibt es nur einen
Pfad, daher ist die Einstellung unkritisch.
EOF
}

main "$@"
