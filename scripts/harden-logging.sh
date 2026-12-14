#!/usr/bin/env bash
#
# harden-logging.sh - Auditierung und Dateiintegritaet (Ubuntu/Debian)
#
# Richtet auditd mit eigenen Regeln und AIDE mit einer schlanken Baseline ein.
# Beide Dienste ergaenzen sich:
#   auditd  - protokolliert sicherheitsrelevante Ereignisse zur Laufzeit
#   AIDE    - erkennt nachtraegliche Aenderungen an Dateien und Rechten
#
# Das Skript ist idempotent und aendert nichts an SSH, Firewall oder Benutzern.
#
set -euo pipefail
IFS=$'\n\t'

readonly SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
readonly REPO_DIR="$(dirname -- "$SCRIPT_DIR")"
readonly AUDIT_SRC="${REPO_DIR}/config/audit/99-hardening.rules"
readonly AIDE_SRC="${REPO_DIR}/config/aide/aide-lab.conf"
readonly AUDIT_DST=/etc/audit/rules.d/99-hardening.rules
readonly AUDITD_CONF=/etc/audit/auditd.conf
readonly AIDE_CONF=/etc/aide/aide-lab.conf
readonly AIDE_DB=/var/lib/aide/aide-lab.db

DRY_RUN=0
ASSUME_YES=0
REINIT_AIDE=0
SKIP_UPGRADE=0
VERIFY_FAILED=0

log()  { local IFS=' '; printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*"; }
warn() { local IFS=' '; printf '[%s] WARNUNG: %s\n' "$(date +%H:%M:%S)" "$*" >&2; }
die()  { local IFS=' '; printf '[%s] FEHLER: %s\n' "$(date +%H:%M:%S)" "$*" >&2; exit 1; }
run()  { local IFS=' '; if (( DRY_RUN )); then printf '  [dry-run] %s\n' "$*"; else "$@"; fi; }

usage() {
    cat <<'EOF'
harden-logging.sh - auditd und AIDE einrichten (Ubuntu/Debian)

  --reinit-aide     AIDE-Datenbank neu erzeugen (z. B. nach genehmigten Updates)
  --no-upgrade      Paketlisten aktualisieren, aber keine Upgrades installieren
  --dry-run         Nur anzeigen, nichts aendern
  -y, --yes         Ohne Rueckfrage ausfuehren
  -h, --help        Diese Hilfe

Hinweis:
  `-e 2` in den Audit-Regeln macht sie bis zum naechsten Neustart
  unveraenderlich. Das ist gewollt, bedeutet aber: Aenderungen an den Regeln
  werden erst nach einem Reboot wirksam.
EOF
}

parse_args() {
    while (( $# )); do
        case "$1" in
            --reinit-aide) REINIT_AIDE=1; shift ;;
            --no-upgrade)  SKIP_UPGRADE=1; shift ;;
            --dry-run)     DRY_RUN=1; shift ;;
            -y|--yes)      ASSUME_YES=1; shift ;;
            -h|--help)     usage; exit 0 ;;
            *)             die "Unbekannte Option: $1 (siehe --help)" ;;
        esac
    done
}

confirm() {
    (( ASSUME_YES || DRY_RUN )) && return 0
    local answer
    read -r -p "auditd und AIDE jetzt einrichten? [j/N] " answer
    [[ "$answer" =~ ^[jJyY]$ ]] || die "Abgebrochen."
}

is_wsl() {
    [[ -r /proc/version ]] && grep -qi microsoft /proc/version
}

kernel_has_audit() {
    auditctl -s >/dev/null 2>&1
}

install_packages() {
    local missing=()
    local pkg
    for pkg in auditd audispd-plugins aide aide-common; do
        dpkg -s "$pkg" >/dev/null 2>&1 || missing+=("$pkg")
    done
    if (( ${#missing[@]} == 0 )); then
        log "Pakete bereits installiert: auditd, audispd-plugins, aide, aide-common"
        return 0
    fi
    log "Paketlisten aktualisieren"
    run env DEBIAN_FRONTEND=noninteractive apt-get update -qq
    if (( ! SKIP_UPGRADE )); then
        log "Sicherheitsupdates installieren (kann einige Minuten dauern)"
        run env DEBIAN_FRONTEND=noninteractive \
            apt-get -y -o Dpkg::Options::=--force-confdef \
            -o Dpkg::Options::=--force-confold upgrade
    fi
    log "Pakete installieren: ${missing[*]}"
    run env DEBIAN_FRONTEND=noninteractive \
        apt-get install -y --no-install-recommends "${missing[@]}"
}

set_auditd_option() {
    local key="$1" value="$2" current
    current="$(awk -F= -v k="$key" '
        $1 ~ "^[[:space:]]*" k "[[:space:]]*$" {
            v = $2
            gsub(/^[[:space:]]+|[[:space:]]+$/, "", v)
            print v
            exit
        }' "$AUDITD_CONF" 2>/dev/null || true)"
    if [[ "$current" == "$value" ]]; then
        log "${key} = ${value} (unveraendert)"
        return 0
    fi
    if (( DRY_RUN )); then
        log "[dry-run] ${AUDITD_CONF}: ${key} = ${value}"
        return 0
    fi
    if grep -qE "^[[:space:]]*${key}[[:space:]]*=" "$AUDITD_CONF"; then
        sed -i -E "s|^[[:space:]]*${key}[[:space:]]*=.*|${key} = ${value}|" "$AUDITD_CONF"
    else
        printf '%s = %s\n' "$key" "$value" >> "$AUDITD_CONF"
    fi
}

configure_auditd() {
    log "Audit-Regeln installieren"
    [[ -r "$AUDIT_SRC" ]] || die "Regeldatei fehlt: ${AUDIT_SRC}"
    local rules_changed=1

    if (( DRY_RUN )); then
        log "[dry-run] ${AUDIT_SRC} -> ${AUDIT_DST}"
        sed 's/^/         /' "$AUDIT_SRC"
    else
        install -d -m 0750 /etc/audit/rules.d
        if [[ -f "$AUDIT_DST" ]] && cmp -s "$AUDIT_SRC" "$AUDIT_DST"; then
            chown root:root "$AUDIT_DST"
            chmod 0640 "$AUDIT_DST"
            rules_changed=0
            log "unveraendert: ${AUDIT_DST}"
        else
            install -D -m 0640 -o root -g root "$AUDIT_SRC" "$AUDIT_DST"
            log "geschrieben: ${AUDIT_DST}"
        fi
    fi

    log "Protokollgroesse und Reaktion auf volle Platte setzen"
    set_auditd_option max_log_file 50
    set_auditd_option num_logs 10
    set_auditd_option space_left_action SYSLOG
    set_auditd_option admin_space_left_action SINGLE
    set_auditd_option disk_full_action SYSLOG
    set_auditd_option disk_error_action SYSLOG

    if (( DRY_RUN )); then
        log "[dry-run] auditd aktivieren und neu starten"
        return 0
    fi

    if ! kernel_has_audit; then
        warn "Der laufende Kernel bietet keine nutzbare Audit-Schnittstelle."
        warn "Das ist typisch fuer WSL2. Regeln liegen bereit, auditd kann hier"
        warn "aber nicht starten. Auf einer echten VM/Server-Installation startet"
        warn "der Dienst mit denselben Dateien."
        return 0
    fi

    systemctl enable auditd >/dev/null 2>&1 || true

    # Ein laufender Dienst sagt nichts darueber aus, ob die Regeln angekommen sind.
    # Deshalb wird die tatsaechlich geladene Regelmenge gegen die Datei geprueft.
    local expected loaded enabled i
    expected="$(grep -cE '^-(w|a) ' "$AUDIT_DST" || true)"

    if (( rules_changed )) || ! systemctl is-active --quiet auditd; then
        if ! systemctl restart auditd; then
            warn "auditd konnte nicht gestartet werden. journalctl -u auditd pruefen."
            VERIFY_FAILED=1
            return 0
        fi
    else
        log "Regeln unveraendert, auditd laeuft bereits"
    fi

    # augenrules laedt die Regeln erst kurz nach dem Dienststart. Ohne Wartezeit
    # meldet das Skript sonst falsche Zahlen (beobachtet auf einer echten VM).
    for i in $(seq 1 20); do
        loaded="$(auditctl -l 2>/dev/null | grep -cE '^-(w|a) ' || true)"
        enabled="$(auditctl -s 2>/dev/null | awk '$1 == "enabled" {print $2; exit}')"
        if [[ "${loaded}" == "${expected}" && "${enabled:-}" == "2" ]]; then
            log "auditd laeuft: ${loaded}/${expected} Regeln geladen, enabled=2"
            return 0
        fi
        sleep 1
    done

    warn "Nach 20s: ${loaded:-0} von ${expected} Regeln geladen, enabled=${enabled:-unbekannt}"
    warn "Diagnose: sudo auditctl -R ${AUDIT_DST}; journalctl -u audit-rules.service"
    warn "Bei enabled=2 sind Aenderungen erst nach einem Neustart moeglich."
    VERIFY_FAILED=1
}

configure_aide() {
    log "AIDE-Konfiguration installieren"
    [[ -r "$AIDE_SRC" ]] || die "AIDE-Konfiguration fehlt: ${AIDE_SRC}"

    if (( DRY_RUN )); then
        log "[dry-run] ${AIDE_SRC} -> ${AIDE_CONF}"
        log "[dry-run] AIDE-Datenbank: ${AIDE_DB}"
        return 0
    fi

    [[ -s "$AIDE_SRC" ]] || die "AIDE-Konfiguration ist leer oder fehlt: ${AIDE_SRC}"

    install -d -m 0755 /etc/aide
    if [[ -f "$AIDE_CONF" ]] && cmp -s "$AIDE_SRC" "$AIDE_CONF"; then
        chown root:root "$AIDE_CONF"
        chmod 0644 "$AIDE_CONF"
        log "unveraendert: ${AIDE_CONF}"
    else
        install -m 0644 -o root -g root "$AIDE_SRC" "$AIDE_CONF"
        sync
        if [[ ! -s "$AIDE_CONF" ]] || ! cmp -s "$AIDE_SRC" "$AIDE_CONF"; then
            die "AIDE-Konfiguration wurde nicht korrekt nach ${AIDE_CONF} geschrieben."
        fi
        log "geschrieben: ${AIDE_CONF}"
    fi

    if ! aide --config "$AIDE_CONF" --config-check >/dev/null 2>&1; then
        die "AIDE meldet einen Fehler in ${AIDE_CONF} (aide -D -c ${AIDE_CONF})."
    fi
    log "AIDE-Konfiguration syntaktisch gueltig"

    install -d -m 0700 -o root -g root /var/lib/aide

    if [[ -f "$AIDE_DB" ]] && (( ! REINIT_AIDE )); then
        log "vorhandene Datenbank bleibt erhalten: ${AIDE_DB}"
    else
        log "AIDE-Baseline erzeugen (nur Systempfade, dauert wenige Sekunden)"
        aide --config "$AIDE_CONF" --init >/dev/null
        mv -f "${AIDE_DB}.new" "$AIDE_DB"
        chmod 0600 "$AIDE_DB"
        log "Baseline erzeugt: ${AIDE_DB}"
    fi

    systemctl enable --now dailyaidecheck.timer >/dev/null 2>&1 \
        && log "taegliche AIDE-Pruefung aktiv (dailyaidecheck.timer)" \
        || warn "dailyaidecheck.timer nicht aktiviert. Manuell pruefen: aide --config ${AIDE_CONF} --check"
}

summary() {
    cat <<EOF

Naechste Schritte
  1. Audit-Regeln pruefen (auf einem echten Kernel):
       sudo auditctl -l
  2. Absichtliche Aenderung testen:
       sudo touch /etc/aide-test && sudo aide --config ${AIDE_CONF} --check
       sudo rm -f /etc/aide-test
  3. AIDE-Bericht liegt unter /var/log/aide/ (dailyaidecheck).
EOF
    if is_wsl; then
        cat <<'EOF'

WSL2-Hinweis
  Dieser Kernel hat keine funktionierende Audit-Schnittstelle. Die Regeln und
  die AIDE-Baseline sind installiert, auditd bleibt hier aber inaktiv. Die
  Pruefung des Dienstes erfolgt auf einer VM oder einem echten Server.
EOF
    fi
}

main() {
    (( EUID == 0 )) || die "Bitte mit sudo ausfuehren."
    parse_args "$@"
    confirm

    install_packages
    configure_auditd
    configure_aide

    log "Fertig."
    summary

    if (( VERIFY_FAILED )); then
        die "Pruefung fehlgeschlagen - siehe Warnungen oben."
    fi
}

main "$@"
