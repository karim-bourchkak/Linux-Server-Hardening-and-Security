#!/usr/bin/env bash
#
# verify-hardening.sh - Read-only-Pruefung der Haertungs-Baseline
#
# Aendert nichts. Gibt fuer jede Pruefung OK, WARN oder FAIL aus und
# beendet sich mit Exit-Code 1, sobald mindestens ein FAIL vorliegt.
# Damit ist das Skript in einer Pipeline oder als Cronjob nutzbar.
#
# Mit --only lassen sich einzelne Abschnitte pruefen, z. B. in einer
# Umgebung ohne SSH-Dienst:
#   sudo ./scripts/verify-hardening.sh --only audit,aide,2fa
#
set -uo pipefail
IFS=$'\n\t'

PASS=0
FAIL=0
WARN=0
SECTIONS=""
SSHD_T=""
SSH_PORTS=""

ok()   { local IFS=' '; printf '  [ OK ] %s\n' "$*"; PASS=$(( PASS + 1 )); }
bad()  { local IFS=' '; printf '  [FAIL] %s\n' "$*"; FAIL=$(( FAIL + 1 )); }
warn() { local IFS=' '; printf '  [WARN] %s\n' "$*"; WARN=$(( WARN + 1 )); }
section() { local IFS=' '; printf '\n%s\n' "$*"; }

usage() {
    cat <<'EOF'
verify-hardening.sh - Haertung pruefen (read-only)

  --only A,B        Nur diese Abschnitte pruefen
                    Verfuegbar: ssh, services, firewall, fail2ban,
                                system, audit, aide, 2fa, kernel
  -h, --help        Diese Hilfe
EOF
}

parse_args() {
    while (( $# )); do
        case "$1" in
            --only)   SECTIONS="${2:?Abschnitte fehlen}"; shift 2 ;;
            -h|--help) usage; exit 0 ;;
            *)        printf 'Unbekannte Option: %s\n' "$1" >&2; usage >&2; exit 2 ;;
        esac
    done
}

wanted() {
    [[ -z "$SECTIONS" ]] && return 0
    [[ ",${SECTIONS}," == *",$1,"* ]]
}

ssh_val() {
    awk -v key="$1" '$1 == key { print $2; exit }' <<<"${SSHD_T}"
}

listening_ports() {
    ss -ltnH 2>/dev/null | awk '{print $4}' | sed 's/.*[:.]//' | sort -un
}

check_ssh() {
    section "SSH-Konfiguration"
    if SSHD_T="$(sshd -T 2>&1)"; then
        ok "sshd -t: Syntax gueltig"
    else
        bad "sshd -T meldet Fehler"
        SSHD_T=""
    fi

    if [[ -n "${SSHD_T:-}" ]]; then
        [[ "$(ssh_val permitrootlogin)" == "no" ]] \
            && ok "PermitRootLogin = no" \
            || bad "PermitRootLogin ist '$(ssh_val permitrootlogin)' (erwartet: no)"

        [[ "$(ssh_val passwordauthentication)" == "no" ]] \
            && ok "PasswordAuthentication = no" \
            || warn "PasswordAuthentication ist '$(ssh_val passwordauthentication)' (Passwort-Login erlaubt)"

        [[ "$(ssh_val kbdinteractiveauthentication)" == "no" ]] \
            && ok "KbdInteractiveAuthentication = no" \
            || bad "KbdInteractiveAuthentication erlaubt PAM-Passwort-Login"

        attempts="$(ssh_val maxauthtries)"
        if [[ "$attempts" =~ ^[0-9]+$ ]] && (( attempts <= 3 )); then
            ok "MaxAuthTries = ${attempts}"
        else
            bad "MaxAuthTries = '${attempts}' (erwartet: <= 3)"
        fi

        [[ "$(ssh_val x11forwarding)" == "no" ]] \
            && ok "X11Forwarding = no" \
            || warn "X11Forwarding ist aktiv"

        SSH_PORTS="$(awk '$1 == "port" { print $2 }' <<<"${SSHD_T}" | sort -un)"
        ok "sshd lauscht laut Konfiguration auf: $(tr '\n' ' ' <<<"${SSH_PORTS}")"
    else
        SSH_PORTS=""
    fi
}

check_services() {
    section "Laufende Dienste"
    local ssh_state socket_state open_ports
    ssh_state="$(systemctl is-active ssh 2>/dev/null || true)"
    socket_state="$(systemctl is-active ssh.socket 2>/dev/null || true)"
    if [[ "$ssh_state" == "active" || "$socket_state" == "active" ]]; then
        ok "SSH aktiv (ssh.service: ${ssh_state:-unbekannt}, ssh.socket: ${socket_state:-unbekannt})"
    else
        bad "SSH-Dienst ist nicht aktiv"
    fi

    if [[ "$socket_state" == "active" ]]; then
        ok "Socket-Aktivierung aktiv (ssh.socket) - Ports werden dort gesetzt"
    fi

    open_ports="$(listening_ports | tr '\n' ' ')"
    ok "Offene TCP-Ports: ${open_ports:-keine}"

    if listening_ports | grep -qx 23; then
        bad "Telnet lauscht auf Port 23"
    else
        ok "Kein Telnet auf Port 23"
    fi
}

check_firewall() {
    section "Firewall (UFW)"
    local ufw_status port
    if ! command -v ufw >/dev/null 2>&1; then
        bad "UFW ist nicht installiert"
        return
    fi
    ufw_status="$(ufw status verbose 2>/dev/null || true)"
    grep -q '^Status: active' <<<"$ufw_status" \
        && ok "UFW ist aktiv" \
        || bad "UFW ist nicht aktiv"

    grep -q 'Default: deny (incoming)' <<<"$ufw_status" \
        && ok "Eingehend: deny (Standard)" \
        || bad "Eingehend ist nicht auf deny gesetzt"

    for port in $SSH_PORTS; do
        if grep -qE "^${port}/tcp" <<<"$ufw_status"; then
            ok "UFW erlaubt SSH-Port ${port}/tcp"
        else
            bad "UFW erlaubt SSH-Port ${port}/tcp NICHT (Aussperrung)"
        fi
    done

    if grep -qE '^22/tcp' <<<"$ufw_status"; then
        warn "UFW erlaubt weiterhin Port 22/tcp"
    fi
}

check_fail2ban() {
    section "Fail2ban"
    if ! command -v fail2ban-client >/dev/null 2>&1; then
        warn "Fail2ban ist nicht installiert"
    elif systemctl is-active --quiet fail2ban; then
        if fail2ban-client status sshd >/dev/null 2>&1; then
            ok "Fail2ban aktiv, Jail 'sshd' geladen"
        else
            bad "Fail2ban laeuft, aber Jail 'sshd' fehlt"
        fi
    else
        bad "Fail2ban ist nicht aktiv"
    fi
}

check_system() {
    section "System"
    if dpkg -s unattended-upgrades >/dev/null 2>&1; then
        if [[ -f /etc/apt/apt.conf.d/20auto-upgrades ]] \
           && grep -q 'Unattended-Upgrade "1"' /etc/apt/apt.conf.d/20auto-upgrades; then
            ok "Automatische Sicherheitsupdates aktiv"
        else
            warn "unattended-upgrades installiert, aber nicht aktiviert"
        fi
    else
        warn "unattended-upgrades nicht installiert"
    fi

    if command -v timedatectl >/dev/null 2>&1; then
        if timedatectl show -p NTPSynchronized --value 2>/dev/null | grep -qx yes; then
            ok "Zeit synchronisiert"
        else
            warn "Zeit nicht synchronisiert (Kerberos und Logs leiden darunter)"
        fi
    fi
}

check_audit() {
    section "Auditierung (auditd)"
    local rules_path=/etc/audit/rules.d/99-hardening.rules
    local rules loaded

    if dpkg -s auditd >/dev/null 2>&1; then
        ok "auditd-Paket installiert"
    else
        warn "auditd ist nicht installiert (scripts/harden-logging.sh)"
    fi

    if [[ -r "$rules_path" ]]; then
        rules="$(grep -cE '^(-a|-w|-A|-b|-D|-f|-e)' "$rules_path" || true)"
        ok "Audit-Regeln installiert: ${rules} Direktiven in ${rules_path}"
        if grep -q '^-e 2' "$rules_path"; then
            ok "Regeln sind bis zum Neustart unveraenderlich (-e 2)"
        else
            warn "Regeln sind nicht unveraenderlich (-e 2 fehlt)"
        fi
    else
        warn "Keine eigenen Audit-Regeln (scripts/harden-logging.sh)"
    fi

    if ! command -v auditctl >/dev/null 2>&1; then
        warn "auditctl nicht installiert"
    elif auditctl -s >/dev/null 2>&1; then
        if systemctl is-active --quiet auditd; then
            loaded="$(auditctl -l 2>/dev/null | grep -c '^' || true)"
            ok "auditd aktiv, ${loaded} Regeln geladen"
        else
            bad "auditd ist nicht aktiv (systemctl status auditd)"
        fi
    elif grep -qi microsoft /proc/version 2>/dev/null; then
        warn "Kernel ohne Audit-Schnittstelle (WSL2): Regeln bereit, auditd inaktiv (erwartet)"
    else
        bad "auditctl nicht nutzbar - Kernel-Unterstuetzung oder Dienst pruefen"
    fi
}

check_aide() {
    section "Dateiintegritaet (AIDE)"
    local conf=/etc/aide/aide-lab.conf
    local db=/var/lib/aide/aide-lab.db
    local db_date db_age

    if ! command -v aide >/dev/null 2>&1; then
        warn "AIDE ist nicht installiert (scripts/harden-logging.sh)"
        return
    fi
    if [[ ! -r "$conf" ]]; then
        warn "Keine eigene AIDE-Konfiguration (${conf})"
        return
    fi

    if aide --config "$conf" --config-check >/dev/null 2>&1; then
        ok "AIDE-Konfiguration syntaktisch gueltig"
    else
        bad "AIDE-Konfiguration fehlerhaft: ${conf}"
    fi

    if [[ -r "$db" ]]; then
        db_date="$(date -r "$db" '+%Y-%m-%d %H:%M')"
        db_age=$(( ( $(date +%s) - $(stat -c %Y "$db") ) / 86400 ))
        ok "Baseline vorhanden: ${db} (${db_date})"
        if (( db_age > 7 )); then
            warn "Baseline ist ${db_age} Tage alt - nach Updates neu erzeugen (--reinit-aide)"
        fi
    else
        warn "Keine AIDE-Baseline (${db})"
    fi

    if systemctl is-active --quiet dailyaidecheck.timer 2>/dev/null; then
        ok "Taegliche AIDE-Pruefung aktiv"
    else
        warn "dailyaidecheck.timer nicht aktiv"
    fi
}

check_2fa() {
    section "Zwei-Faktor (TOTP)"
    local pam_test=/etc/pam.d/ga-test
    local secret_path perms

    if ! dpkg -s libpam-google-authenticator >/dev/null 2>&1; then
        warn "libpam-google-authenticator ist nicht installiert (scripts/setup-2fa.sh)"
        return
    fi
    ok "PAM-Modul pam_google_authenticator installiert"

    secret_path="$(sed -n 's/.*secret=\([^ ]*\).*/\1/p' "$pam_test" 2>/dev/null | head -1)"
    if [[ -n "$secret_path" && -s "$secret_path" ]]; then
        perms="$(stat -c '%a' "$secret_path")"
        if [[ "$perms" == "400" ]]; then
            ok "Geheimnis vorhanden: ${secret_path} (Modus 0400)"
        else
            bad "Geheimnis hat Modus ${perms} (erwartet 0400): ${secret_path}"
        fi
    else
        warn "Kein TOTP-Geheimnis hinterlegt (scripts/setup-2fa.sh --user NAME)"
    fi

    if [[ -r "$pam_test" ]] && grep -q pam_google_authenticator "$pam_test"; then
        ok "Lokaler PAM-Testdienst 'ga-test' vorhanden"
    else
        warn "PAM-Testdienst 'ga-test' fehlt (scripts/setup-2fa.sh)"
    fi

    if grep -Rqs pam_google_authenticator /etc/pam.d/sshd 2>/dev/null; then
        ok "TOTP ist in /etc/pam.d/sshd eingebunden"
    else
        warn "TOTP nicht in sshd eingebunden - bewusst manuelle Einbindung"
    fi
}

check_sysctl() {
    local key="$1" want="$2" current
    current="$(sysctl -n "$key" 2>/dev/null || echo '?')"
    if [[ "$current" == "$want" ]]; then
        ok "${key} = ${current}"
    else
        bad "${key} = ${current} (erwartet: ${want})"
    fi
}

check_kernel() {
    section "Kernel-Parameter"
    check_sysctl net.ipv4.tcp_syncookies 1
    check_sysctl net.ipv4.conf.all.accept_redirects 0
    check_sysctl net.ipv4.conf.all.accept_source_route 0
    check_sysctl net.ipv4.conf.all.log_martians 1
    check_sysctl kernel.randomize_va_space 2
}

main() {
    parse_args "$@"

    wanted ssh      && check_ssh
    wanted services && check_services
    wanted firewall && check_firewall
    wanted fail2ban && check_fail2ban
    wanted system   && check_system
    wanted audit    && check_audit
    wanted aide     && check_aide
    wanted 2fa      && check_2fa
    wanted kernel   && check_kernel

    printf '\nErgebnis: %d OK, %d WARN, %d FAIL\n' "$PASS" "$WARN" "$FAIL"
    (( FAIL == 0 )) || exit 1
}

main "$@"
