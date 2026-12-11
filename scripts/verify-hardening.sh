#!/usr/bin/env bash
#
# verify-hardening.sh - Read-only-Pruefung der SSH-/Firewall-Baseline
#
# Aendert nichts. Gibt fuer jede Pruefung OK, WARN oder FAIL aus und
# beendet sich mit Exit-Code 1, sobald mindestens ein FAIL vorliegt.
# Damit ist das Skript in einer Pipeline oder als Cronjob nutzbar.
#
set -uo pipefail
IFS=$'\n\t'

PASS=0
FAIL=0
WARN=0

ok()   { local IFS=' '; printf '  [ OK ] %s\n' "$*"; PASS=$(( PASS + 1 )); }
bad()  { local IFS=' '; printf '  [FAIL] %s\n' "$*"; FAIL=$(( FAIL + 1 )); }
warn() { local IFS=' '; printf '  [WARN] %s\n' "$*"; WARN=$(( WARN + 1 )); }
section() { local IFS=' '; printf '\n%s\n' "$*"; }

ssh_val() {
    awk -v key="$1" '$1 == key { print $2; exit }' <<<"${SSHD_T}"
}

listening_ports() {
    ss -ltnH 2>/dev/null | awk '{print $4}' | sed 's/.*[:.]//' | sort -un
}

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

section "Laufende Dienste"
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

OPEN_PORTS="$(listening_ports | tr '\n' ' ')"
ok "Offene TCP-Ports: ${OPEN_PORTS:-keine}"

if listening_ports | grep -qx 23; then
    bad "Telnet lauscht auf Port 23"
else
    ok "Kein Telnet auf Port 23"
fi

section "Firewall (UFW)"
if ! command -v ufw >/dev/null 2>&1; then
    bad "UFW ist nicht installiert"
else
    UFW_STATUS="$(ufw status verbose 2>/dev/null || true)"
    grep -q '^Status: active' <<<"$UFW_STATUS" \
        && ok "UFW ist aktiv" \
        || bad "UFW ist nicht aktiv"

    grep -q 'Default: deny (incoming)' <<<"$UFW_STATUS" \
        && ok "Eingehend: deny (Standard)" \
        || bad "Eingehend ist nicht auf deny gesetzt"

    for port in $SSH_PORTS; do
        if grep -qE "^${port}/tcp" <<<"$UFW_STATUS"; then
            ok "UFW erlaubt SSH-Port ${port}/tcp"
        else
            bad "UFW erlaubt SSH-Port ${port}/tcp NICHT (Aussperrung)"
        fi
    done

    if grep -qE '^22/tcp' <<<"$UFW_STATUS"; then
        warn "UFW erlaubt weiterhin Port 22/tcp"
    fi
fi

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

check_sysctl() {
    local key="$1" want="$2" current
    current="$(sysctl -n "$key" 2>/dev/null || echo '?')"
    if [[ "$current" == "$want" ]]; then
        ok "${key} = ${current}"
    else
        bad "${key} = ${current} (erwartet: ${want})"
    fi
}

section "Kernel-Parameter"
check_sysctl net.ipv4.tcp_syncookies 1
check_sysctl net.ipv4.conf.all.accept_redirects 0
check_sysctl net.ipv4.conf.all.accept_source_route 0
check_sysctl net.ipv4.conf.all.log_martians 1
check_sysctl kernel.randomize_va_space 2

printf '\nErgebnis: %d OK, %d WARN, %d FAIL\n' "$PASS" "$WARN" "$FAIL"
(( FAIL == 0 )) || exit 1
