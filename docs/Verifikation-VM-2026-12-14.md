# Verifikation auf einer echten VM (14.12.2026)

Dieses Dokument hält den Lauf fest, der die bisherige WSL2-Grenze schließt:
`auditd`, AIDE und TOTP wurden auf einem **echten Linux-Kernel** installiert,
geprüft und mit absichtlichen Änderungen konfrontiert. Alle Ausgaben unten sind
kopierte Konsolenausgaben, keine nachgestellten Werte.

## 1. Umgebung

| Komponente | Wert |
|---|---|
| System | Ubuntu 26.04.1 LTS (VirtualBox 7.2.16) |
| Kernel | `7.0.0-30-generic` (kein WSL-Kernel) |
| Hostname | `bou-server` |
| auditd | `1:4.1.2-1ubuntu0.1` |
| AIDE | `0.19.2-3` |
| PAM-TOTP | `libpam-google-authenticator 20250213-1.11-0.1build1` |
| Ausgangszustand | `auditctl`, `auditd`, `aide`, `pamtester`, `oathtool` **nicht installiert** |

Die VM ist ein Klon der Referenz-VM aus dem Repository. Zugangsdaten und
TOTP-Geheimnis stehen bewusst **nicht** in diesem Repository.

## 2. Ausgangsprüfung

Vor der Installation meldete die VM:

```text
auditctl               FEHLT
auditd                 FEHLT
ausearch               FEHLT
aide                   FEHLT
aideinit               FEHLT
google-authenticator   FEHLT
pamtester              FEHLT

auditd-Status: inactive / nicht aktiv / not-found / nicht enabled
```

Damit ist ausgeschlossen, dass die späteren Treffer aus einer bereits
vorhandenen Installation stammen.

## 3. auditd: Installation, Regeln, Ereignisse

### 3.1 Installation

```text
$ sudo bash scripts/harden-logging.sh -y --no-upgrade
[02:07:06] Audit-Regeln installieren
[02:07:06] geschrieben: /etc/audit/rules.d/99-hardening.rules
[02:07:06] max_log_file = 50 (unveraendert)
...
[02:07:10] auditd laeuft: 20/20 Regeln geladen, enabled=2
[02:07:18] AIDE-Baseline erzeugt: /var/lib/aide/aide-lab.db
Exit-Code: 0
```

`enabled=2` ist der entscheidende Wert: Der Regelsatz ist bis zum nächsten
Neustart unveränderlich. Die Datei enthält 24 Direktiven, davon 20
`-w`/`-a`-Regeln (die übrigen sind `-D`, `-b`, `-f`, `-e`).

### 3.2 Zwei echte Fehler, die erst auf der VM sichtbar wurden

**Fehler A: Zeilenfortsetzung mit `\`.** Die Regeldatei war über mehrere Zeilen
umgebrochen. `auditctl` unterstützt das **nicht**. Ergebnis auf der VM: Nur 9 von
20 Regeln wurden geladen, `audit-rules.service` endete mit `status=1/FAILURE`,
`enabled` blieb `1`. Die Regeln stehen jetzt in je einer Zeile; die Datei
enthält einen entsprechenden Hinweis.

**Fehler B: Wettlauf nach dem Dienstneustart.** Direkt nach
`systemctl restart auditd` meldete das Skript `9 von 20 Regeln`, drei Sekunden
später waren es `20/20` und `enabled=2`. `augenrules` lädt die Regeln also
asynchron. Das Skript wartet nun bis zu 20 Sekunden und schlägt fehl, wenn die
Zahlen nicht stimmen — statt einen falschen Zustand als Erfolg zu melden.

### 3.3 Beweis über einen echten Neustart

Nach `systemctl reboot` (sauberer Shutdown, kein hartes Reset):

```text
audit-rules.service: ActiveState=inactive Result=success ExecMainStatus=0
enabled 2
Geladene -w/-a-Regeln: 20
Datei-Direktiven:      24
journalctl: Finished audit-rules.service - Load Audit Rules.
```

`inactive` ist bei einer Oneshot-Unit korrekt; entscheidend sind
`Result=success` und `ExecMainStatus=0`.

### 3.4 Ausgelöste Ereignisse

```text
key                    Ereignisse in /var/log/audit/audit.log
identity               76
privilege_escalation   1148
sudoers                24
sudo                   12
sshd                   10
ssh_keys               5
auditconfig            18
time-change            10
modules                22
delete                 2584
```

Beispiel `identity` (Absicht: `chmod` auf `/etc/passwd`):

```text
type=PATH ... name=/etc/passwd ... mode=file,640 ... key=identity
type=SYSCALL ... syscall=chmod ... auid=karim uid=root ... comm=chmod
```

Beispiel `privilege_escalation` (Absicht: `sudo` durch `karim`):

```text
type=SYSCALL ... syscall=setuid success=yes ... auid=karim uid=root
              comm=sudo exe=/usr/lib/cargo/bin/sudo key=privilege_escalation
```

### 3.5 Umgebungsbeobachtung: `ausearch` und stdin

Über SSH (stdin ist eine Pipe) blieb `sudo ausearch -k identity` hängen und lief
in ein Timeout (`rc=124`). Mit `--input` oder `</dev/null` lief dieselbe Suche
sofort durch:

```text
ausearch --input /var/log/audit/audit.log -k identity   -> rc=0, 537 Zeilen
aureport --input /var/log/audit/audit.log --key --summary
  369 privilege_escalation | 148 delete | 58 identity | ...
```

Das ist kein Fehler der Regeln, sondern ein Aufrufdetail: In nicht-interaktiven
Sitzungen muss die Logdatei explizit mit `--input` übergeben werden.

## 4. AIDE: Baseline und Erkennung

| Test | Kommando | Ergebnis |
|---|---|---|
| Baseline unverändert | `aide --check` | `rc=0`, 3286 Einträge |
| Neue Datei | `touch /etc/aide-test` | `rc=1`, `f++++++++++++++++++: /etc/aide-test` |
| Paketinstallation | 2FA-Pakete nach Baseline installiert | `rc=5` (neu **und** geändert), u. a. `/usr/bin/google-authenticator`, `/usr/bin/oathtool`, `/usr/bin/pamtester` |
| Nach dem Entfernen | `rm /etc/aide-test` | `rc=0` |
| Nach Neustart | Boot mit Baseline | `rc=4` — nur `/boot/grub/grubenv` |

`grubenv` ist reiner Boot-Zustand (`recordfail`-Flag) und ändert sich bei jedem
Start. Diese Datei ist jetzt bewusst ausgenommen; nach erneuter Baseline und
sauberem Neustart gilt:

```text
rc=0
AIDE found NO differences between database and filesystem. Looks okay!!
Number of entries: 3286
```

Die Exit-Codes sind Bitmasken: `1` = neue Datei, `4` = geändert, `5` = beides.
Das ist bei der Bewertung wichtig — `rc=1` allein bedeutet nicht „alles gut“.

## 5. TOTP: PAM-Test und echter SSH-Login

### 5.1 Lokaler PAM-Test (`pamtester`)

```text
$ sudo bash scripts/setup-2fa.sh --user karim -y
[02:20:33] geschrieben: /home/karim/.google_authenticator (Modus 0400)
[02:20:33] Positiver Test: gueltiger Code wird erwartet
Verification code: pamtester: successfully authenticated
[02:20:33] gueltiger Code akzeptiert
[02:20:33] Negativer Test: falscher Code muss abgelehnt werden
[02:20:33] falscher Code abgelehnt
Exit-Code: 0
```

### 5.2 Echter SSH-Login mit Schlüssel **und** TOTP

Der Haupt-`sshd` blieb unverändert. Für den Nachweis lief eine zweite,
temporäre Instanz auf Port 2223 mit eigener PAM-Datei
(`PAMServiceName=sshd-2fa`) und:

```text
AuthenticationMethods publickey,keyboard-interactive
```

Der Test client-seitig (paramiko, TOTP aus dem Geheimnis berechnet):

```text
[positiv] publickey akzeptiert -> keyboard-interactive/TOTP AKZEPTIERT
[positiv] Prompts: ['Verification code:']
[negativ] publickey akzeptiert -> keyboard-interactive ABGELEHNT
[negativ] Prompts: ['Verification code:']
ERGEBNIS: positiver Login = OK | falscher Code abgelehnt = OK
```

Serverseitig in `/var/log/auth.log`:

```text
Accepted key ED25519 SHA256:... found at /home/karim/.ssh/authorized_keys:1
sshd-2fa(pam_google_auth)[7035]: Accepted google_authenticator for karim
sshd-session[7032]: Accepted keyboard-interactive/pam for karim from 10.0.2.2
...
sshd-session[7037]: error: PAM: Authentication failure for karim from 10.0.2.2
sshd-session[7037]: Failed keyboard-interactive/pam for karim from 10.0.2.2
```

Nach dem Test wurden die temporäre Unit, die PAM-Datei und die
Portweiterleitung entfernt. Der Haupt-`sshd` meldet weiterhin
`kbdinteractiveauthentication no` und `authenticationmethods any`.

### 5.3 Einordnung

Damit ist bewiesen, dass das erzeugte Geheimnis, die PAM-Konfiguration und die
SSH-Einbindung **funktionieren**. Die dauerhafte Einbindung in den
Produktiv-`sshd` bleibt bewusst manuell (siehe `setup-2fa.sh`), damit niemand
sich durch eine ungetestete Änderung aussperrt. `verify-hardening.sh` meldet
deshalb weiterhin genau eine `WARN` — das ist beabsichtigt und keine
Fehlermeldung.

## 6. System-Baseline

`harden-system.sh -y --no-upgrade` setzte die Kernel-Parameter. Vorher/nachher:

| Parameter | vorher | nachher |
|---|---|---|
| `net.ipv4.tcp_syncookies` | 1 | 1 |
| `net.ipv4.conf.all.accept_redirects` | 1 | **0** |
| `net.ipv4.conf.all.accept_source_route` | 0 | 0 |
| `net.ipv4.conf.all.log_martians` | 0 | **1** |
| `kernel.randomize_va_space` | 2 | 2 |

## 7. Gesamtprüfung

```text
$ sudo bash scripts/verify-hardening.sh --only audit,aide,2fa,kernel
Ergebnis: 15 OK, 1 WARN, 0 FAIL
Exit-Code: 0
```

Die eine `WARN` ist die bewusst manuelle SSH-Einbindung von TOTP.

## 8. Grenzen dieses Laufs

- Die Tests T1–T12 (SSH-Port, UFW, Fail2ban) stammen weiterhin aus der
  WSL2-Umgebung, in der `sshd`, `ufw` und `fail2ban` als echte Dienste liefen.
  Auf der VM wurden sie nicht erneut durchgeführt.
- TOTP ist auf der VM nachgewiesen, aber nicht dauerhaft in den
  Produktiv-`sshd` eingebunden.
- Audit- und AIDE-Berichte bleiben lokal; es gibt kein zentrales Log-Management.
- Ein hartes `controlvm reset` während eines Schreibvorgangs erzeugte einmal
  eine leere AIDE-Konfigurationsdatei. Nach einem sauberen Lauf war der Inhalt
  byte-identisch und die Prüfung `rc=0`; das war ein Artefakt des harten
  Resets, kein Skriptfehler. Seitdem wird sauber über `systemctl reboot`
  neu gestartet.

## 9. Reproduktion

```bash
git clone <repository> && cd Linux-Server-Hardening-and-Security
sudo bash scripts/harden-logging.sh --reinit-aide -y --no-upgrade
sudo auditctl -s                 # enabled 2
sudo auditctl -l | grep -cE '^-(w|a) '   # 20
sudo aide --config /etc/aide/aide-lab.conf --check; echo $?   # 0
sudo touch /etc/aide-test
sudo aide --config /etc/aide/aide-lab.conf --check; echo $?   # 1
sudo rm /etc/aide-test
sudo bash scripts/setup-2fa.sh --user "$USER" -y
sudo bash scripts/harden-system.sh -y --no-upgrade
sudo bash scripts/verify-hardening.sh --only audit,aide,2fa,kernel
```
