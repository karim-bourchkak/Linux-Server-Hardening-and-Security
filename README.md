# Linux-Server-Härtung: SSH, Firewall und System-Baseline

[![CI](https://github.com/karim-bourchkak/Linux-Server-Hardening-and-Security/actions/workflows/ci.yml/badge.svg)](https://github.com/karim-bourchkak/Linux-Server-Hardening-and-Security/actions/workflows/ci.yml)

Wiederholbare Härtung eines Ubuntu-Servers: SSH nur noch per Schlüssel auf
Port 2222, UFW als Standard-Deny-Firewall, Fail2ban als zweite Schicht,
Kernel-Parameter, automatische Sicherheitsupdates, auditd, AIDE und
TOTP-Zwei-Faktor — mit Syntaxprüfung, Rollback-Timer und einem Prüfskript,
das den Zielzustand nachweisbar macht.

| | |
|---|---|
| **Autor** | Abdelkarim Bourchkak |
| **Umgebung** | Ubuntu 26.04.1 LTS, systemd, OpenSSH 10.2p1, UFW, Fail2ban 1.1.0, auditd 4.1.2, AIDE 0.19.2, google-authenticator 1.11 |
| **Themen** | SSH-Härtung, UFW, Fail2ban, sysctl, auditd, AIDE, TOTP, Debian/Ubuntu, Bash |
| **Bezug** | Fachinformatiker für Systemintegration |
| **CI** | GitHub Actions: Bash-Syntax/ShellCheck und Ansible-Syntaxcheck |

---

## Inhaltsverzeichnis

1. [Projektüberblick](#1-projektüberblick)
2. [Lernziele](#2-lernziele)
3. [Umgebung und Netzplan](#3-umgebung-und-netzplan)
4. [Technischer Hintergrund](#4-technischer-hintergrund)
5. [Umsetzung](#5-umsetzung)
6. [Verifikation und Testprotokoll](#6-verifikation-und-testprotokoll)
7. [Typische Fehler und Hinweise](#7-typische-fehler-und-hinweise)
8. [Sicherheitsbewertung und Grenzen](#8-sicherheitsbewertung-und-grenzen)
9. [Erweiterungsmöglichkeiten](#9-erweiterungsmöglichkeiten)
10. [Fazit und Reflexion](#10-fazit-und-reflexion)
11. [Dateien](#11-dateien)
12. [Quellen](#12-quellen)

---

## 1. Projektüberblick

Ein frisch installierter Linux-Server ist erreichbar, aber nicht gehärtet:
SSH akzeptiert Passwörter, der Root-Login ist erlaubt, die Firewall ist
inaktiv und es gibt keine automatischen Sicherheitsupdates. Genau diese
Lücken sind die häufigsten Einstiegspunkte bei automatisierten Angriffen auf
öffentlich erreichbare Server.

Ziel ist kein „möglichst viel abschalten“, sondern ein **nachvollziehbarer,
umkehrbarer Zielzustand**, der sich auf jedem Ubuntu-/Debian-Server
reproduzieren lässt.

**Anforderungen:**

| Nr. | Anforderung |
|---|---|
| A1 | SSH nur noch per Public-Key, Root-Login gesperrt |
| A2 | SSH auf einem alternativen Port (2222) |
| A3 | Firewall standardmäßig eingehend sperren, nur benötigte Ports öffnen |
| A4 | Brute-Force-Schutz mit Fail2ban und Sperre direkt in der Firewall |
| A5 | Kernel-Parameter und automatische Sicherheitsupdates setzen |
| A6 | Jede Änderung vor dem Neustart syntaktisch prüfen |
| A7 | Aussperrung verhindern: Rollback-Timer und Prüfskript |
| A8 | Sicherheitsrelevante Ereignisse mit auditd protokollieren |
| A9 | Änderungen an Systemdateien mit AIDE erkennen |
| A10 | Zwei-Faktor-Authentifizierung per TOTP vorbereiten und testen |

**Ausgangslage des Repositories:** Die erste Version bestand aus einem
kurzen `setup-security.sh`, einer siebenzeiligen `sshd_config` und einem
Screenshot. Der Screenshot zeigte UFW aktiv mit Freigabe für `2222/tcp` —
aber das Skript hat die SSH-Konfiguration **nie angewendet**. Nach einem
Neustart wäre SSH weiter auf Port 22 gelaufen und von der Firewall blockiert
worden: vollständige Aussperrung. Diese Lücke ist der Ausgangspunkt des
Projekts und wird in Abschnitt 7 ausführlich erklärt.

---

## 2. Lernziele

- Die Reihenfolge **Konfiguration prüfen → Dienst starten → Firewall
  anpassen** verstehen und begründen
- **Drop-in-Konfiguration** (`/etc/ssh/sshd_config.d/`) statt Überschreiben
  der Herstellerkonfiguration einsetzen
- **Socket-Aktivierung** von systemd (`ssh.socket`) erkennen und
  unterscheiden
- **Fail2ban** mit dem systemd-Journal als Quelle betreiben
- Kernel-Parameter mit **`sysctl.d`** dauerhaft setzen
- Ein Prüfskript schreiben, das einen **Exit-Code** liefert und damit
  automatisierbar ist
- Sicherheitsänderungen **umkehrbar** gestalten (Backup, Timer, Rollback)
- Mit **auditd** Ereignisse regelbasiert protokollieren und mit **AIDE** eine
  Datei-Baseline gegen nachträgliche Änderungen aufbauen
- **TOTP** über PAM anbinden und den Unterschied zwischen „Modul installiert“
  und „wirklich erzwungen“ erkennen

---

## 3. Umgebung und Netzplan

| Komponente | Wert |
|---|---|
| Testsystem (SSH/UFW/Fail2ban) | Ubuntu 26.04.1 LTS (WSL2, systemd aktiv) |
| Kernel (WSL2) | 6.18.58.1-microsoft-standard-WSL2 |
| Verifikations-VM (auditd/AIDE/TOTP) | Ubuntu 26.04.1 LTS, VirtualBox 7.2.16 |
| Kernel (VM) | 7.0.0-30-generic |
| SSH | OpenSSH 10.2p1 Ubuntu-2ubuntu3.8 |
| Firewall | UFW, Standard `deny (incoming)` |
| Brute-Force-Schutz | Fail2ban 1.1.0, `banaction = ufw` |
| Testbenutzer | `karim` (UID 1000, Gruppe `sudo`) |
| SSH-Port | `2222/tcp` (Port 22 wird nach der Umstellung geschlossen) |
| Referenz-VM | VirtualBox, Ubuntu Server 26.04.1 |

**Hinweis zur Testumgebung:** SSH, UFW und Fail2ban wurden auf Ubuntu 26.04.1
LTS unter WSL2 mit aktiviertem systemd geprüft; dort laufen dieselben Dienste
wie auf einem Server. Die Erweiterung um auditd, AIDE und TOTP wurde zusätzlich
auf einer **echten VirtualBox-VM mit eigenem Kernel** (`7.0.0-30-generic`)
installiert und abgenommen — inklusive Neustart, ausgelöster Audit-Ereignisse
und eines echten SSH-Logins mit Schlüssel und TOTP. Das vollständige Protokoll
steht in [`docs/Verifikation-VM-2026-12-14.md`](docs/Verifikation-VM-2026-12-14.md).

Der Screenshot `images/ufw-status-vorher.png` stammt aus der VirtualBox-VM
und dokumentiert den Ausgangszustand: UFW aktiv, Standard `deny`, Freigabe
für `2222/tcp`.

---

## 4. Technischer Hintergrund

### Warum die Reihenfolge über Aussperrung entscheidet

Ein SSH-Lockout entsteht fast immer durch dieselbe Reihenfolge:

1. Firewall aktivieren, die nur den neuen Port erlaubt.
2. SSH-Dienst läuft aber weiterhin auf dem alten Port.

Beim nächsten Verbindungsversuch antwortet nichts mehr. Deshalb gilt hier:

```
sshd-Konfiguration schreiben
        ↓
sshd -t  (Syntaxprüfung)
        ↓
Dienst neu starten und neuen Port prüfen
        ↓
erst danach Firewall anpassen
        ↓
alten Port erst schließen, wenn der neue nachweislich funktioniert
```

### Drop-in statt Datei ersetzen

Ubuntu und Debian laden am Anfang der `/etc/ssh/sshd_config`:

```
Include /etc/ssh/sshd_config.d/*.conf
```

Für SSH gilt: **der erste gefundene Wert gewinnt**. Ein Drop-in mit dem
Präfix `99-` wird zwar alphabetisch spät geladen, steht aber trotzdem vor den
Werten weiter unten in der Hauptdatei, weil das `Include` oben steht. Genau
deshalb funktioniert diese Methode: Die Herstellerdatei bleibt unverändert
(HostKeys, PAM, `Subsystem sftp`, `UsePAM` bleiben erhalten), nur die
gewünschten Direktiven werden überschrieben.

Die ursprüngliche `sshd_config` in diesem Repository war dagegen ein
Fragment mit sieben Zeilen. Wer sie über die echte Datei kopiert, verliert
HostKeys, PAM und den SFTP-Subsystem — der Dienst startet dann nicht mehr
oder SFTP bricht.

### Socket-Aktivierung (ssh.socket)

Seit Ubuntu 22.10 startet SSH standardmäßig über `ssh.socket`. Der Port
steht dann **nicht** in `sshd_config`, sondern in der Socket-Unit. Ein
`Port 2222` in der SSH-Konfiguration allein ändert nichts, solange der
Socket weiter auf 22 lauscht. Dieses Projekt erkennt den Modus automatisch
und schreibt zusätzlich:

```
/etc/systemd/system/ssh.socket.d/10-hardening-port.conf
```

### Fail2ban und das Journal

Fail2ban liest die Ereignisse über `backend = systemd` aus dem Journal.
Unter Debian/Ubuntu setzt `jail.d/defaults-debian.conf` ein festes
`journalmatch`:

```
_SYSTEMD_UNIT=ssh.service + _COMM=sshd
```

Seit OpenSSH 9.8 läuft jede eingehende Verbindung als eigener Prozess
`sshd-session`. Damit passt das alte `journalmatch` nicht mehr, und
Fail2ban sieht **keine** Fehlversuche. In diesem Projekt wurde das im Test
nachgewiesen (12 echte Journalzeilen, 0 Treffer) und durch ein eigenes
`journalmatch` behoben.

### Kernel-Parameter

`/etc/sysctl.d/99-hardening.conf` setzt unter anderem:

| Parameter | Wert | Zweck |
|---|---|---|
| `net.ipv4.conf.all.rp_filter` | `1` | Quelladress-Spoofing verwerfen |
| `net.ipv4.conf.all.accept_redirects` | `0` | ICMP-Redirects ignorieren |
| `net.ipv4.conf.all.accept_source_route` | `0` | Source-Routing ablehnen |
| `net.ipv4.tcp_syncookies` | `1` | SYN-Flood abmildern |
| `net.ipv4.conf.all.log_martians` | `1` | gefälschte Pakete protokollieren |
| `kernel.randomize_va_space` | `2` | vollständiges ASLR |

---

## 5. Umsetzung

### Überblick der Schritte

| Schritt | Skript | Ergebnis |
|---|---|---|
| 1 | `scripts/harden-ssh.sh --dry-run` | Vorschau ohne Änderung |
| 2 | `scripts/harden-ssh.sh` | Drop-in schreiben, prüfen, starten, Rollback-Timer |
| 3 | Login in **zweiter** Sitzung testen | Nachweis, dass 2222 funktioniert |
| 4 | `scripts/harden-ssh.sh --finalize` | Port 22 schließen, Timer stoppen |
| 5 | `scripts/harden-firewall.sh` | UFW-Regeln und Fail2ban |
| 6 | `scripts/harden-system.sh` | Updates, sysctl, Zeitsynchronisation |
| 7 | `scripts/harden-logging.sh` | auditd-Regeln und AIDE-Baseline |
| 8 | `scripts/setup-2fa.sh` | TOTP-Geheimnis und PAM-Test mit `pamtester` |
| 9 | `scripts/verify-hardening.sh` | Prüfbericht mit Exit-Code |

### Schritt 1–2: SSH härten

```bash
sudo ./scripts/harden-ssh.sh --dry-run
sudo ./scripts/harden-ssh.sh
```

Das Skript führt vor jeder Änderung eine Vorprüfung durch:

- Ausführung als `root`
- `sshd` vorhanden, `sshd_config.d` vorhanden, `systemd-run` vorhanden
- Zielport gültig (1–65535)
- Existiert für den Login-Benutzer ein `authorized_keys`? Sonst wird der
  Passwort-Login **nicht** deaktiviert, weil das eine sichere Aussperrung
  wäre.

Danach schreibt es das Drop-in, prüft mit `sshd -t`, startet den Dienst neu
und wartet, bis der neue Port tatsächlich lauscht. Erst dann installiert es
einen **Rollback-Timer** (Standard: 10 Minuten). Wird die Änderung nicht mit
`--finalize` bestätigt, stellt der Timer den vorherigen Zustand wieder her.

### Schritt 3–4: Testen und finalisieren

```bash
# in einer zweiten Sitzung, die erste bleibt offen
ssh -p 2222 karim@<server-ip>

# erst wenn das funktioniert:
sudo ./scripts/harden-ssh.sh --finalize --port 2222
```

`--finalize` entfernt `Port 22` aus dem Drop-in und aus der Socket-Unit,
prüft erneut und stoppt den Timer.

### Schritt 5: Firewall und Fail2ban

```bash
sudo ./scripts/harden-firewall.sh --ssh-port 2222
```

Das Skript ermittelt den SSH-Port notfalls selbst über `sshd -T`, prüft, ob
dieser Port **lauscht**, und bricht ab, wenn nicht. Erst dann setzt es:

```
ufw default deny incoming
ufw default allow outgoing
ufw allow 2222/tcp comment 'SSH (gehaertet)'
```

Vor `ufw --force enable` wird kontrolliert, dass die Regel wirklich
existiert. Fail2ban erhält eine eigene Jail-Datei mit `banaction = ufw` und
dem korrigierten `journalmatch`.

### Schritt 6: System-Baseline

```bash
sudo ./scripts/harden-system.sh
```

Aktualisiert Paketlisten, installiert Sicherheitsupdates, aktiviert
`unattended-upgrades`, setzt die Kernel-Parameter und prüft die
Zeitsynchronisation. Der Reverse-Path-Filter ist bewusst kommentiert: Auf
Servern mit asymmetrischem Routing kann `rp_filter = 1` Pakete verwerfen.
Im Lab mit einem Pfad ist die Einstellung unkritisch.

### Schritt 7: Audit und Dateiintegrität

```bash
sudo ./scripts/harden-logging.sh
```

Das Skript installiert `auditd` und `aide`, schreibt 24 Audit-Direktiven nach
`/etc/audit/rules.d/99-hardening.rules` und erzeugt eine AIDE-Baseline über
`/etc`, `/bin`, `/sbin`, `/usr/bin`, `/usr/sbin`, die systemd-Unit-Dateien,
`/boot` und `/root`. Beide Schritte sind idempotent: unveränderte Dateien
werden nicht neu geschrieben, die Baseline bleibt erhalten.

Die Regeln beobachten unter anderem Identitätsdateien (`/etc/passwd`,
`/etc/shadow`), `sudo`, die SSH-Konfiguration, Zeitänderungen, das Laden von
Kernelmodulen und Löschvorgänge normaler Benutzer. `-e 2` macht sie bis zum
nächsten Neustart unveränderlich.

### Schritt 8: Zwei-Faktor (TOTP)

```bash
sudo ./scripts/setup-2fa.sh --user karim
```

Erzeugt ein TOTP-Geheimnis unter `~/.google_authenticator` (Modus 0400), zeigt
einmalig den `otpauth://`-Link für die Authenticator-App und legt den lokalen
PAM-Testdienst `/etc/pam.d/ga-test` an. Danach wird mit `pamtester` geprüft,
dass ein gültiger Code akzeptiert und ein falscher abgelehnt wird.

**Bewusst nicht automatisch:** die Einbindung in `/etc/pam.d/sshd`. Ein
falscher PAM-Stack sperrt den Fernzugriff aus. Der nötige Schnipsel wird am
Ende des Skripts ausgegeben und muss in einer zweiten Sitzung getestet
werden.

### Schritt 9: Prüfen

```bash
sudo ./scripts/verify-hardening.sh
```

Das Skript ändert nichts. Es prüft SSH-Konfiguration, Dienste, offene Ports,
UFW, Fail2ban, Updates, Zeit, Kernel-Parameter, auditd, AIDE und TOTP und
endet mit Exit-Code 1, sobald ein `[FAIL]` auftritt — damit ist es für CI oder
Cron geeignet. Mit `--only audit,aide,2fa` lassen sich nur die neuen
Abschnitte prüfen, etwa in einer Umgebung ohne SSH-Dienst.

### Optional: Ansible-Rolle

Die Bash-Skripte sind gut, um die Reihenfolge und die Wirkung einzelner
Änderungen zu verstehen. Für denselben Zustand auf mehreren Hosts liegt im
Ordner [`ansible/`](ansible/) eine idempotente Rolle `linux_hardening`.
Sie setzt auditd/AIDE, Kernel-Parameter und den SSH-Drop-in; UFW/Fail2ban
bleiben bewusst bei den Skripten, weil die Firewall-Reihenfolge eine
interaktive Sicherheitsprüfung braucht.

```bash
cd ansible
ansible-playbook --syntax-check -i inventory/hosts.ini playbook.yml
ansible-playbook -i inventory/hosts.ini playbook.yml -e sshd_port=22
```

Auf der Verifikations-VM (lokaler Lauf, `-e sshd_port=22` passend zur
bestehenden Portweiterleitung) war das Ergebnis:

| Lauf | Ergebnis |
|---|---|
| 1. Apply (erster Lauf) | `ok=16 changed=6 failed=0` |
| 2. Idempotenz (zweiter Lauf) | `ok=14 changed=0 failed=0` |
| 3. Drift absichtlich erzeugt (Sysctl-Laufzeitwert, Audit-Regeldatei, cloud-init-Drop-in) | `ok=18 changed=5 failed=0` (Laufzeit-Sysctl, Audit-Datei, cloud-init-Drop-in/SSH-Drop-in/Reload korrigiert) |
| 4. Idempotenz nach Reparatur | `ok=15 changed=0 skipped=1 failed=0` |
| 5. Nach sauberem Reboot | `ok=15 changed=0 skipped=1 failed=0` |

Die abweichenden `ok`/`skipped`-Zahlen zwischen Lauf 2 und 4/5 kommen von zwei
zusätzlichen Prüf-Tasks, die nach Lauf 2 eingebaut wurden: Sie lesen den
aktuellen Sysctl-Laufzeitzustand und setzen nur abweichende Werte sofort
(`changed`, sonst `skipped`). Genau dieser Fall war im Drift-Test sichtbar
(Datei korrekt, Laufzeitwert noch `0`) und wurde dadurch behoben.

`sshd -T` zeigte danach `port 22`, `passwordauthentication no`,
`permitrootlogin no`; die deaktivierte `50-cloud-init.conf` wurde beim Neustart
nicht wieder angelegt; `auditd` blieb bei `20/20` Regeln, `enabled=2`;
`verify-hardening.sh --only audit,aide,2fa,kernel` meldete `15 OK, 1 WARN, 0 FAIL`.

---

## 6. Verifikation und Testprotokoll

Alle Ergebnisse wurden auf dem Testsystem erzeugt. Die Bilder zeigen die
echte Konsolenausgabe; es sind keine nachgestellten Werte.

### SSH-Konfiguration wirksam

![sshd -T zeigt die effektive Konfiguration](images/sshd-effektive-konfiguration.png)

`sshd -T` gibt die **tatsächlich wirksame** Konfiguration aus, nicht nur die
Datei. Port 2222, kein Root-Login, kein Passwort-Login, maximal drei
Authentifizierungsversuche.

### Zugriffstest

![Zugriffstest: Schlüssel ja, Passwort und Root nein](images/ssh-zugriffstest.png)

Der Test prüft vier Dinge gleichzeitig: Schlüssel-Login auf 2222,
Passwort-Login wird abgelehnt, Root-Login wird abgelehnt, Port 22 ist
geschlossen.

### Firewall

![UFW-Status nach der Härtung](images/ufw-status-nachher.png)

### Fail2ban

![Fail2ban setzt eine REJECT-Regel in UFW](images/fail2ban-ban.png)

Der Ban wurde mit der reservierten Testadresse `203.0.113.9` (TEST-NET-3)
ausgelöst. Wichtig: `127.0.0.1` wird durch `ignoreself` bewusst **nie**
gesperrt — sonst würde sich der Server selbst aussperren.

### Prüfskript

<table>
<tr>
<td><img src="images/verify-ssh-und-dienste.png" alt="Prüfbericht Teil 1"></td>
<td><img src="images/verify-firewall-system.png" alt="Prüfbericht Teil 2"></td>
</tr>
</table>

### Audit, Dateiintegrität und Zwei-Faktor (14.12.2026)

Die Erweiterung lief zuerst unter WSL2; dort fehlen jedoch die
Audit-Schnittstelle des Kernels und ein echter PAM-SSH-Login. Deshalb wurde
sie zusätzlich auf einer **echten VirtualBox-VM** (Ubuntu 26.04.1 LTS, Kernel
`7.0.0-30-generic`) installiert und abgenommen. Das vollständige Protokoll mit
allen Ausgaben steht in
[`docs/Verifikation-VM-2026-12-14.md`](docs/Verifikation-VM-2026-12-14.md).

`harden-logging.sh -y --no-upgrade` auf der VM (echte Ausgabe, gekürzt):

```text
[02:07:06] Audit-Regeln installieren
[02:07:06] geschrieben: /etc/audit/rules.d/99-hardening.rules
[02:07:10] auditd laeuft: 20/20 Regeln geladen, enabled=2
[02:07:18] Baseline erzeugt: /var/lib/aide/aide-lab.db
Exit-Code: 0
```

Nach einem sauberen Neustart:

```text
audit-rules.service: Result=success ExecMainStatus=0
enabled 2
Geladene -w/-a-Regeln: 20
Datei-Direktiven:      24
```

Ausgelöste Ereignisse in `/var/log/audit/audit.log` (Auszug):

```text
identity               76
privilege_escalation   1148
sudoers                24
ssh_keys               5
delete                 2584
```

AIDE-Baseline und Erkennung einer Änderung:

```text
aide --check (unveraendert)                    -> rc=0, 3286 Einträge
touch /etc/aide-test
aide --check                                   -> rc=1
  f++++++++++++++++++: /etc/aide-test
2FA-Pakete nach der Baseline installiert
aide --check                                   -> rc=5 (neu + geändert)
```

`rc` ist eine Bitmaske (`1` neu, `4` geändert, `5` beides). Nach dem
Ausschließen von `/boot/grub/grubenv` (Boot-Zustand, kein Sicherheitsbezug)
meldet AIDE auch nach einem Neustart `rc=0`.

TOTP mit `pamtester`:

```text
Positiver Test: gueltiger Code wird erwartet
pamtester: successfully authenticated
Negativer Test: falscher Code muss abgelehnt werden
falscher Code abgelehnt
```

Echter SSH-Login mit Schlüssel **und** TOTP (temporäre zweite
`sshd`-Instanz mit eigener PAM-Datei; der Produktiv-`sshd` blieb unverändert):

```text
[positiv] publickey akzeptiert -> keyboard-interactive/TOTP AKZEPTIERT
[negativ] publickey akzeptiert -> keyboard-interactive ABGELEHNT
auth.log: Accepted google_authenticator for karim
          Accepted keyboard-interactive/pam for karim
          Failed keyboard-interactive/pam for karim   (falscher Code)
```

`verify-hardening.sh --only audit,aide,2fa,kernel` auf der VM:

```text
Ergebnis: 15 OK, 1 WARN, 0 FAIL
```

Die eine WARN ist beabsichtigt: TOTP ist nicht dauerhaft in `sshd`
eingebunden. Der frühere WSL2-Lauf ergab `31 OK, 2 WARN, 0 FAIL`; die zweite
WARN war dort der fehlende Audit-Kernel.

### Testprotokoll

| Nr. | Test | Erwartung | Ergebnis |
|---|---|---|---|
| T1 | `harden-ssh.sh --dry-run` | nur Ausgabe, keine Änderung | **bestanden** |
| T2 | `sshd -t` nach dem Schreiben | Syntax gültig | **bestanden** |
| T3 | Key-Login auf Port 2222 | Login erfolgreich | **bestanden** (`SSH_CONNECTION` endet auf `2222`) |
| T4 | Passwort-Login auf 2222 | abgelehnt | **bestanden** (`Permission denied (publickey)`) |
| T5 | Root-Login auf 2222 | abgelehnt | **bestanden** |
| T6 | Port 22 nach `--finalize` | geschlossen | **bestanden** |
| T7 | Rollback-Timer | aktiv, 10 Minuten | **bestanden** (9 Minuten Restzeit) |
| T8 | `--finalize` | Timer gestoppt | **bestanden** (keine Timer mehr) |
| T9 | UFW-Status | aktiv, deny incoming, 2222 erlaubt | **bestanden** |
| T10 | Fail2ban-Jail `sshd` | aktiv, liest Journal | **bestanden** |
| T11 | Ban-Action | Eintrag in Fail2ban **und** UFW | **bestanden** (`REJECT IN 203.0.113.9`) |
| T12 | `verify-hardening.sh` | 0 FAIL | **bestanden** (22 OK, 0 WARN, 0 FAIL) |
| T13 | Audit-Regeln geladen (VM) | 20/20, `enabled=2` | **bestanden** (`20/20`, Exit-Code 0) |
| T14 | `audit-rules.service` nach Neustart (VM) | erfolgreich | **bestanden** (`Result=success`, `ExecMainStatus=0`) |
| T15 | Audit-Ereignis `identity` (VM) | `chmod` auf `/etc/passwd` protokolliert | **bestanden** (76 Ereignisse) |
| T16 | Audit-Ereignis `privilege_escalation` (VM) | `sudo`-Wechsel protokolliert | **bestanden** (1148 Ereignisse) |
| T17 | AIDE-Baseline unverändert (VM) | `rc=0` | **bestanden** (3286 Einträge) |
| T18 | AIDE erkennt neue Datei (VM) | `rc=1`, Eintrag `/etc/aide-test` | **bestanden** |
| T19 | AIDE erkennt Paketänderung (VM) | `rc=5` (neu + geändert) | **bestanden** (3 neue Binaries) |
| T20 | AIDE nach Neustart (VM) | `rc=0` | **bestanden** (nach Ausschluss von `grubenv`) |
| T21 | TOTP gültig/falsch (VM) | akzeptiert / abgelehnt | **bestanden** (`pamtester`) |
| T22 | SSH-Login Schlüssel + TOTP (VM) | akzeptiert | **bestanden** (`Accepted keyboard-interactive/pam`) |
| T23 | SSH-Login mit falschem TOTP (VM) | abgelehnt | **bestanden** (`Failed keyboard-interactive/pam`) |
| T24 | `verify --only audit,aide,2fa,kernel` (VM) | 0 FAIL | **bestanden** (15 OK, 1 WARN) |
| T25 | `harden-system.sh` (VM) | Kernel-Parameter gesetzt | **bestanden** (5/5 OK) |
| T26 | Ansible-Rolle (VM, lokal) | Idempotenz + Drift-Reparatur | **bestanden** (1. Lauf `changed=6`, 2. `changed=0`, Drift-Reparatur `changed=5`, danach/neuer Boot `changed=0`) |

T1–T12 liefen am 13.–14.12.2026 in WSL2; T13–T26 am 14.12.2026 auf der
VirtualBox-VM mit Kernel `7.0.0-30-generic`. Die eine WARN bei T24 ist
beabsichtigt: TOTP ist nicht dauerhaft in `sshd` eingebunden, der echte Login
wurde aber mit einer temporären zweiten Instanz nachgewiesen (T22/T23).

Zusätzlich wurde ein realer TCP-Portscan vom Host gegen die Portweiterleitung
der VM ausgeführt (`127.0.0.1:2222` offen, SSH-Banner sichtbar; 21/22/23/80/443
closed/filtered im Scan). Ergebnis:
[`evidence/portscan-2222-2026-12-14.txt`](evidence/portscan-2222-2026-12-14.txt).

**CI-Prüfung:** GitHub Actions prüft die Bash-Syntax und führt ShellCheck auf
Fehlerstufe aus. Der erste Lauf war erfolgreich (Lauf 49111720546).

---

## 7. Typische Fehler und Hinweise

### Fehler 1: Firewall vor SSH (der ursprüngliche Lockout)

Die erste Version öffnete `2222/tcp` in UFW und aktivierte die Firewall,
änderte aber nie `sshd`. Nach einem Neustart lauschte SSH weiter auf 22,
UFW blockierte 22 — und der Administrator kam nicht mehr hinein. Die
Lösung ist nicht „mehr Regeln“, sondern die richtige **Reihenfolge** und ein
Rollback-Timer.

### Fehler 2: `sshd_config` komplett ersetzen

Die alte `sshd_config` enthielt sieben Zeilen. Als vollständige Datei
verliert sie unter anderem:

- `HostKey`-Einträge → Dienst startet nicht
- `Subsystem sftp` → SFTP funktioniert nicht
- `UsePAM yes` → Sitzungen und Passwort-Ablauf brechen

Deshalb: Drop-in statt Ersetzen.

### Fehler 3: Port nur in `sshd_config` ändern

Auf modernen Ubuntu-Systemen lauscht `ssh.socket`, nicht `sshd.service`.
Ohne Anpassung der Socket-Unit bleibt Port 22 offen. Das Skript erkennt den
Modus über `systemctl is-active ssh.socket` und schreibt beide Dateien.

### Fehler 4: Fail2ban sieht nichts (OpenSSH 9.8+)

Das Debian-Standard-`journalmatch` erwartet `_COMM=sshd`. Seit OpenSSH 9.8
heißt der Prozess pro Verbindung `sshd-session`. Im Test: 6 Fehlversuche,
0 Treffer. Nach dem Überschreiben mit
`_COMM=sshd + _COMM=sshd-session` wurden 12 von 12 echten Journalzeilen
erkannt.

### Fehler 5: Der Test von `127.0.0.1` aus

Fail2ban ignoriert die eigene Adresse (`ignoreself`). Ein Lockout-Test über
Loopback ist deshalb nicht aussagekräftig. Für den Nachweis wurde eine
reservierte Testadresse verwendet.

### Fehler 6: Zeilenfortsetzung mit `\` in der Audit-Regeldatei

`auditctl` liest die Regeldatei Zeile für Zeile und kennt **keine**
Zeilenfortsetzung. Zwei umbrochene `-a`-Regeln führten auf der echten VM dazu,
dass nur 9 von 20 Regeln geladen wurden und `audit-rules.service` mit
`status=1/FAILURE` endete. Die Regeln stehen jetzt in je einer Zeile; das
Skript zählt die geladenen Regeln und schlägt bei Abweichung fehl.

### Fehler 7: Wettlauf direkt nach `systemctl restart auditd`

Unmittelbar nach dem Neustart meldete die Prüfung `9 von 20` Regeln und
`enabled=1`; drei Sekunden später `20/20` und `enabled=2`. `augenrules` lädt
asynchron. Das Skript wartet deshalb bis zu 20 Sekunden und akzeptiert nur
exakt die erwartete Anzahl mit `enabled=2`.

### Fehler 8: AIDE-Alarm nach jedem Neustart

`/boot/grub/grubenv` enthält nur das `recordfail`-Flag und ändert sich bei
jedem Start. AIDE meldete dadurch `rc=4`, obwohl nichts manipuliert war. Die
Datei ist jetzt ausgenommen; danach ist die Prüfung auch nach einem Neustart
sauber (`rc=0`).

### Hinweis: `rp_filter` und asymmetrisches Routing

`net.ipv4.conf.all.rp_filter = 1` ist strikt. Bei mehreren Netzwerken oder
VPN mit asymmetrischen Routen können Pakete verworfen werden. Dann `2`
(loose) setzen oder die Regel entfernen. Im Lab gibt es nur einen Pfad.

### Hinweis: Port 2222 ist keine Sicherheit

Ein alternativer Port reduziert nur Rauschen in den Logs. Er ersetzt weder
Schlüssel noch Firewall noch Fail2ban.

---

## 8. Sicherheitsbewertung und Grenzen

### Was das Projekt leistet

- **Kein Passwort-Login** mehr; kompromittierte Passwörter sind nutzlos.
- **Kein Root-Login**; Angriffe müssen zuerst einen normalen Benutzer
  übernehmen.
- **Standard-Deny** in der Firewall; nur 2222/tcp ist erreichbar.
- **Brute-Force-Bremse** durch Fail2ban mit Sperre auf Firewall-Ebene.
- **Nachweisbarer Zustand** durch `verify-hardening.sh` mit Exit-Code.
- **Umkehrbarkeit** durch Backup und Rollback-Timer.

### Grenzen

- Ein gestohlener privater Schlüssel wird nicht erkannt. Fail2ban hilft
  nicht, wenn die Anmeldung erfolgreich ist.
- **TOTP ist eingerichtet und mit einem echten SSH-Login nachgewiesen, aber
  nicht dauerhaft in `sshd` eingebunden.** Der Login mit Schlüssel **und** TOTP
  lief über eine temporäre zweite `sshd`-Instanz (T22/T23); die dauerhafte
  Einbindung bleibt bewusst ein manueller Schritt, damit niemand sich durch
  eine ungetestete Änderung aussperrt.
- **auditd läuft auf der echten VM** mit 20/20 Regeln und `enabled=2`, auch
  nach einem Neustart; Ereignisse zu `identity`, `sudo` und Löschvorgängen
  wurden ausgelöst und im Log nachgewiesen. Unter WSL2 bleibt auditd
  erwartungsgemäß inaktiv, weil der Kernel keine Audit-Schnittstelle bietet.
- **AIDE prüft nur ausgewählte Systempfade**, nicht das gesamte Dateisystem.
  Das ist bewusst schlank; große Datenverzeichnisse brauchen eigene Regeln.
- `unattended-upgrades` installiert Updates, ersetzt aber keinen
  Neustartplan für Kernel-Updates. Nach Updates muss die AIDE-Baseline
  bewusst neu erzeugt werden.
- Es gibt kein zentrales Log-Management; Audit- und AIDE-Berichte bleiben
  lokal (bzw. im Journal).
- AppArmor ist vorhanden, wird hier aber nicht konfiguriert.
- Die Skripte sind für Ubuntu/Debian mit systemd und `sshd_config.d`
  geschrieben; auf RHEL/CentOS wären die Pfade andere.
- SSH/UFW/Fail2ban wurden unter WSL2 geprüft, auditd/AIDE/TOTP zusätzlich auf
  einer VirtualBox-VM. Ein Lauf auf Bare-Metal-Hardware steht noch aus.

---

## 9. Erweiterungsmöglichkeiten

- **TOTP dauerhaft in `sshd` aktivieren** und den dokumentierten manuellen
  Schritt in einer zweiten Sitzung abnehmen (der VM-Nachweis ist die Vorstufe)
- **AIDE-Berichte per Mail** oder in ein zentrales Log-System leiten
- **CrowdSec** statt Fail2ban, mit Community-Sperrlisten
- **Lynis** oder **OpenSCAP** für einen CIS-Benchmark-Vergleich
- **Ansible-Rolle ausbauen** (UFW/Fail2ban erst nach einer separaten
  Port-Erreichbarkeitsprüfung, damit der Rollout den Zugang nicht abschneidet)
- Automatischer Neustart in ein Wartungsfenster nach Kernel-Updates

---

## 10. Fazit und Reflexion

Der wichtigste Lerneffekt war nicht ein einzelner Befehl, sondern die
Reihenfolge: **Erst prüfen, dann starten, dann die Firewall anpassen.** Der
ursprüngliche Stand des Repositories hätte im Betrieb zu einer Aussperrung
geführt, obwohl der Screenshot „aktiv“ aussah. Ein Screenshot beweist nur,
was zum Zeitpunkt der Aufnahme sichtbar war — nicht, ob die Konfiguration
einen Neustart übersteht.

Mehrere Fehler wurden erst durch echtes Testen sichtbar: das fehlende
`journalmatch` für `sshd-session`, die Notwendigkeit, den neuen Port vor dem
Schließen des alten nachzuweisen, und auf der VM die Zeilenfortsetzung in der
Audit-Regeldatei, der Wettlauf beim Regelladen und der `grubenv`-Fehlalarm.
Alle sind dokumentiert und durch Tests abgedeckt.

Der Wechsel von WSL2 auf eine echte VM hat drei weitere Fehler sichtbar
gemacht, die vorher unsichtbar geblieben wären: die von `auditctl` nicht
unterstützte Zeilenfortsetzung in der Regeldatei, den Wettlauf zwischen
Dienststart und Regelprüfung und den AIDE-Fehlalarm durch `grubenv`. Alle drei
sind behoben und durch Tests abgedeckt.

Offen bleiben bewusst: die dauerhafte Einbindung von TOTP in den
Produktiv-`sshd`, zentrale Logs und ein Neustartplan. Diese Punkte sind in
Abschnitt 8 als Grenzen benannt, statt sie zu verschweigen.

Neu dazugekommen ist die Erfahrung, dass „installiert“ nicht „wirksam“ heißt:
`auditd` und `pam_google_authenticator` waren schnell installiert, aber erst
die Prüfung auf einem echten Kernel zeigte, dass nur 9 von 20 Regeln geladen
waren — obwohl der Dienst „active“ meldete. Genau diese Unterscheidung ist der
Unterschied zwischen einer Konfiguration und einem Nachweis.

---

## 11. Dateien

```
.
├── README.md
├── LICENSE
├── .gitignore
├── scripts/
│   ├── harden-ssh.sh          # SSH-Drop-in, Prüfung, Rollback-Timer
│   ├── harden-firewall.sh     # UFW + Fail2ban
│   ├── harden-system.sh       # Updates, sysctl, Zeitsync
│   ├── harden-logging.sh      # auditd-Regeln + AIDE-Baseline
│   ├── setup-2fa.sh           # TOTP-Geheimnis, PAM-Test mit pamtester
│   └── verify-hardening.sh    # Read-only-Prüfbericht mit Exit-Code
├── config/
│   ├── sshd/99-hardening.conf # Referenz: Zielzustand der SSH-Konfiguration
│   ├── fail2ban/99-ssh-hardening.local
│   ├── audit/99-hardening.rules
│   └── aide/aide-lab.conf
├── ansible/                     # idempotente Rolle (VM-Nachweis: changed=0 im zweiten Lauf)
│   ├── inventory/hosts.ini
│   ├── playbook.yml
│   └── roles/linux_hardening/
├── docs/
│   ├── Projektdokumentation.md
│   └── Verifikation-VM-2026-12-14.md   # echter VM-Lauf (auditd, AIDE, TOTP)
├── evidence/
│   └── portscan-2222-2026-12-14.txt     # realer Socket-Scan gegen die VM-Portweiterleitung
└── images/
    ├── ufw-status-vorher.png              # Ausgangszustand (VirtualBox)
    ├── sshd-effektive-konfiguration.png
    ├── ssh-zugriffstest.png
    ├── ufw-status-nachher.png
    ├── fail2ban-ban.png
    ├── verify-ssh-und-dienste.png
    └── verify-firewall-system.png
```

Alle Skripte sind eigenständig, installieren ihre Paketabhängigkeiten selbst
über `apt` und benötigen keine externen Bibliotheken. `--dry-run` zeigt die
geplanten Änderungen, ohne etwas zu schreiben.

---

## 12. Quellen

- OpenSSH: `sshd_config(5)` und `ssh_config(5)`
- Ubuntu Server Guide: OpenSSH und UFW
- `ufw(8)`, `sysctl.d(5)`, `systemd.exec(5)`
- Fail2ban-Dokumentation: `jail.conf(5)`, `filter.d/sshd.conf`
- auditd: `auditctl(8)`, `audit.rules(7)`, `auditd.conf(5)`
- AIDE: `aide(1)`, `aide.conf(5)`
- PAM: `pam_google_authenticator(8)`, `pamtester(1)`, RFC 6238
- BSI IT-Grundschutz: CON.1 (Kryptokonzepte), CON.8 (Software-Entwicklung),
  OPS.1.1.4 (Schutz vor schädlichen Code), DER.1 (Detektion)
- CIS Benchmark für Ubuntu Linux

---

## Lizenz

MIT — siehe [LICENSE](LICENSE).
