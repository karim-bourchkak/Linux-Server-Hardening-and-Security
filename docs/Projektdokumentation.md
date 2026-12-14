# Projektdokumentation — Linux-Server-Härtung

| | |
|---|---|
| **Projekt** | Härtung eines Ubuntu-Servers (SSH, UFW, Fail2ban, auditd, AIDE, TOTP, System-Baseline) |
| **Autor** | Abdelkarim Bourchkak |
| **Bezug** | Fachinformatiker für Systemintegration |
| **Testumgebung** | Ubuntu 26.04.1 LTS, systemd, OpenSSH 10.2p1, Fail2ban 1.1.0; auditd/AIDE/TOTP zusätzlich auf VirtualBox-VM mit Kernel 7.0.0-30-generic, auditd 4.1.2, AIDE 0.19.2 |
| **Stand** | Dezember 2026 |

---

## 1. Einleitung

Server werden häufig mit der Standardinstallation in Betrieb genommen und
danach nicht weiter abgesichert. SSH erlaubt Passwörter, der Root-Login ist
aktiv, eine Firewall fehlt. Automatisierte Scanner finden solche Systeme
innerhalb weniger Stunden.

Dieses Projekt härtet einen Ubuntu-Server reproduzierbar: SSH nur noch per
Schlüssel auf Port 2222, UFW mit Standard-Deny, Fail2ban als zweite
Schicht, Kernel-Parameter und automatische Sicherheitsupdates. Ergänzend
protokolliert auditd sicherheitsrelevante Ereignisse, AIDE erkennt
nachträgliche Dateiänderungen, und TOTP ergänzt einen zweiten Faktor.
Jede Änderung wird vor dem Neustart geprüft und kann automatisch
zurückgenommen werden.

## 2. Ist-Zustand

Der Ausgangszustand des Repositories bestand aus drei Teilen:

| Datei | Zustand |
|---|---|
| `setup-security.sh` | öffnete 2222/tcp in UFW, aktivierte die Firewall, hat `sshd` aber nie angepasst |
| `sshd_config` | sieben Zeilen ohne HostKeys, PAM und SFTP-Subsystem |
| `ufw-status.png` | Screenshot: UFW aktiv, Standard deny, Freigabe für 2222/tcp |

Damit war die Firewall auf einen Port vorbereitet, auf dem noch kein Dienst
lauschte. Port 22 wäre nach dem nächsten Neustart blockiert gewesen. Es gab
keine Prüfung, kein Backup, keinen Rollback und kein Prüfskript.

## 3. Soll-Zustand

| Nr. | Ziel |
|---|---|
| Z1 | SSH lauscht auf 2222 und akzeptiert nur Public-Key-Authentifizierung |
| Z2 | Root-Login ist deaktiviert |
| Z3 | Port 22 ist nach der Finalisierung geschlossen |
| Z4 | UFW ist aktiv, eingehend Standard-Deny, nur 2222/tcp erlaubt |
| Z5 | Fail2ban sperrt Angreifer direkt in UFW |
| Z6 | Kernel-Parameter und automatische Updates sind gesetzt |
| Z7 | Jede Änderung ist geprüft, protokolliert und umkehrbar |
| Z8 | auditd protokolliert Identitäts-, sudo- und Konfigurationsänderungen |
| Z9 | AIDE erkennt Änderungen an Systemdateien gegenüber einer Baseline |
| Z10 | TOTP ist eingerichtet; gültiger Code wird akzeptiert, falscher abgelehnt |

**Nachgewiesen auf der VM (14.12.2026):** auditd läuft mit 20/20 Regeln und
`enabled=2` auch nach einem Neustart, die Ereignisse zu `identity`,
`privilege_escalation`, `sudoers` und `delete` sind im Log belegt, AIDE
erkennt neue und geänderte Dateien, und ein echter SSH-Login mit Schlüssel und
TOTP wurde akzeptiert beziehungsweise mit falschem Code abgelehnt. Protokoll:
[`Verifikation-VM-2026-12-14.md`](Verifikation-VM-2026-12-14.md).

## 4. Projektumfang und Abgrenzung

**Im Umfang:**

- SSH-Härtung inklusive Socket-Aktivierung
- Firewall-Regeln und Fail2ban
- System-Baseline (Updates, sysctl, Zeitsynchronisation)
- Audit-Regeln für auditd und AIDE-Baseline
- TOTP-Einrichtung mit lokalem PAM-Nachweis und echtem SSH-Test
- Ansible-Rolle für den idempotenten Basisteil (VM-Nachweis)
- Prüfskript mit Exit-Code
- Dokumentation und Testprotokoll

**Nicht im Umfang:**

- Dauerhafte Einbindung von TOTP in den Produktiv-`sshd` (bewusst manuell)
- Zentrales Log-Management
- Härtung von Webservern oder Datenbanken
- Vollautomatischer Mehrserver-Rollout inklusive UFW/Fail2ban (die Rolle deckt den Basisteil ab; die Firewall bleibt bewusst beim Skript mit Portprüfung/Rollback)

## 5. Netzplan

| Komponente | Wert |
|---|---|
| Testsystem (SSH/UFW/Fail2ban) | Ubuntu 26.04.1 LTS (WSL2, systemd) |
| Verifikations-VM (auditd/AIDE/TOTP) | Ubuntu 26.04.1 LTS, Kernel `7.0.0-30-generic`, VirtualBox 7.2.16 |
| SSH-Port (neu) | 2222/tcp |
| SSH-Port (alt) | 22/tcp, wird geschlossen |
| Testbenutzer | `karim`, UID 1000, Gruppe `sudo` |
| Firewall | UFW, `deny (incoming)`, `allow (outgoing)` |
| Brute-Force-Schutz | Fail2ban, `banaction = ufw` |
| Auditierung | auditd 4.1.2, 24 Direktiven (20 `-w`/`-a`-Regeln), `-e 2`, auf der VM aktiv |
| Dateiintegrität | AIDE 0.19.2, eigene Baseline für Systempfade |
| Zwei-Faktor | TOTP (RFC 6238), `pam_google_authenticator` 1.11 |
| Referenz-VM | VirtualBox, Ubuntu Server 26.04.1, für auditd/AIDE/TOTP vollständig geprüft |

Es gibt keine feste Server-IP im Projekt, weil die Tests lokal liefen. Die
Skripte verwenden keine festen Adressen und sind damit unabhängig vom
Netz.

## 6. Zeitplanung

| Phase | Geplant | Tätigkeit |
|---|---|---|
| Analyse | 1 h | Ausgangszustand prüfen, Lockout-Risiko bewerten |
| Konzept | 1 h | Reihenfolge, Drop-in, Rollback festlegen |
| Umsetzung SSH | 3 h | Skript, Drop-in, Socket-Unit, Validierung |
| Umsetzung Firewall | 2 h | UFW-Regeln, Fail2ban-Jail |
| System-Baseline | 1 h | Updates, sysctl, Zeitsync |
| Audit und Integrität | 2 h | auditd-Regeln, AIDE-Baseline und Änderungstest |
| Zwei-Faktor | 1 h | TOTP-Geheimnis, PAM-Testdienst, pamtester |
| Test | 3 h | Zugriffstests, Ban-Test, Prüfskript |
| Dokumentation | 2 h | README, Projektdokumentation |
| **Summe** | **16 h** | |

## 7. Umsetzung

### 7.1 Vorprüfung

Vor jeder Änderung prüft `harden-ssh.sh`:

- Ausführung als `root`
- vorhandenes `sshd`, `sshd_config.d` und `systemd-run`
- gültiger Zielport
- vorhandener `authorized_keys` für den Login-Benutzer

Fehlt der Schlüssel, wird der Passwort-Login nicht deaktiviert. Andernfalls
wäre die Aussperrung sicher.

### 7.2 SSH-Drop-in

Statt die Herstellerkonfiguration zu ersetzen, wird
`/etc/ssh/sshd_config.d/99-hardening.conf` geschrieben:

```
Port 2222
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
PermitEmptyPasswords no
MaxAuthTries 3
LoginGraceTime 30
ClientAliveInterval 300
ClientAliveCountMax 2
X11Forwarding no
```

Während der Umstellung bleibt `Port 22` zusätzlich aktiv. Erst
`--finalize` entfernt ihn.

### 7.3 Socket-Aktivierung

Läuft SSH über `ssh.socket`, wird zusätzlich
`/etc/systemd/system/ssh.socket.d/10-hardening-port.conf` geschrieben:

```
[Socket]
ListenStream=
ListenStream=2222
ListenStream=22
```

Das leere `ListenStream=` setzt die geerbten Werte zurück; danach gelten
nur die neuen Ports.

### 7.4 Validierung und Rollback

Nach dem Schreiben läuft `sshd -t`. Schlägt die Prüfung fehl, wird nichts
neu gestartet. Nach erfolgreichem Start prüft das Skript mit `ss`, ob der
neue Port wirklich lauscht. Danach startet ein systemd-Timer
(`ssh-rollback.timer`), der nach zehn Minuten den vorherigen Zustand
wiederherstellt, falls `--finalize` nicht ausgeführt wurde.

### 7.5 Firewall

`harden-firewall.sh` ermittelt den SSH-Port über `sshd -T`, prüft, ob er
lauscht, und setzt dann:

```
ufw default deny incoming
ufw default allow outgoing
ufw allow 2222/tcp comment 'SSH (gehaertet)'
```

Vor dem Aktivieren wird kontrolliert, dass die Regel existiert. Port 22
wird nur entfernt, wenn `sshd` dort nachweislich nicht mehr lauscht.

### 7.6 Fail2ban

Die Jail-Datei setzt `bantime`, `findtime`, `maxretry`, `banaction = ufw`
und `backend = systemd`. Zusätzlich wird das Debian-Standard-`journalmatch`
überschrieben, weil es den Prozess `sshd-session` nicht kennt.

### 7.7 Audit und Dateiintegrität

`harden-logging.sh` installiert `auditd`, `audispd-plugins`, `aide` und
`aide-common`. Die Regeln in `config/audit/99-hardening.rules` werden nach
`/etc/audit/rules.d/99-hardening.rules` kopiert. Sie überwachen:

- Identitätsdateien (`/etc/passwd`, `/etc/shadow`, `/etc/group`)
- `sudo` und die sudoers-Konfiguration
- die SSH-Konfiguration und `/root/.ssh`
- Zeit- und Hostname-Änderungen
- Laden und Entfernen von Kernelmodulen
- Lösch- und Umbenennvorgänge normaler Benutzer

`-e 2` macht die Regeln bis zum nächsten Neustart unveränderlich. Das ist
bewusst streng: Änderungen an den Regeln erfordern einen Reboot. `auditctl`
wertet die Datei Zeile für Zeile aus und unterstützt **keine**
Zeilenfortsetzung mit `\`; jede Regel muss in genau einer Zeile stehen. Auf
der VM wurde genau dieser Fehler gefunden: Nur 9 von 20 Regeln wurden geladen,
`audit-rules.service` endete mit Status 1. Nach der Korrektur lädt der Dienst
beim Boot 20/20 Regeln und `enabled=2`.

Die AIDE-Konfiguration `config/aide/aide-lab.conf` prüft nur ausgewählte
Systempfade (`/etc`, `/bin`, `/sbin`, `/usr/bin`, `/usr/sbin`,
`/usr/lib/systemd/system`, `/boot`, `/root`). Ein vollständiger Scan des
Dateisystems wäre langsam und würde bei jedem Log- oder Cache-Schreibvorgang
Alarm auslösen. Bewertet werden nur reguläre Dateien, keine
Verzeichnis-Metadaten — sonst erzeugt WSL beim Neuschreiben von
`/etc/resolv.conf` einen Fehlalarm. `/boot/grub/grubenv` ist ausgenommen, weil
sich dort bei jedem Start das `recordfail`-Flag ändert. Die Baseline liegt
unter `/var/lib/aide/aide-lab.db`; der Timer `dailyaidecheck.timer` prüft
täglich.

Beide Schritte sind idempotent. Unveränderte Konfigurationsdateien werden
nicht neu geschrieben, damit die AIDE-Baseline nicht durch bloßes erneutes
Ausführen „veraltet“.

### 7.8 Zwei-Faktor (TOTP)

`setup-2fa.sh` erzeugt für einen Benutzer ein TOTP-Geheimnis nach RFC 6238
(30 Sekunden, 6 Stellen, SHA1) und legt es unter `~/.google_authenticator`
mit Modus 0400 ab. Der `otpauth://`-Link wird einmalig angezeigt.

Für den Nachweis wird der lokale PAM-Dienst `/etc/pam.d/ga-test` angelegt.
`pamtester` authentifiziert damit einen gültigen Code aus `oathtool` und
weist einen falschen Code zurück. Zusätzlich wurde auf der VM ein echter
SSH-Login mit **Schlüssel und TOTP** über eine temporäre zweite
`sshd`-Instanz (`PAMServiceName=sshd-2fa`, Port 2223) geführt: gültiger Code
akzeptiert, falscher Code abgelehnt (`Accepted`/`Failed
keyboard-interactive/pam` in `auth.log`). Die dauerhafte Einbindung in
`/etc/pam.d/sshd` erfolgt bewusst **nicht** automatisch: Ein falscher
PAM-Stack sperrt den Fernzugriff aus. Der nötige Schnipsel steht in der
Ausgabe des Skripts und im README.

## 8. Testprotokoll

| Nr. | Test | Erwartung | Ergebnis |
|---|---|---|---|
| T1 | `--dry-run` | keine Änderung | bestanden |
| T2 | `sshd -t` | Syntax gültig | bestanden |
| T3 | Key-Login 2222 | erfolgreich | bestanden |
| T4 | Passwort-Login 2222 | abgelehnt | bestanden |
| T5 | Root-Login 2222 | abgelehnt | bestanden |
| T6 | Port 22 nach Finalisierung | geschlossen | bestanden |
| T7 | Rollback-Timer | aktiv | bestanden |
| T8 | `--finalize` | Timer gestoppt | bestanden |
| T9 | UFW-Status | aktiv, deny incoming | bestanden |
| T10 | Fail2ban-Jail | aktiv | bestanden |
| T11 | Ban-Action | Fail2ban + UFW | bestanden |
| T12 | Prüfskript | 0 FAIL | bestanden (22 OK, Lauf vom 13.12.) |
| T13 | Audit-Regeln geladen (VM) | 20/20, `enabled=2` | bestanden (Exit-Code 0) |
| T14 | `audit-rules.service` nach Neustart (VM) | erfolgreich | bestanden (`Result=success`) |
| T15 | Audit-Ereignis `identity` (VM) | `chmod` protokolliert | bestanden (76 Ereignisse) |
| T16 | Audit-Ereignis `privilege_escalation` (VM) | `sudo` protokolliert | bestanden (1148 Ereignisse) |
| T17 | AIDE-Baseline unverändert (VM) | `rc=0` | bestanden (3286 Einträge) |
| T18 | AIDE erkennt neue Datei (VM) | `rc=1` | bestanden (`/etc/aide-test`) |
| T19 | AIDE erkennt Paketänderung (VM) | `rc=5` | bestanden (neu + geändert) |
| T20 | AIDE nach Neustart (VM) | `rc=0` | bestanden (nach `grubenv`-Ausnahme) |
| T21 | TOTP gültig/falsch (VM) | akzeptiert / abgelehnt | bestanden (`pamtester`) |
| T22 | SSH-Login Schlüssel + TOTP (VM) | akzeptiert | bestanden (`Accepted keyboard-interactive/pam`) |
| T23 | SSH-Login falscher TOTP (VM) | abgelehnt | bestanden (`Failed keyboard-interactive/pam`) |
| T24 | `verify --only audit,aide,2fa,kernel` (VM) | 0 FAIL | bestanden (15 OK, 1 WARN) |
| T25 | `harden-system.sh` (VM) | sysctl gesetzt | bestanden (5/5 OK) |
| T26 | Ansible-Rolle (VM) | Idempotenz + Drift-Reparatur | bestanden (changed=6 → 0; Drift changed=5 → 0; nach Reboot 0) |
| T27 | TCP-Portscan (Host → VM) | nur erwarteter SSH-Port offen | bestanden (`2222/tcp` open, SSH-Banner; 21/22/23/80/443 closed/filtered) |

T1–T12 liefen am 13.–14.12.2026 in WSL2. T13–T27 liefen am 14.12.2026 auf der
VirtualBox-VM mit Kernel `7.0.0-30-generic`; das vollständige Protokoll steht
in [`Verifikation-VM-2026-12-14.md`](Verifikation-VM-2026-12-14.md). Die eine
WARN bei T24 ist beabsichtigt: TOTP ist nicht dauerhaft in `sshd` eingebunden,
der echte Login wurde aber über eine temporäre zweite Instanz nachgewiesen.
Der Portscan ist als Rohdatei unter `evidence/portscan-2222-2026-12-14.txt`
abgelegt.

Die Bilder in `images/` zeigen die zugehörigen Konsolenausgaben der
SSH-/Firewall-Tests.

## 9. Fehlersuche

| Problem | Ursache | Lösung |
|---|---|---|
| Fail2ban bannt nicht | veraltetes `journalmatch` (`_COMM=sshd`) | `_COMM=sshd + _COMM=sshd-session` |
| Ban-Test über Loopback wirkungslos | `ignoreself` | Testadresse `203.0.113.9` verwenden |
| Port 22 bleibt offen | `ssh.socket` statt `ssh.service` | Socket-Drop-in schreiben |
| `sshd -t` schlägt fehl | widersprüchliche Direktiven | Drop-in korrigieren, kein Neustart |
| Nach `--finalize` kein Zugriff | Port 22 zu früh geschlossen | Test in zweiter Sitzung vorher |
| auditd startet nicht | WSL2-Kernel ohne Audit-Netlink | auf VM/Server testen; Regeln bleiben gültig |
| Nur 9 von 20 Audit-Regeln geladen | `auditctl` kennt keine Zeilenfortsetzung mit `\` | jede Regel in eine Zeile, `audit-rules.service` prüfen |
| Regeln direkt nach Neustart „fehlen“ | `augenrules` lädt asynchron | bis zu 20 s warten, `enabled=2` prüfen |
| AIDE meldet Verzeichnis-Mtime | WSL schreibt `/etc/resolv.conf` neu | Selektor `f Full` prüft nur Dateien, nicht Verzeichnisse |
| AIDE-Alarm nach jedem Boot | `/boot/grub/grubenv` (`recordfail`) | Datei ausnehmen |
| `ausearch` hängt über SSH | stdin ist eine Pipe, `--input` fehlt | `ausearch --input /var/log/audit/audit.log ...` |
| AIDE-Baseline veraltet nach Updates | Paketdateien legitim geändert | `harden-logging.sh --reinit-aide` |
| TOTP-Code wird abgelehnt | Uhrzeit driftet oder Code schon verbraucht | NTP prüfen, neuen 30-Sekunden-Code verwenden |

## 10. Wirtschaftlichkeit

| Position | Aufwand |
|---|---|
| Einmalige Umsetzung | ca. 16 h |
| Wiederholung auf weiterem Server | ca. 20 Minuten (Skripte) |
| Vermiedener Ausfall durch Aussperrung | mehrere Stunden |
| Vermiedener Vorfall durch offenes SSH | schwer bezifferbar, hohes Risiko |

Der Nutzen liegt vor allem in der **Wiederholbarkeit**: Die Skripte sind
versioniert, geprüft und dokumentiert. Ein weiterer Server benötigt keine
neue Konzeption, sondern nur einen Lauf mit `--dry-run` und Freigabe.

## 11. Sicherheitsbewertung

**Erreicht:**

- keine Passwort-Authentifizierung
- kein Root-Login
- Standard-Deny-Firewall
- Brute-Force-Sperre auf Firewall-Ebene
- nachweisbarer Zielzustand mit Exit-Code
- umkehrbare Änderungen
- Audit-Regeln geladen (20/20, `enabled=2`, auch nach Neustart)
- Audit-Ereignisse zu Identität, sudo und Löschvorgängen im Log nachgewiesen
- AIDE-Baseline mit nachgewiesener Änderungserkennung (neu, geändert, beides)
- TOTP mit bestandenem PAM-Test und echtem SSH-Login (Schlüssel + TOTP)

**Grenzen:**

- gestohlene Schlüssel werden nicht erkannt
- TOTP ist nicht dauerhaft in `sshd` eingebunden (Einbindung bewusst manuell)
- AIDE prüft nur ausgewählte Systempfade
- Audit- und AIDE-Berichte bleiben lokal, kein zentrales Log-Management
- Kernel-Updates benötigen weiterhin einen Neustart
- SSH/UFW/Fail2ban auf WSL2 geprüft; Bare-Metal-Lauf steht aus

## 12. Fazit und Reflexion

Das Projekt zeigt, dass Härtung kein Sammeln von Befehlen ist, sondern eine
Frage der Reihenfolge und der Nachweisbarkeit. Der ursprüngliche Stand hätte
im Betrieb zur Aussperrung geführt, obwohl der Screenshot „aktiv“ aussah.
Erst der echte Test brachte zwei weitere Fehler ans Licht: das fehlende
`journalmatch` und die Socket-Aktivierung.

Die wichtigste Erkenntnis: **Ein Screenshot ist kein Test.** Ein Test hat
eine Erwartung, einen Befehl, ein Ergebnis und einen Exit-Code.

Die Erweiterung um auditd, AIDE und TOTP hat diesen Satz bestätigt — und auf
der VM drei Fehler aufgedeckt, die unter WSL2 unsichtbar geblieben wären:
`auditctl` unterstützt keine Zeilenfortsetzung, `augenrules` lädt Regeln
asynchron, und `grubenv` erzeugt bei jedem Boot einen AIDE-Fehlalarm. Alle drei
sind behoben und durch Tests abgedeckt. Der echte Zwei-Faktor-Login wurde mit
einer temporären zweiten `sshd`-Instanz nachgewiesen; die dauerhafte
Einbindung bleibt bewusst ein manueller, dokumentierter Schritt.

## 13. Quellen

- OpenSSH: `sshd_config(5)`, `ssh_config(5)`
- Ubuntu Server Guide: OpenSSH, UFW
- `ufw(8)`, `sysctl.d(5)`, `systemd.socket(5)`
- Fail2ban: `jail.conf(5)`, `filter.d/sshd.conf`
- auditd: `auditctl(8)`, `audit.rules(7)`, `auditd.conf(5)`
- AIDE: `aide(1)`, `aide.conf(5)`
- PAM: `pam_google_authenticator(8)`, `pamtester(1)`, RFC 6238
- BSI IT-Grundschutz: CON.1, CON.8, OPS.1.1.4, DER.1
- CIS Benchmark für Ubuntu Linux
