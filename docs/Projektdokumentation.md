# Projektdokumentation — Linux-Server-Härtung

| | |
|---|---|
| **Projekt** | Härtung eines Ubuntu-Servers (SSH, UFW, Fail2ban, auditd, AIDE, TOTP, System-Baseline) |
| **Autor** | Abdelkarim Bourchkak |
| **Bezug** | Fachinformatiker für Systemintegration |
| **Testumgebung** | Ubuntu 26.04.1 LTS, systemd, OpenSSH 10.2p1, Fail2ban 1.1.0, auditd 4.1.2, AIDE 0.19.2 |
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
nachträgliche Dateiänderungen, und ein TOTP-Modul bereitet Zwei-Faktor vor.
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
| Z10 | TOTP ist eingerichtet und per PAM-Test nachgewiesen |

## 4. Projektumfang und Abgrenzung

**Im Umfang:**

- SSH-Härtung inklusive Socket-Aktivierung
- Firewall-Regeln und Fail2ban
- System-Baseline (Updates, sysctl, Zeitsynchronisation)
- Audit-Regeln für auditd und AIDE-Baseline
- TOTP-Einrichtung mit lokalem PAM-Nachweis
- Prüfskript mit Exit-Code
- Dokumentation und Testprotokoll

**Nicht im Umfang:**

- Einbindung von TOTP in einen echten SSH-Login (nur vorbereitet und mit
  `pamtester` getestet)
- Betrieb von auditd auf einer VM (auf WSL2 nicht möglich)
- Zentrales Log-Management
- Härtung von Webservern oder Datenbanken
- Mehrserver-Rollout über Ansible

## 5. Netzplan

| Komponente | Wert |
|---|---|
| Testsystem | Ubuntu 26.04.1 LTS (WSL2, systemd) |
| SSH-Port (neu) | 2222/tcp |
| SSH-Port (alt) | 22/tcp, wird geschlossen |
| Testbenutzer | `karim`, UID 1000, Gruppe `sudo` |
| Firewall | UFW, `deny (incoming)`, `allow (outgoing)` |
| Brute-Force-Schutz | Fail2ban, `banaction = ufw` |
| Auditierung | auditd 4.1.2, 24 Regeln, `-e 2` |
| Dateiintegrität | AIDE 0.19.2, eigene Baseline für Systempfade |
| Zwei-Faktor | TOTP (RFC 6238), `pam_google_authenticator` 1.11 |
| Referenz-VM | VirtualBox, Ubuntu Server 26.04.1 |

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
bewusst streng: Änderungen an den Regeln erfordern einen Reboot.

Die AIDE-Konfiguration `config/aide/aide-lab.conf` prüft nur ausgewählte
Systempfade (`/etc`, `/bin`, `/sbin`, `/usr/bin`, `/usr/sbin`,
`/usr/lib/systemd/system`, `/boot`, `/root`). Ein vollständiger Scan des
Dateisystems wäre langsam und würde bei jedem Log- oder Cache-Schreibvorgang
Alarm auslösen. Bewertet werden nur reguläre Dateien, keine
Verzeichnis-Metadaten — sonst erzeugt WSL beim Neuschreiben von
`/etc/resolv.conf` einen Fehlalarm. Die Baseline liegt unter
`/var/lib/aide/aide-lab.db`; der Timer `dailyaidecheck.timer` prüft täglich.

Beide Schritte sind idempotent. Unveränderte Konfigurationsdateien werden
nicht neu geschrieben, damit die AIDE-Baseline nicht durch bloßes erneutes
Ausführen „veraltet“.

### 7.8 Zwei-Faktor (TOTP)

`setup-2fa.sh` erzeugt für einen Benutzer ein TOTP-Geheimnis nach RFC 6238
(30 Sekunden, 6 Stellen, SHA1) und legt es unter `~/.google_authenticator`
mit Modus 0400 ab. Der `otpauth://`-Link wird einmalig angezeigt.

Für den Nachweis wird der lokale PAM-Dienst `/etc/pam.d/ga-test` angelegt.
`pamtester` authentifiziert damit einen gültigen Code aus `oathtool` und
weist einen falschen Code zurück. Die Einbindung in `/etc/pam.d/sshd` erfolgt
bewusst **nicht** automatisch: Ein falscher PAM-Stack sperrt den
Fernzugriff aus. Der nötige Schnipsel steht in der Ausgabe des Skripts und im
README.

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
| T13 | Audit-Regeln installiert | 24 Direktiven, `-e 2` | bestanden |
| T14 | AIDE-Baseline unverändert | `rc=0` | bestanden |
| T15 | AIDE erkennt neue Datei | `rc=1`, Eintrag `/etc/aide-test` | bestanden |
| T16 | TOTP gültiger Code | akzeptiert | bestanden |
| T17 | TOTP falscher Code | abgelehnt | bestanden |
| T18 | `--only audit,aide,2fa` | 0 FAIL | bestanden (9 OK, 2 WARN) |
| T19 | Vollständiger Prüflauf | 0 FAIL | bestanden (31 OK, 2 WARN, 0 FAIL) |

T13–T19 wurden am 14.12.2026 in WSL2 ausgeführt. Die beiden WARN sind
dokumentierte Grenzen: Der WSL2-Kernel bietet keine Audit-Schnittstelle, und
TOTP ist nicht in `sshd` eingebunden.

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
| AIDE meldet Verzeichnis-Mtime | WSL schreibt `/etc/resolv.conf` neu | Selektor `f Full` prüft nur Dateien, nicht Verzeichnisse |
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
- Audit-Regeln installiert (24 Direktiven, unveränderlich bis Neustart)
- AIDE-Baseline mit nachgewiesener Änderungserkennung
- TOTP-Modul mit bestandenem PAM-Test (gültig/falsch)

**Grenzen:**

- gestohlene Schlüssel werden nicht erkannt
- TOTP ist nicht in `sshd` eingebunden; der echte Zwei-Faktor-Login steht aus
- auditd läuft auf WSL2 nicht; Regeln sind dort nicht abgenommen
- AIDE prüft nur ausgewählte Systempfade
- kein zentrales Log-Management
- Kernel-Updates benötigen weiterhin einen Neustart
- Test auf WSL2 statt auf Hardware

## 12. Fazit und Reflexion

Das Projekt zeigt, dass Härtung kein Sammeln von Befehlen ist, sondern eine
Frage der Reihenfolge und der Nachweisbarkeit. Der ursprüngliche Stand hätte
im Betrieb zur Aussperrung geführt, obwohl der Screenshot „aktiv“ aussah.
Erst der echte Test brachte zwei weitere Fehler ans Licht: das fehlende
`journalmatch` und die Socket-Aktivierung.

Die wichtigste Erkenntnis: **Ein Screenshot ist kein Test.** Ein Test hat
eine Erwartung, einen Befehl, ein Ergebnis und einen Exit-Code.

Die Erweiterung um auditd, AIDE und TOTP hat diesen Satz bestätigt.
`auditd` ließ sich installieren, aber nicht starten; das Modul
`pam_google_authenticator` funktionierte im PAM-Test, ohne dass ein echter
SSH-Login damit geprüft wurde. Beides steht jetzt ausdrücklich als Grenze in
der Dokumentation, statt als Erfolg zu erscheinen.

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
