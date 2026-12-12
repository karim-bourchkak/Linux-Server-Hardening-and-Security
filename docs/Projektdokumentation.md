# Projektdokumentation — Linux-Server-Härtung

| | |
|---|---|
| **Projekt** | Härtung eines Ubuntu-Servers (SSH, UFW, Fail2ban, System-Baseline) |
| **Autor** | Abdelkarim Bourchkak |
| **Bezug** | Fachinformatiker für Systemintegration |
| **Testumgebung** | Ubuntu 26.04.1 LTS, systemd, OpenSSH 10.2p1, Fail2ban 1.1.0 |
| **Stand** | Dezember 2026 |

---

## 1. Einleitung

Server werden häufig mit der Standardinstallation in Betrieb genommen und
danach nicht weiter abgesichert. SSH erlaubt Passwörter, der Root-Login ist
aktiv, eine Firewall fehlt. Automatisierte Scanner finden solche Systeme
innerhalb weniger Stunden.

Dieses Projekt härtet einen Ubuntu-Server reproduzierbar: SSH nur noch per
Schlüssel auf Port 2222, UFW mit Standard-Deny, Fail2ban als zweite
Schicht, Kernel-Parameter und automatische Sicherheitsupdates. Jede
Änderung wird vor dem Neustart geprüft und kann automatisch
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

## 4. Projektumfang und Abgrenzung

**Im Umfang:**

- SSH-Härtung inklusive Socket-Aktivierung
- Firewall-Regeln und Fail2ban
- System-Baseline (Updates, sysctl, Zeitsynchronisation)
- Prüfskript mit Exit-Code
- Dokumentation und Testprotokoll

**Nicht im Umfang:**

- Zwei-Faktor-Authentifizierung
- Zentrales Log-Management
- Datei-Integritätsprüfung (AIDE)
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
| Test | 3 h | Zugriffstests, Ban-Test, Prüfskript |
| Dokumentation | 2 h | README, Projektdokumentation |
| **Summe** | **13 h** | |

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
| T12 | Prüfskript | 0 FAIL | bestanden (22 OK) |

Die Bilder in `images/` zeigen die zugehörigen Konsolenausgaben.

## 9. Fehlersuche

| Problem | Ursache | Lösung |
|---|---|---|
| Fail2ban bannt nicht | veraltetes `journalmatch` (`_COMM=sshd`) | `_COMM=sshd + _COMM=sshd-session` |
| Ban-Test über Loopback wirkungslos | `ignoreself` | Testadresse `203.0.113.9` verwenden |
| Port 22 bleibt offen | `ssh.socket` statt `ssh.service` | Socket-Drop-in schreiben |
| `sshd -t` schlägt fehl | widersprüchliche Direktiven | Drop-in korrigieren, kein Neustart |
| Nach `--finalize` kein Zugriff | Port 22 zu früh geschlossen | Test in zweiter Sitzung vorher |

## 10. Wirtschaftlichkeit

| Position | Aufwand |
|---|---|
| Einmalige Umsetzung | ca. 13 h |
| Wiederholung auf weiterem Server | ca. 15 Minuten (Skripte) |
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

**Grenzen:**

- gestohlene Schlüssel werden nicht erkannt
- keine Zwei-Faktor-Authentifizierung
- keine Datei-Integritätsprüfung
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

## 13. Quellen

- OpenSSH: `sshd_config(5)`, `ssh_config(5)`
- Ubuntu Server Guide: OpenSSH, UFW
- `ufw(8)`, `sysctl.d(5)`, `systemd.socket(5)`
- Fail2ban: `jail.conf(5)`, `filter.d/sshd.conf`
- BSI IT-Grundschutz: CON.1, CON.8, OPS.1.1.4, DER.1
- CIS Benchmark für Ubuntu Linux
