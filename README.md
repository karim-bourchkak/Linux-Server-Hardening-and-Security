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
| **CI** | GitHub Actions: Bash-Syntax und ShellCheck (Fehlerstufe) |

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
| Testsystem | Ubuntu 26.04.1 LTS (WSL2, systemd aktiv) |
| Kernel | 6.18.58.1-microsoft-standard-WSL2 |
| SSH | OpenSSH 10.2p1 Ubuntu-2ubuntu3.8 |
| Firewall | UFW, Standard `deny (incoming)` |
| Brute-Force-Schutz | Fail2ban 1.1.0, `banaction = ufw` |
| Testbenutzer | `karim` (UID 1000, Gruppe `sudo`) |
| SSH-Port | `2222/tcp` (Port 22 wird nach der Umstellung geschlossen) |
| Referenz-VM | VirtualBox, Ubuntu Server 26.04.1 |

**Hinweis zur Testumgebung:** Die Verifikation lief auf Ubuntu 26.04.1 LTS
unter WSL2 mit aktiviertem systemd. Die verwendeten Komponenten (`sshd`,
`ssh.socket`, `ufw`, `fail2ban`, `sysctl`, `aide`, `pam_google_authenticator`)
sind dieselben wie auf einem VirtualBox- oder Bare-Metal-Server. Der einzige
Unterschied ist die Virtualisierungsschicht; die Befehle und Prüfungen sind
identisch. Eine Ausnahme ist `auditd`: Der WSL2-Kernel stellt keine
Audit-Schnittstelle bereit, deshalb bleiben die Regeln hier installiert, aber
inaktiv (siehe Abschnitt 8).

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

Die Erweiterung wurde in derselben WSL2-Umgebung ausgeführt. Zwei Punkte
lassen sich hier prinzipiell nicht erzwingen: Der WSL2-Kernel bietet keine
Audit-Schnittstelle, und es läuft kein echter SSH-Login über PAM. Beides wird
unten als Grenze genannt statt als Erfolg verkauft.

`harden-logging.sh --reinit-aide` (echte Ausgabe, gekürzt):

```text
[00:43:59] Pakete bereits installiert: auditd, audispd-plugins, aide, aide-common
[00:43:59] Audit-Regeln installieren
[00:43:59] unveraendert: /etc/audit/rules.d/99-hardening.rules
[00:43:59] max_log_file = 50 (unveraendert)
[00:43:59] WARNUNG: Der laufende Kernel bietet keine nutzbare Audit-Schnittstelle.
[00:43:59] WARNUNG: Das ist typisch fuer WSL2. Regeln liegen bereit, auditd kann hier
[00:43:59] WARNUNG: aber nicht starten. Auf einer echten VM/Server-Installation startet
[00:43:59] WARNUNG: der Dienst mit denselben Dateien.
[00:43:59] AIDE-Konfiguration installieren
[00:43:59] unveraendert: /etc/aide/aide-lab.conf
[00:43:59] AIDE-Konfiguration syntaktisch gueltig
[00:43:59] AIDE-Baseline erzeugen (nur Systempfade, dauert wenige Sekunden)
[00:44:05] Baseline erzeugt: /var/lib/aide/aide-lab.db
[00:44:06] taegliche AIDE-Pruefung aktiv (dailyaidecheck.timer)
```

AIDE-Baseline und Erkennung einer Änderung:

```text
aide --check (unveraendert)                    -> rc=0
touch /etc/aide-test
aide --check                                   -> rc=1
  Added entries: 1
  f++++++++++++++++++: /etc/aide-test
```

TOTP mit `pamtester`:

```text
Positiver Test: gueltiger Code wird erwartet
pamtester: successfully authenticated
Negativer Test: falscher Code muss abgelehnt werden
falscher Code abgelehnt
```

`verify-hardening.sh --only audit,aide,2fa`:

```text
Ergebnis: 9 OK, 2 WARN, 0 FAIL
```

Die beiden WARN sind beabsichtigt: auditd kann auf WSL2 nicht starten, und
TOTP ist nicht in sshd eingebunden. Der vollständige Lauf ergab
`31 OK, 2 WARN, 0 FAIL` (Exit-Code 0).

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
| T13 | Audit-Regeln installiert | 24 Direktiven, `-e 2` gesetzt | **bestanden** |
| T14 | AIDE-Baseline unverändert | `rc=0` | **bestanden** |
| T15 | AIDE erkennt neue Datei | `rc=1`, Eintrag `/etc/aide-test` | **bestanden** |
| T16 | TOTP mit gültigem Code | akzeptiert | **bestanden** (`successfully authenticated`) |
| T17 | TOTP mit falschem Code | abgelehnt | **bestanden** |
| T18 | `verify --only audit,aide,2fa` | 0 FAIL | **bestanden** (9 OK, 2 WARN) |
| T19 | Vollständiger Prüflauf | 0 FAIL | **bestanden** (31 OK, 2 WARN, 0 FAIL) |

Die Tests T13–T19 liefen am 14.12.2026 in WSL2. Die beiden WARN sind
dokumentierte Grenzen der Umgebung, keine Fehler: Der WSL2-Kernel hat keine
Audit-Schnittstelle, und TOTP ist bewusst nicht in `sshd` eingebunden.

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
- **TOTP ist vorbereitet und mit `pamtester` nachgewiesen, aber nicht in
  `sshd` eingebunden.** Ein echter Zwei-Faktor-SSH-Login wurde hier nicht
  getestet, weil in WSL2 kein sshd-Login über PAM läuft.
- **auditd ist installiert und konfiguriert, läuft auf WSL2 aber nicht.** Der
  Kernel bietet keine Audit-Schnittstelle (`auditctl -s` schlägt fehl). Die
  Regeln sind auf einer echten VM/Server-Installation wiederverwendbar, dort
  aber noch nicht abgenommen.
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
- Getestet wurde auf WSL2, nicht auf Hardware. Die VirtualBox-Referenz
  zeigt den Ausgangszustand, nicht den vollständigen Testlauf.

---

## 9. Erweiterungsmöglichkeiten

- **TOTP in `sshd` aktivieren** und mit einem echten Login in zweiter Sitzung
  abnehmen (der vorbereitete PAM-Test ist dafür die Vorstufe)
- **auditd auf einer VM in Betrieb nehmen** und die 24 Regeln mit einem
  echten Ereignis prüfen (`ausearch -k identity`)
- **AIDE-Berichte per Mail** oder in ein zentrales Log-System leiten
- **CrowdSec** statt Fail2ban, mit Community-Sperrlisten
- **Lynis** oder **OpenSCAP** für einen CIS-Benchmark-Vergleich
- **Ansible**-Rolle statt Bash, um mehrere Server gleichzeitig zu härten
- Automatischer Neustart in ein Wartungsfenster nach Kernel-Updates

---

## 10. Fazit und Reflexion

Der wichtigste Lerneffekt war nicht ein einzelner Befehl, sondern die
Reihenfolge: **Erst prüfen, dann starten, dann die Firewall anpassen.** Der
ursprüngliche Stand des Repositories hätte im Betrieb zu einer Aussperrung
geführt, obwohl der Screenshot „aktiv“ aussah. Ein Screenshot beweist nur,
was zum Zeitpunkt der Aufnahme sichtbar war — nicht, ob die Konfiguration
einen Neustart übersteht.

Zwei Fehler wurden erst durch echtes Testen sichtbar: das fehlende
`journalmatch` für `sshd-session` und die Notwendigkeit, den neuen Port vor
dem Schließen des alten nachzuweisen. Beide sind jetzt dokumentiert und
durch Tests abgedeckt.

Offen bleibt bewusst: die Einbindung von TOTP in einen echten SSH-Login, der
Betrieb von auditd auf einer VM, zentrale Logs und ein Neustartplan. Diese
Punkte sind in Abschnitt 8 als Grenzen benannt, statt sie zu verschweigen.

Neu dazugekommen ist die Erfahrung, dass „installiert“ nicht „wirksam“ heißt:
`auditd` und `pam_google_authenticator` waren schnell installiert, aber erst
die Prüfung zeigte, was die Umgebung tatsächlich hergibt. Genau diese
Unterscheidung ist der Unterschied zwischen einer Konfiguration und einem
Nachweis.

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
├── docs/
│   └── Projektdokumentation.md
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
