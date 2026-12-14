# Ansible-Rolle `linux_hardening`

Diese Rolle bildet die Basishärtung aus den Bash-Skripten idempotent ab.
Sie ist kein Ersatz für die Skripte, sondern der Weg, denselben Zustand auf
mehreren Hosts herzustellen.

## Umfang

| Aufgabe | Umsetzung |
|---|---|
| Pakete | `auditd`, `audispd-plugins`, `aide`, `aide-common` |
| Kernel-Parameter | `/etc/sysctl.d/99-hardening.conf` aus `sysctl_settings`; abweichende Laufzeitwerte werden sofort gesetzt |
| SSH | Drop-in `99-hardening.conf` mit Port, `PasswordAuthentication no`, `PermitRootLogin no` |
| cloud-init | `50-cloud-init.conf` wird deaktiviert, `ssh_pwauth: false` verhindert das Neuschreiben |
| Audit | `99-hardening.rules` wird installiert, `auditd` neu gestartet und die geladene Regelmenge geprüft |
| Dateiintegrität | `aide-lab.conf` wird installiert und mit `--config-check` validiert |
| Timer | `dailyaidecheck.timer` aktiviert |
| Selbstprüfung | `sshd -T` wird geprüft; `passwordauthentication no`, `permitrootlogin no` und der Zielport müssen wirksam sein |

## Bewusst nicht im Umfang

- **UFW und Fail2ban.** Die Firewall wird von `scripts/harden-firewall.sh`
  gesetzt, weil dort Portprüfung, Rollback und die Reihenfolge
  „neuen Port zuerst öffnen“ implementiert sind. Eine Firewall-Regel ohne
  diese Prüfung kann den Fernzugriff abschneiden.
- **TOTP-Einbindung in `sshd`.** Das bleibt ein manueller Schritt, damit
  niemand sich mit einem falschen PAM-Stack aussperrt (siehe `setup-2fa.sh`).
- **AIDE-Baseline.** Die Baseline wird bewusst mit
  `harden-logging.sh --reinit-aide` erzeugt, nicht bei jedem Playbook-Lauf.
- **Mehrserver-Rollout.** Getestet ist der Lauf gegen den Zielhost selbst
  (`ansible_connection=local`). Weitere Hosts werden im Inventar ergänzt.

## Aufruf

```bash
cd ansible
ansible-playbook --syntax-check -i inventory/hosts.ini playbook.yml

# Port 2222 ist der Zielzustand. Zeigt die Portweiterleitung noch auf 22,
# den Port für diesen Lauf überschreiben:
ansible-playbook -i inventory/hosts.ini playbook.yml -e sshd_port=22
```

`become` ist in `ansible.cfg` aktiviert; der Benutzer braucht `sudo`.
Ein zweiter Lauf muss `changed=0` melden. Genau das ist der Idempotenz-Nachweis.

## Abnahme

Nach dem Lauf:

```bash
sudo sshd -T | grep -E '^(port|passwordauthentication|permitrootlogin) '
sudo auditctl -s | grep enabled          # enabled 2
sudo auditctl -l | grep -cE '^-(w|a) '   # 20
sudo bash scripts/verify-hardening.sh --only audit,aide,kernel
```

Der Lauf auf der Test-VM ist in
[`../docs/Verifikation-VM-2026-12-14.md`](../docs/Verifikation-VM-2026-12-14.md)
dokumentiert.
