"""Mini SOC de estudo: logs sintéticos, detecção e investigação.

Todos os dados são fictícios e gerados neste arquivo com seed fixa:
IPs das faixas de documentação (RFC 5737), domínios ``.invalid`` e
usuários inventados. Nenhum log real, nenhuma rede real é tocada.
"""
from __future__ import annotations

import csv
import html
import io
import json
import random
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

BASE = datetime(2026, 12, 30, 2, 0, tzinfo=timezone.utc)
SEED = 42


@dataclass(frozen=True)
class Event:
    ts: datetime
    source: str          # auth | email | firewall | dns | http
    kind: str            # logon_failed | logon_success | email_click | port_probe | ...
    src_ip: str
    user: str = ""
    host: str = ""
    detail: str = ""

    def as_row(self) -> dict:
        row = asdict(self)
        row["ts"] = self.ts.strftime("%Y-%m-%dT%H:%M:%SZ")
        return row


@dataclass
class Alert:
    rule: str
    title: str
    severity: str        # alta | média | baixa
    mitre_tactic: str
    mitre_technique: str
    src_ip: str
    first_seen: datetime
    last_seen: datetime
    evidence: int
    summary: str
    iocs: list = field(default_factory=list)

    def as_row(self) -> dict:
        row = asdict(self)
        row["first_seen"] = self.first_seen.strftime("%Y-%m-%dT%H:%M:%SZ")
        row["last_seen"] = self.last_seen.strftime("%Y-%m-%dT%H:%M:%SZ")
        row["iocs"] = "; ".join(self.iocs)
        return row


# ---------------------------------------------------------------- logs sintéticos
def generate_logs(seed: int = SEED) -> list[Event]:
    """Gera um turno de logs fictícios com 3 ataques e ruído normal."""
    rng = random.Random(seed)
    events: list[Event] = []

    # Ruído normal: logons certos, DNS e HTTP de usuários fictícios.
    users = ["ana.costa", "bruno.lima", "carla.melo", "diego.rocha", "elisa.prado"]
    for i in range(240):
        ts = BASE + timedelta(minutes=rng.randint(0, 420), seconds=rng.randint(0, 59))
        user = rng.choice(users)
        ip = f"192.0.2.{rng.randint(10, 60)}"  # faixa de documentação
        kind = rng.choice(["logon_success", "dns_query", "http_request"])
        source = {"logon_success": "auth", "dns_query": "dns", "http_request": "http"}[kind]
        detail = {"logon_success": "4624 logon ok", "dns_query": "intranet.exemplo.invalid",
                  "http_request": "GET /painel 200"}[kind]
        events.append(Event(ts, source, kind, ip, user, f"WS-{user.split('.')[0].upper()}", detail))
    # Dois erros de digitação de senha: abaixo do limiar, não pode alertar.
    for minute in (95, 97):
        events.append(Event(BASE + timedelta(minutes=minute), "auth", "logon_failed",
                            "192.0.2.21", "ana.costa", "WS-ANA", "4625 senha incorreta"))

    # Ataque 1 — brute force seguido de logon válido (o caso investigado).
    attacker = "203.0.113.45"
    targets = users + ["svc_backup"]
    start = BASE + timedelta(minutes=30)
    for i in range(42):
        events.append(Event(start + timedelta(seconds=i * 14), "auth", "logon_failed",
                            attacker, targets[i % len(targets)], "SRV-ARQUIVOS",
                            "4625 logon falhou (rede)"))
    events.append(Event(start + timedelta(minutes=11), "auth", "logon_success",
                        attacker, "svc_backup", "SRV-ARQUIVOS", "4624 logon ok tipo 3"))
    events.append(Event(start + timedelta(minutes=14), "auth", "group_change",
                        attacker, "svc_backup", "SRV-ARQUIVOS", "4732 usuário adicionado a grupo"))

    # Ataque 2 — phishing: e-mail com SPF/DKIM/DMARC falhando e clique.
    phish_ip = "198.51.100.77"
    t = BASE + timedelta(minutes=150)
    events.append(Event(t, "email", "email_received", phish_ip, "ana.costa", "WS-ANA",
                        "remetente suporte@banco-seguro.exemplo.invalid SPF=fail DKIM=fail DMARC=fail"))
    events.append(Event(t + timedelta(minutes=3), "email", "email_click", phish_ip,
                        "ana.costa", "WS-ANA",
                        "clique em login-banco.exemplo.invalid/validar"))
    events.append(Event(t + timedelta(minutes=4), "http", "http_request", phish_ip,
                        "ana.costa", "WS-ANA", "POST /validar 200 (credencial enviada)"))

    # Ataque 3 — port scan: muitas portas distintas do mesmo IP.
    scanner = "198.51.100.23"
    t = BASE + timedelta(minutes=260)
    ports = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 1433,
             1521, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 27017, 9200]
    for i, port in enumerate(ports * 2):
        events.append(Event(t + timedelta(seconds=i * 6), "firewall", "port_probe",
                            scanner, "", "FW-BORDA", f"deny tcp/{port}"))

    return sorted(events, key=lambda e: e.ts)


# ---------------------------------------------------------------- regras de detecção
@dataclass(frozen=True)
class Thresholds:
    brute_force_failures: int = 20      # falhas do mesmo IP
    brute_force_window_min: int = 15
    port_scan_ports: int = 15           # portas distintas do mesmo IP
    port_scan_window_min: int = 10


def _window(events, minutes):
    """Maior janela deslizante: devolve (início, fim, quantidade)."""
    best = (None, None, 0)
    for i, ev in enumerate(events):
        limit = ev.ts + timedelta(minutes=minutes)
        j = i
        while j < len(events) and events[j].ts <= limit:
            j += 1
        if j - i > best[2]:
            best = (ev.ts, events[j - 1].ts, j - i)
    return best


def detect_brute_force(events, th=Thresholds()):
    by_ip = defaultdict(list)
    for ev in events:
        if ev.kind == "logon_failed":
            by_ip[ev.src_ip].append(ev)
    alerts = []
    for ip, fails in by_ip.items():
        first, last, count = _window(fails, th.brute_force_window_min)
        if count < th.brute_force_failures:
            continue
        users = sorted({e.user for e in fails})
        success = [e for e in events if e.kind == "logon_success"
                   and e.src_ip == ip and e.ts > first]
        severity = "alta" if success else "média"
        summary = (f"{count} falhas de logon em {th.brute_force_window_min} min "
                   f"contra {len(users)} contas"
                   + ("; depois houve logon válido do mesmo IP" if success else ""))
        alerts.append(Alert(
            "brute-force", "Brute force de logon", severity,
            "Credential Access", "T1110 Brute Force", ip, first, last, count,
            summary, [f"ip:{ip}"] + [f"conta:{u}" for u in users]))
    return alerts


def detect_phishing(events, th=Thresholds()):
    alerts = []
    for ev in events:
        if ev.kind != "email_click":
            continue
        received = [e for e in events if e.kind == "email_received"
                    and e.user == ev.user and e.ts <= ev.ts]
        auth_fail = any("SPF=fail" in e.detail and "DMARC=fail" in e.detail
                        for e in received)
        if not auth_fail:
            continue
        domain = ev.detail.split(" em ")[-1].split("/")[0]
        alerts.append(Alert(
            "phishing-click", "Clique em phishing com autenticação falhando", "alta",
            "Initial Access", "T1566 Phishing", ev.src_ip, received[0].ts, ev.ts, 2,
            f"{ev.user} clicou em link de e-mail com SPF/DKIM/DMARC falhando",
            [f"ip:{ev.src_ip}", f"dominio:{domain}", f"conta:{ev.user}"]))
    return alerts


def detect_port_scan(events, th=Thresholds()):
    by_ip = defaultdict(list)
    for ev in events:
        if ev.kind == "port_probe":
            by_ip[ev.src_ip].append(ev)
    alerts = []
    for ip, probes in by_ip.items():
        first, last, count = _window(probes, th.port_scan_window_min)
        ports = {e.detail.rsplit("/", 1)[-1] for e in probes
                 if first <= e.ts <= last}
        if len(ports) < th.port_scan_ports:
            continue
        alerts.append(Alert(
            "port-scan", "Varredura de portas", "média",
            "Discovery", "T1046 Network Service Discovery", ip, first, last,
            count, f"{len(ports)} portas distintas sondadas em "
                   f"{th.port_scan_window_min} min, todas negadas no firewall",
            [f"ip:{ip}"] + [f"porta:{p}" for p in sorted(ports, key=int)[:8]]))
    return alerts


def run_detections(events, th=Thresholds()):
    alerts = (detect_brute_force(events, th) + detect_phishing(events, th)
              + detect_port_scan(events, th))
    return sorted(alerts, key=lambda a: a.first_seen)


# ---------------------------------------------------------------- investigação
def investigate(events, alerts):
    """Correlaciona o alerta de brute force com o que veio depois do mesmo IP."""
    brute = next((a for a in alerts if a.rule == "brute-force"), None)
    if brute is None:
        return {"verdict": "sem caso", "timeline": [], "iocs": [], "actions": []}
    related = [e for e in events if e.src_ip == brute.src_ip]
    timeline = [{"hora_utc": e.ts.strftime("%H:%M:%S"), "fonte": e.source,
                 "evento": e.kind, "conta": e.user, "host": e.host,
                 "detalhe": e.detail} for e in related
                if e.kind != "logon_failed"]
    timeline.insert(0, {"hora_utc": brute.first_seen.strftime("%H:%M:%S"),
                        "fonte": "auth", "evento": "brute_force_inicio",
                        "conta": "6 contas", "host": "SRV-ARQUIVOS",
                        "detalhe": f"{brute.evidence} falhas 4625 em "
                                   f"{(brute.last_seen - brute.first_seen).seconds // 60} min"})
    success = any(e.kind == "logon_success" for e in related)
    verdict = ("positivo verdadeiro, severidade alta: brute force terminou em "
               "logon válido e mudança de grupo" if success
               else "tentativa bloqueada: sem logon válido depois das falhas")
    return {
        "caso": "Brute force contra SRV-ARQUIVOS (logs sintéticos)",
        "veredito": verdict,
        "mitre": ["T1110 Brute Force", "T1078 Valid Accounts",
                  "T1098 Account Manipulation"],
        "timeline": timeline,
        "iocs": sorted({i for a in alerts for i in a.iocs if not i.startswith("porta:")}),
        "acoes_recomendadas": [
            "Bloquear o IP de origem no firewall de borda",
            "Desabilitar svc_backup e trocar a senha (conta de serviço comprometida)",
            "Reverter a mudança de grupo e auditar o que a conta acessou",
            "Ativar MFA e bloqueio após N falhas no logon de rede",
            "Caçar o mesmo IP e as contas alvo nos logs dos últimos 30 dias",
        ],
    }


# ---------------------------------------------------------------- dashboard
def dashboard_svg(alerts, total_events):
    by_sev = Counter(a.severity for a in alerts)
    rows = [("alta", "#DC2626"), ("média", "#F97316"), ("baixa", "#2563EB")]
    bars = ""
    for i, (sev, color) in enumerate(rows):
        n = by_sev.get(sev, 0)
        width = 60 + n * 160
        y = 120 + i * 70
        bars += (f'<text x="60" y="{y + 28}" fill="#E7E2F2" font-size="24">{sev}</text>'
                 f'<rect x="190" y="{y}" width="{width}" height="38" rx="8" fill="{color}"/>'
                 f'<text x="{205 + width}" y="{y + 28}" fill="#E7E2F2" font-size="24">{n}</text>')
    return f'''<svg xmlns="http://www.w3.org/2000/svg" width="800" height="450" viewBox="0 0 800 450" role="img" aria-labelledby="t d"><title id="t">Mini SOC</title><desc id="d">Alertas por severidade a partir de logs sintéticos</desc>
<rect width="800" height="450" fill="#17131F"/>
<text x="60" y="70" fill="#FFFFFF" font-size="34" font-weight="700">Mini SOC — alertas</text>
<text x="60" y="102" fill="#A79FC0" font-size="19">{total_events} eventos sintéticos analisados · {len(alerts)} alertas</text>
{bars}
<text x="60" y="415" fill="#A79FC0" font-size="17">brute force · phishing · port scan — MITRE ATT&amp;CK</text>
<text x="735" y="432" fill="#5E5575" font-size="13">oguro</text></svg>'''


def dashboard_html(events, alerts, case):
    def esc(v):
        return html.escape(str(v))
    alert_rows = "".join(
        f"<tr><td>{esc(a.severity)}</td><td>{esc(a.title)}</td>"
        f"<td>{esc(a.mitre_technique)}</td><td>{esc(a.src_ip)}</td>"
        f"<td>{a.evidence}</td><td>{esc(a.summary)}</td></tr>" for a in alerts)
    timeline_rows = "".join(
        f"<tr><td>{esc(t['hora_utc'])}</td><td>{esc(t['evento'])}</td>"
        f"<td>{esc(t['conta'])}</td><td>{esc(t['detalhe'])}</td></tr>"
        for t in case["timeline"])
    actions = "".join(f"<li>{esc(a)}</li>" for a in case["acoes_recomendadas"])
    return f"""<!DOCTYPE html><html lang="pt-BR"><head><meta charset="utf-8">
<title>Mini SOC — dashboard</title>
<style>body{{font-family:system-ui;background:#17131F;color:#E7E2F2;margin:2rem}}
table{{border-collapse:collapse;width:100%}}td,th{{border:1px solid #3A2E4D;padding:.5rem;text-align:left}}
.aviso{{background:#3A2E4D;padding:1rem;border-radius:8px}}</style></head><body>
<h1>Mini SOC — dashboard</h1>
<p class="aviso">Logs 100% sintéticos (seed {SEED}): IPs de documentação, domínios .invalid,
usuários fictícios. Nenhuma rede real foi monitorada.</p>
<p>{len(events)} eventos analisados · {len(alerts)} alertas</p>
<h2>Alertas</h2><table><tr><th>Severidade</th><th>Regra</th><th>MITRE</th><th>Origem</th>
<th>Evidências</th><th>Resumo</th></tr>{alert_rows}</table>
<h2>Investigação</h2><p><strong>Veredito:</strong> {esc(case['veredito'])}</p>
<table><tr><th>Hora UTC</th><th>Evento</th><th>Conta</th><th>Detalhe</th></tr>{timeline_rows}</table>
<h3>Ações recomendadas</h3><ul>{actions}</ul>
<p style="color:#5E5575">oguro</p></body></html>"""


def _csv(rows, fields):
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=fields)
    writer.writeheader()
    writer.writerows(rows)
    return buf.getvalue()


def main(root: Path | None = None):
    root = root or Path(__file__).resolve().parent.parent
    events = generate_logs()
    alerts = run_detections(events)
    case = investigate(events, alerts)
    (root / "data").mkdir(exist_ok=True)
    (root / "results").mkdir(exist_ok=True)
    (root / "data" / "logs_sinteticos.csv").write_text(
        _csv([e.as_row() for e in events],
             ["ts", "source", "kind", "src_ip", "user", "host", "detail"]),
        encoding="utf-8")
    (root / "results" / "alertas.csv").write_text(
        _csv([a.as_row() for a in alerts],
             ["rule", "title", "severity", "mitre_tactic", "mitre_technique",
              "src_ip", "first_seen", "last_seen", "evidence", "summary", "iocs"]),
        encoding="utf-8")
    (root / "results" / "investigacao.json").write_text(
        json.dumps(case, ensure_ascii=False, indent=2), encoding="utf-8")
    (root / "results" / "dashboard.svg").write_text(
        dashboard_svg(alerts, len(events)), encoding="utf-8")
    (root / "results" / "dashboard.html").write_text(
        dashboard_html(events, alerts, case), encoding="utf-8")
    print(f"eventos={len(events)} alertas={len(alerts)}")
    for a in alerts:
        print(f"- [{a.severity}] {a.title} ({a.mitre_technique}) "
              f"origem={a.src_ip} evidências={a.evidence}")
    print(f"veredito: {case['veredito']}")
    return events, alerts, case


if __name__ == "__main__":
    main()
