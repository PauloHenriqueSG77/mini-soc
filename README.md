# Mini SOC — detecção e investigação com logs sintéticos

> **Dados 100% sintéticos e declarados.** Os logs são gerados por código, com seed
> fixa: IPs das faixas de documentação da RFC 5737 (`192.0.2.0/24`,
> `198.51.100.0/24`, `203.0.113.0/24`), domínios `.invalid` e usuários fictícios.
> Nenhuma rede real foi monitorada e nenhum ataque real aconteceu.

Projeto de estudo em cibersegurança defensiva: um mini SOC (Security Operations
Center) em Python puro que gera um turno de logs, aplica regras de detecção
mapeadas ao MITRE ATT&CK, gera alertas com IOCs e investiga o caso mais grave
até o veredito — o fluxo que um analista SOC nível 1 faz: alerta → evidência →
timeline → veredito → ação recomendada.

## O que foi analisado

- **337 eventos** sintéticos de um turno (02:00–09:00 UTC): logons, e-mail,
  firewall, DNS e HTTP, incluindo ruído normal e 2 erros de digitação de senha.
- **3 alertas**, um de cada regra, e nenhum falso positivo no ruído:

| Severidade | Regra | MITRE ATT&CK | Evidência |
|---|---|---|---|
| alta | Brute force de logon | T1110 Brute Force | 42 falhas 4625 em ~10 min contra 6 contas, depois logon válido do mesmo IP |
| alta | Clique em phishing | T1566 Phishing | e-mail com SPF/DKIM/DMARC falhando + clique 3 min depois |
| média | Varredura de portas | T1046 Network Service Discovery | 24 portas distintas sondadas em 5 min, todas negadas |

## Regras de detecção (limiares configuráveis)

1. **Brute force** — 20+ falhas de logon do mesmo IP em 15 min (janela
   deslizante). Se depois houver logon válido do mesmo IP, a severidade sobe
   para alta: tentativa que virou acesso muda a conversa.
2. **Phishing** — clique em link de e-mail cuja autenticação (SPF + DMARC)
   falhou. Clique em e-mail legítimo não alerta (teste cobre isso).
3. **Port scan** — 15+ portas **distintas** do mesmo IP em 10 min. Repetir a
   mesma porta 60 vezes não é varredura (teste cobre isso também).

## Investigação do caso

O alerta de brute force foi correlacionado com os eventos seguintes do mesmo IP:

- 02:30 UTC — início: 42 falhas contra 6 contas em SRV-ARQUIVOS
- 02:41 UTC — logon válido (4624) da conta de serviço `svc_backup`
- 02:44 UTC — conta adicionada a um grupo (4732)

**Veredito: positivo verdadeiro, severidade alta** — T1110 (brute force) →
T1078 (conta válida) → T1098 (manipulação de conta). IOCs e ações recomendadas
(bloquear IP, desabilitar a conta, reverter o grupo, MFA, caça retroativa) estão
em [`results/investigacao.json`](results/investigacao.json) e no dashboard.

## Como rodar

```bash
python3 src/mini_soc.py            # gera logs, alertas, investigação e dashboard
python3 -m unittest discover -s tests -v   # 8 testes
```

Sem dependências externas: só biblioteca padrão do Python 3.10+.

Saídas: `data/logs_sinteticos.csv`, `results/alertas.csv`,
`results/investigacao.json`, `results/dashboard.html` e `results/dashboard.svg`.

## Limites honestos

- Log sintético prova o **método** (regra, limiar, correlação, veredito), não
  experiência com SIEM real: não há Splunk/Wazuh/Sentinel aqui, nem telemetria
  de endpoint de verdade.
- As regras são de limiar simples; SOC real cruza reputação de IP, horário,
  geolocalização e comportamento da conta antes de escalar.
- O próximo passo natural é o mesmo desenho sobre um lab com Wazuh e logs de
  uma VM própria.

## Parâmetros de segurança e código limpo

Critérios fundamentais dos meus projetos, marcados honestamente para este:

| Parâmetro | Neste projeto |
|---|---|
| Nenhum secret no frontend/repositório | Aplica — não há secret nenhum; dados fictícios declarados |
| Validação de entradas | Aplica — limiares tipados e testados no limite exato |
| SQL Injection / Prompt Injection | Não se aplica — sem banco, sem consulta, sem prompt |
| XSS (saída escapada) | Aplica — dashboard HTML escapa todo valor com `html.escape` |
| IDOR/BOLA (permissão por dono) | Não se aplica — sem login, sem recurso de usuário |
| SSRF | Não se aplica — o código nunca busca URL de fora |
| Senha só com hash forte + salt | Não se aplica — sem cadastro nem senha |
| Abuso de requisições (rate limit) | Não se aplica — ferramenta local, sem servidor |
| Enumeração / rota administrativa | Não se aplica — sem rotas; dashboard é arquivo estático |
| Erro sem vazar dado interno | Aplica — saída só com os dados sintéticos do próprio estudo |
| Código limpo | Funções pequenas por regra, nomes que explicam, 8 testes, seed fixa reproduzível |

<sub>oguro</sub>
