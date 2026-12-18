# Atualização automática de segurança: checagem para Tenable.sc

Arquivos `.audit` que verificam se as atualizações automáticas de segurança de um
host Linux estão instaladas, configuradas e **de fato entrando**. O resultado aparece
na aba **Compliance** do scan, um item PASSED/FAILED por verificação.

## Estado atual (18/12/2026)

Cada arquivo tem **quatro verificações**: instalado, configurado, agendado e executado
nos últimos 15 dias.

- O formato sem `<if>` foi aceito pelo Tenable.sc em scan real (Debian 11), com a versão
  anterior de 11 itens. A versão atual de 4 itens usa os mesmos comandos, agrupados, e foi
  pré-testada por SSH em Ubuntu 20.04, 24.04 e Debian 13. **Ainda não rodou em scan.**
- Os arquivos de EL **ainda não rodaram em scan nem em host real** nesta versão.

Causa do erro antigo "Policy parsing error / Unrecognized grammar (line 1)": a primeira
linha precisa ser exatamente `<check_type:"Unix">`. `version:"2"` é do formato Windows.

**Próximo passo:** rodar `unattended_upgrades_linux.audit` (arquivo único) em um host
Debian/Ubuntu e em um host EL8+. É o primeiro arquivo deste repo com `<if>`: se der
"Policy parsing error", usar os arquivos por SO, que não têm `<if>`. Depois, grupo piloto.

## Arquivos

| Arquivo | Para |
|---|---|
| `unattended_upgrades_linux.audit` | **qualquer Linux**: detecta o SO e roda só o bloco certo. É o arquivo para anexar na policy |
| `unattended_upgrades_debian.audit` | só Debian / Ubuntu (`unattended-upgrades`), sem detecção |
| `unattended_upgrades_el8plus_dnfautomatic.audit` | só RHEL/CentOS 8+, Rocky, Alma, Stream (`dnf-automatic`), sem detecção |
| `unattended_upgrades_el7_yumcron.audit` | só RHEL/CentOS 7 (`yum-cron`), sem detecção |

O arquivo único é gerado a partir dos três por SO: os itens são idênticos. Detecção:

- `ID` ou `ID_LIKE` de `/etc/os-release` indicando Debian → bloco Debian/Ubuntu.
- `/etc/redhat-release` presente → bloco EL7 se `VERSION_ID` começa com 7, senão EL8+.
- Qualquer outro caso → um único WARNING "does not apply to this OS", sem FAILED.

A detecção é silenciosa: os itens de condição não aparecem no resultado. Cada host
mostra 4 itens ou 1 WARNING.

Os arquivos por SO não detectam nada: anexados no SO errado, geram 4 FAILED.

## O que cada arquivo verifica

| Verificação | Debian / Ubuntu | EL8+ | EL7 |
|---|---|---|---|
| Instalado | pacote `unattended-upgrades` | pacote `dnf-automatic` | pacote `yum-cron` |
| Configurado | config efetiva do APT: upgrade automático ligado, atualização da lista ligada e origem de segurança permitida | `apply_updates = yes` em `automatic.conf` | `download_updates` e `apply_updates = yes` |
| Agendado | `apt-daily-upgrade.timer` habilitado e ativo | `dnf-automatic-install.timer` ou `dnf-automatic.timer` habilitado e ativo | serviço habilitado ou script em `cron.daily` |
| Executado em 15 dias | carimbo do APT ou log modificado | execução no journal | execução no journal |

Limites conhecidos:

- Nos EL, a execução vem do journal: journal volátil ou com retenção menor que 15 dias
  faz o item falhar com o resto passando.
- O conjunto de quatro itens não detecta correção travada por pacote em hold, `apt update`
  falhando, dpkg quebrado nem reboot pendente. Esses itens existem em
  `extras/unattended_upgrades_debian_completo.audit` (11 itens, só Debian/Ubuntu).

## Pré-teste por SSH (antes de subir no Tenable)

```bash
tools/pretest.py unattended_upgrades_debian.audit                  # só sintaxe
tools/pretest.py unattended_upgrades_debian.audit usuario@host ... # sintaxe + execução
tools/pretest.py -v ...                                            # mostra a saída de todos os itens
tools/pretest.py unattended_upgrades_linux.audit local             # roda na própria máquina
```

O script lê os `cmd`/`regex`/`expect` do próprio `.audit`, roda cada comando no host
(somente leitura, não precisa de root) e mostra PASSED/FAILED por item. Use o mesmo
usuário que a credencial do scan usa, para pegar diferença de permissão antes do scan.

## Regras de sintaxe desta instalação do Tenable.sc

Levantadas nas tentativas de novembro, **sem confirmação**, já que nenhum arquivo passou do
parser até hoje (podem ter sido efeito da mesma causa do cabeçalho). O `pretest.py`
recusa o arquivo se alguma for violada:

- Só lista sequencial de `custom_item` do tipo `CMD_EXEC`.
- Primeira linha exatamente `<check_type:"Unix">`.
- `<if>/<condition>/<then>/<else>` e `<report>` são aceitos pelo script; no Tenable.sc
  ainda falta confirmar em scan.
- Sem `<group_policy>` e sem comentários `<!-- -->`.
- Sem aspas duplas dentro de valor, nem escapadas (`\"`).
- Padrão dos itens: o comando decide e imprime um token (`X_ENABLED` / `X_DISABLED`),
  e o `expect` casa o token. Cuidado com substring (`inactive` contém `active`).

## Subir no Tenable.sc

1. **Scan Policies** → criar ou editar a policy → aba **Compliance** → **Add → Unix** →
   upload do `.audit` do SO.
2. Conferir que a família **Policy Compliance Auditing** está habilitada (plugin
   Unix Compliance Checks, ID 21157).
3. A policy ou o scan precisa de credencial SSH.
4. Rodar o scan e abrir a aba **Compliance** do resultado.

Como ler o resultado:

- Upload recusado, ou um único item genérico de ERROR: erro de sintaxe no arquivo.
- Item nomeado com resultado diferente do pré-teste: diferença de usuário/permissão
  entre o SSH manual e a credencial do scan.

## Rollout

1. Pré-teste nos hosts de teste (um Debian/Ubuntu, um EL).
2. Policy de teste, scan só nesses hosts, comparar item a item com o pré-teste.
3. Grupo piloto da frota. Revisar os FAILED antes de seguir.
4. Base toda.

## Outros arquivos

- `extras/`: versão estendida do arquivo Debian/Ubuntu, com 11 itens.
- `diagnostico/`: audit que só coleta saída de comandos, para investigar um FAILED sem SSH.
- `testes-parser/`: variantes usadas para isolar o erro de parsing (ver Estado atual).
- `tools/pretest.py`: validação de sintaxe e pré-teste por SSH.
