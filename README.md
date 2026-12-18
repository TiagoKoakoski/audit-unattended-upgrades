# Atualização automática de segurança: checagem para Tenable.sc

Arquivos `.audit` que verificam se as atualizações automáticas de segurança de um
host Linux estão instaladas, configuradas e **de fato entrando**. O resultado aparece
na aba **Compliance** do scan, um item PASSED/FAILED por verificação.

## Estado atual (18/12/2026): bloqueado no parser do Tenable.sc

O upload do `.audit` no Tenable.sc retorna **"Policy parsing error / Unrecognized
grammar (line 1)"** no plugin Unix Compliance Checks. Os comandos em si estão
validados por SSH (ver tabela abaixo); o que falta é o Tenable aceitar o arquivo.

Não há registro de um `.audit` deste repo ter sido aceito por essa instalação: os
testes de novembro pararam no mesmo erro.

**Causa mais provável: a primeira linha.** Os arquivos usavam
`<check_type: "Unix" version:"2">`. Um audit Unix oficial da Tenable (DISA STIG,
revisão de 2026) começa só com `<check_type:"Unix">`; `version:"2"` é do formato
Windows. Os três arquivos de produção já foram corrigidos (18/12). **Falta confirmar
em scan.**

O mesmo arquivo oficial usa `<if>/<condition>/<then>/<else>`, `<report>` e `\\s` em
regex. Ou seja, as restrições anotadas em novembro (sem `<if>`, sem comentários)
provavelmente eram efeito do cabeçalho errado, não limites da engine.

**Próximo passo:** subir o `unattended_upgrades_debian.audit` corrigido e rodar em um
host Debian/Ubuntu. Se ainda der erro de parsing, anexar os quatro arquivos de
`testes-parser/` na mesma policy (aba Compliance → Add → Unix, um por vez) e ver quais
prefixos aparecem como itens. Remover da policy qualquer `.audit` antigo antes, para
não confundir o erro dele com o dos testes.

| Arquivo | O que testa |
|---|---|
| `t1_minimo_sem_version.audit` | um item, cabeçalho `<check_type:"Unix">` |
| `t2_minimo_com_version.audit` | um item, cabeçalho atual com `version:"2"` (controle) |
| `t3_debian_completo.audit` | os 11 itens com o cabeçalho novo |
| `t4_debian_conservador.audit` | 9 itens, sem os comandos com `${...}` e `{ ...; }` |

| Resultado | Conclusão |
|---|---|
| T1 aparece, T2 dá erro | a causa é o cabeçalho: trocar a primeira linha dos três arquivos de produção |
| T3 aparece com 11 itens | resolvido: revisar os FAILED e seguir para o rollout |
| T3 dá erro, T4 aparece | o problema está no item 1 (`${Status}`) ou no item 10 (`{ ...; }`): reescrever |
| nem T1 aparece | o problema não é o conteúdo: revisar como o upload é feito e a versão do plugin 21157 |

Primeira rodada desse teste (18/12): o único resultado visto foi o erro do arquivo
antigo, que continuava anexado. O resultado de T1 a T4 ainda não foi observado.

## Arquivos

| Arquivo | Para | Validado em |
|---|---|---|
| `unattended_upgrades_debian.audit` | Debian / Ubuntu (`unattended-upgrades`) | comandos pré-testados por SSH em Ubuntu 20.04, 24.04 e Debian 13 (18/12/2026). **Ainda não aceito pelo parser do Tenable.sc** |
| `unattended_upgrades_el8plus_dnfautomatic.audit` | RHEL/CentOS 8+, Rocky, Alma, Stream (`dnf-automatic`) | comandos conferidos por SSH em Rocky 8.9 (nov/2026, janela de 30 dias). **Ainda não aceito pelo parser** |
| `unattended_upgrades_el7_yumcron.audit` | RHEL/CentOS 7 (`yum-cron`) | **nunca testado em host real** |

Não há detecção automática de SO: anexe o arquivo certo na policy de cada grupo de
hosts. Arquivo errado no SO errado só gera FAILED, não quebra o scan.

## O que o arquivo Debian/Ubuntu verifica

1. Pacote `unattended-upgrades` instalado.
2. Upgrade automático ligado na config **efetiva** do APT (`apt-config dump`).
3. Atualização automática da lista de pacotes ligada.
4. Alguma origem de segurança nas origens permitidas.
5. `apt-daily-upgrade.timer` habilitado.
6. `apt-daily-upgrade.timer` ativo.
7. Rodou nos últimos 7 dias (carimbo do APT ou log).
8. `apt update` automático rodou nos últimos 7 dias.
9. `dpkg --audit` limpo (nenhum pacote quebrado travando as instalações).
10. Nenhum pacote em `apt-mark hold` com correção de segurança pendente.
11. Nenhum reboot pendente há mais de 14 dias.

Limites conhecidos:

- Item 10 só pega bloqueio por hold. Correção pendente por outro motivo (por exemplo,
  pacote que só recebe correção via ESM/Ubuntu Pro sem assinatura) não aparece aqui.
- Item 11 pode passar indevidamente: cada pacote novo que pede reboot regrava
  `/var/run/reboot-required` e zera a contagem. Não falha indevidamente.

Os arquivos EL verificam pacote, `apply_updates = yes`, timer habilitado e ativo, e
execução nos últimos 7 dias pelo journal. Se o journal for volátil ou tiver retenção
curta, o item de execução recente pode falhar com o resto passando.

## Pré-teste por SSH (antes de subir no Tenable)

```bash
tools/pretest.py unattended_upgrades_debian.audit                  # só sintaxe
tools/pretest.py unattended_upgrades_debian.audit usuario@host ... # sintaxe + execução
tools/pretest.py -v ...                                            # mostra a saída de todos os itens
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
- Sem `<if>/<condition>/<then>/<else>`, sem `<group_policy>`, sem comentários `<!-- -->`
  (restrição conservadora; ver Estado atual).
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

- `testes-parser/`: variantes para isolar o erro de parsing (ver Estado atual).
- `tools/pretest.py`: validação de sintaxe e pré-teste por SSH.
