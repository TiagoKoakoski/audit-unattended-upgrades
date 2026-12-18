#!/usr/bin/env python3
"""Pre-teste de um arquivo .audit por SSH, sem passar pelo Tenable.

Le os custom_item do proprio .audit, roda cada `cmd` no host (somente
leitura) e compara a saida com `regex`/`expect`, do mesmo jeito que o
CMD_EXEC do Nessus faz. Antes disso, recusa sintaxe que a engine do
Tenable.sc em uso nao aceita.

Uso:
  tools/pretest.py <arquivo.audit>                    so valida a sintaxe
  tools/pretest.py <arquivo.audit> <ssh-alvo> [...]   valida e roda nos hosts
  tools/pretest.py -v ...                             mostra a saida de todos os itens

Sai com 0 se tudo passou, 1 se algum item falhou, 2 em erro de sintaxe ou SSH.
"""
import re
import subprocess
import sys

FIELD = re.compile(r'^\s*(\w+)\s*:\s*"(.*)"\s*$')

# Limitacoes reais vistas em scan no Tenable.sc dessa instalacao.
FORBIDDEN = [
    (r'\\"', 'aspas duplas escapadas (\\") nao sao aceitas'),
    (r'<!--', 'comentarios <!-- --> nao sao aceitos'),
    (r'<\s*/?\s*(if|condition|then|else)\b', '<if>/<condition>/<then>/<else> nao e aceito'),
    (r'<\s*/?\s*group_policy', '<group_policy> nao e aceito'),
]


def parse_items(path):
    """Devolve (itens, erros). Cada item e um dict com os campos do custom_item."""
    items, errors = [], []
    current = None
    with open(path, encoding='utf-8') as fh:
        lines = fh.read().splitlines()
    for num, line in enumerate(lines, 1):
        for pattern, msg in FORBIDDEN:
            if re.search(pattern, line):
                errors.append(f'{path}:{num}: {msg}')
        stripped = line.strip()
        if stripped == '<custom_item>':
            if current is not None:
                errors.append(f'{path}:{num}: <custom_item> aberto dentro de outro')
            current = {'_line': num}
        elif stripped == '</custom_item>':
            if current is None:
                errors.append(f'{path}:{num}: </custom_item> sem abertura')
                continue
            for required in ('type', 'description', 'cmd', 'expect'):
                if required not in current:
                    errors.append(f'{path}:{current["_line"]}: item sem o campo {required}')
            if current.get('type') not in (None, 'CMD_EXEC'):
                errors.append(f'{path}:{current["_line"]}: so CMD_EXEC foi validado nessa engine')
            items.append(current)
            current = None
        elif current is not None and stripped:
            bare = re.match(r'^\s*(type|match_all)\s*:\s*(\w+)\s*$', line)
            if bare:
                current[bare.group(1)] = bare.group(2)
                continue
            match = FIELD.match(line)
            if not match:
                errors.append(f'{path}:{num}: linha fora do formato  campo : "valor"')
                continue
            name, value = match.groups()
            if '"' in value:
                errors.append(f'{path}:{num}: aspas duplas dentro do valor de {name}')
            if name in current:
                errors.append(f'{path}:{num}: campo {name} repetido no mesmo item')
            current[name] = value
    if current is not None:
        errors.append(f'{path}:{current["_line"]}: <custom_item> sem fechamento')
    if not lines or lines[0].strip() != '<check_type:"Unix">':
        errors.append(f'{path}:1: a primeira linha precisa ser exatamente <check_type:"Unix"> '
                      '(version:"2" e do formato Windows)')
    if '</check_type>' not in [l.strip() for l in lines]:
        errors.append(f'{path}: falta </check_type>')
    descriptions = [i.get('description') for i in items]
    for desc in set(descriptions):
        if desc and descriptions.count(desc) > 1:
            errors.append(f'{path}: description repetida: {desc}')
    return items, errors


def evaluate(item, output):
    """Mesma regra do CMD_EXEC: com regex, so as linhas que casam vao para o expect."""
    text = output
    if 'regex' in item:
        matching = [l for l in output.splitlines() if re.search(item['regex'], l)]
        if not matching:
            return False
        text = '\n'.join(matching)
    return re.search(item['expect'], text) is not None


def run_host(items, target, verbose):
    failed = 0
    print(f'\n== {target}')
    for item in items:
        try:
            proc = subprocess.run(
                ['ssh', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=15', target, item['cmd']],
                capture_output=True, text=True, timeout=120)
        except subprocess.TimeoutExpired:
            print(f'  ERRO    {item["description"]}  (timeout)')
            return None
        if proc.returncode == 255:
            print(f'  ERRO de SSH: {proc.stderr.strip().splitlines()[-1] if proc.stderr.strip() else "sem detalhe"}')
            return None
        ok = evaluate(item, proc.stdout)
        failed += 0 if ok else 1
        print(f'  {"PASSED" if ok else "FAILED"}  {item["description"]}')
        if verbose or not ok:
            shown = proc.stdout.strip() or '(saida vazia)'
            for line in shown.splitlines()[:8]:
                print(f'            | {line}')
    print(f'  -> {len(items) - failed}/{len(items)} passaram')
    return failed


def main(argv):
    args = [a for a in argv if a != '-v']
    verbose = '-v' in argv
    if not args:
        print(__doc__)
        return 2
    path, targets = args[0], args[1:]
    items, errors = parse_items(path)
    if errors:
        print('Sintaxe recusada:')
        for err in errors:
            print(f'  {err}')
        return 2
    print(f'{path}: sintaxe ok, {len(items)} itens')
    total_failed, ssh_error = 0, False
    for target in targets:
        result = run_host(items, target, verbose)
        if result is None:
            ssh_error = True
        else:
            total_failed += result
    if ssh_error:
        return 2
    return 1 if total_failed else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
