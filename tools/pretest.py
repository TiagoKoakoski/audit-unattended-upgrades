#!/usr/bin/env python3
"""Pre-teste de um arquivo .audit por SSH, sem passar pelo Tenable.

Le o proprio .audit (custom_item, <if>/<condition>/<then>/<else>, <report>),
roda cada `cmd` no host (somente leitura) e compara a saida com
`regex`/`expect`, do mesmo jeito que o CMD_EXEC do Nessus faz. Antes disso,
recusa sintaxe que ja deu erro de parsing no Tenable.sc.

Uso:
  tools/pretest.py <arquivo.audit>                    so valida a sintaxe
  tools/pretest.py <arquivo.audit> <alvo> [...]       valida e roda nos alvos
  tools/pretest.py -v ...                             mostra a saida de todos os itens

Alvo: usuario@host (SSH) ou a palavra `local` (roda na propria maquina).

Sai com 0 se tudo passou, 1 se algum item falhou, 2 em erro de sintaxe ou SSH.
"""
import re
import subprocess
import sys

HEADER = '<check_type:"Unix">'
FIELD = re.compile(r'^\s*(\w+)\s*:\s*"(.*)"\s*$')
BARE_FIELD = re.compile(r'^\s*(type|match_all)\s*:\s*(\w+)\s*$')
CONDITION = re.compile(r'^<condition(?:\s+auto:"\w+")?\s+type:"(AND|OR)">$')
REPORT = re.compile(r'^<report type:"(PASSED|FAILED|WARNING)">$')

# Sintaxe que ja causou erro de parsing nessa instalacao, ou nunca foi testada nela.
FORBIDDEN = [
    (r'\\"', 'aspas duplas escapadas (\\") nao foram aceitas'),
    (r'<!--', 'comentarios <!-- --> nao foram aceitos'),
    (r'<\s*/?\s*group_policy', '<group_policy> e do formato Windows'),
]


class SyntaxProblem(Exception):
    pass


def parse(path):
    """Devolve (arvore, erros). A arvore e uma lista de nos:
    {'kind': 'item', ...campos}, {'kind': 'report', 'type', ...campos} ou
    {'kind': 'if', 'op', 'cond': [...], 'then': [...], 'else': [...]}.
    """
    errors = []
    with open(path, encoding='utf-8') as fh:
        lines = fh.read().splitlines()
    if not lines or lines[0].strip() != HEADER:
        errors.append(f'{path}:1: a primeira linha precisa ser exatamente {HEADER} '
                      '(version:"2" e do formato Windows)')
    if '</check_type>' not in [l.strip() for l in lines]:
        errors.append(f'{path}: falta </check_type>')

    root = []
    stack = [('root', root, 1)]  # (tag aberta, lista onde entram os filhos, linha)
    leaf = None                  # custom_item ou report em construcao

    def where(num):
        return f'{path}:{num}'

    def close(tag, num):
        if stack[-1][0] != tag:
            raise SyntaxProblem(f'{where(num)}: </{tag}> fecha <{stack[-1][0]}> '
                                f'aberto na linha {stack[-1][2]}')
        stack.pop()

    try:
        for num, line in enumerate(lines[1:], 2):
            for pattern, msg in FORBIDDEN:
                if re.search(pattern, line):
                    errors.append(f'{where(num)}: {msg}')
            s = line.strip()
            if not s or s == '</check_type>':
                continue
            if leaf is not None:
                if s in ('</custom_item>', '</report>'):
                    if s != f'</{leaf["_tag"]}>':
                        raise SyntaxProblem(f'{where(num)}: {s} fecha <{leaf["_tag"]}>')
                    required = ('type', 'description', 'cmd', 'expect') \
                        if leaf['kind'] == 'item' else ('description',)
                    for name in required:
                        if name not in leaf:
                            errors.append(f'{where(leaf["_line"])}: falta o campo {name}')
                    if leaf['kind'] == 'item' and leaf.get('type') not in (None, 'CMD_EXEC'):
                        errors.append(f'{where(leaf["_line"])}: este script so sabe rodar CMD_EXEC')
                    stack[-1][1].append(leaf)
                    leaf = None
                    continue
                bare = BARE_FIELD.match(line)
                if bare:
                    leaf[bare.group(1)] = bare.group(2)
                    continue
                match = FIELD.match(line)
                if not match:
                    errors.append(f'{where(num)}: linha fora do formato  campo : "valor"')
                    continue
                name, value = match.groups()
                if '"' in value:
                    errors.append(f'{where(num)}: aspas duplas dentro do valor de {name}')
                if name in leaf:
                    errors.append(f'{where(num)}: campo {name} repetido')
                leaf[name] = value
                continue
            if s == '<custom_item>':
                leaf = {'kind': 'item', '_tag': 'custom_item', '_line': num}
            elif REPORT.match(s):
                if stack[-1][0] == 'condition':
                    raise SyntaxProblem(f'{where(num)}: <report> dentro de <condition>')
                leaf = {'kind': 'report', '_tag': 'report', '_line': num,
                        'report_type': REPORT.match(s).group(1)}
            elif s == '<if>':
                node = {'kind': 'if', 'op': None, 'cond': [], 'then': [], 'else': [], '_line': num}
                stack[-1][1].append(node)
                stack.append(('if', node, num))
            elif CONDITION.match(s):
                if stack[-1][0] != 'if' or stack[-1][1]['op'] is not None:
                    raise SyntaxProblem(f'{where(num)}: <condition> fora de lugar')
                node = stack[-1][1]
                node['op'] = CONDITION.match(s).group(1)
                stack.append(('condition', node['cond'], num))
            elif s in ('<then>', '<else>'):
                tag = s[1:-1]
                if stack[-1][0] != 'if' or stack[-1][1]['op'] is None:
                    raise SyntaxProblem(f'{where(num)}: {s} precisa vir depois de </condition>')
                stack.append((tag, stack[-1][1][tag], num))
            elif s in ('</condition>', '</then>', '</else>'):
                close(s[2:-1], num)
            elif s == '</if>':
                if stack[-1][0] != 'if':
                    raise SyntaxProblem(f'{where(num)}: </if> fecha <{stack[-1][0]}> '
                                        f'aberto na linha {stack[-1][2]}')
                node = stack.pop()[1]
                if not node['cond']:
                    errors.append(f'{where(node["_line"])}: <if> sem itens na <condition>')
                if not node['then']:
                    errors.append(f'{where(node["_line"])}: <if> sem conteudo no <then>')
            else:
                errors.append(f'{where(num)}: linha nao reconhecida: {s[:60]}')
        if leaf is not None:
            errors.append(f'{where(leaf["_line"])}: <{leaf["_tag"]}> sem fechamento')
        if len(stack) > 1:
            errors.append(f'{where(stack[-1][2])}: <{stack[-1][0]}> sem fechamento')
    except SyntaxProblem as exc:
        errors.append(str(exc))
    return root, errors


def count_items(nodes):
    total = 0
    for node in nodes:
        if node['kind'] == 'item':
            total += 1
        elif node['kind'] == 'if':
            total += count_items(node['then']) + count_items(node['else'])
    return total


def evaluate(item, output):
    """Mesma regra do CMD_EXEC: com regex, so as linhas que casam vao para o expect."""
    text = output
    if 'regex' in item:
        matching = [l for l in output.splitlines() if re.search(item['regex'], l)]
        if not matching:
            return False
        text = '\n'.join(matching)
    return re.search(item['expect'], text) is not None


class TargetError(Exception):
    pass


def execute(target, cmd):
    if target == 'local':
        argv = ['sh', '-c', cmd]
    else:
        argv = ['ssh', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=15', target, cmd]
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=120)
    except subprocess.TimeoutExpired:
        raise TargetError('timeout')
    if target != 'local' and proc.returncode == 255:
        detail = proc.stderr.strip().splitlines()
        raise TargetError(detail[-1] if detail else 'falha de SSH')
    return proc.stdout


def run_nodes(nodes, target, verbose, tally):
    for node in nodes:
        if node['kind'] == 'item':
            output = execute(target, node['cmd'])
            ok = evaluate(node, output)
            tally['passed' if ok else 'failed'] += 1
            print(f'  {"PASSED " if ok else "FAILED "} {node["description"]}')
            if verbose or not ok:
                for line in (output.strip() or '(saida vazia)').splitlines()[:8]:
                    print(f'            | {line}')
        elif node['kind'] == 'report':
            kind = node['report_type']
            tally[{'PASSED': 'passed', 'FAILED': 'failed', 'WARNING': 'warning'}[kind]] += 1
            print(f'  {kind:<7} {node["description"]}')
        else:
            results = [evaluate(c, execute(target, c['cmd'])) for c in node['cond']]
            matched = all(results) if node['op'] == 'AND' else any(results)
            if verbose:
                names = ', '.join(c['description'] for c in node['cond'])
                print(f'  (condicao {"verdadeira" if matched else "falsa"}: {names})')
            run_nodes(node['then'] if matched else node['else'], target, verbose, tally)


def main(argv):
    args = [a for a in argv if a != '-v']
    verbose = '-v' in argv
    if not args:
        print(__doc__)
        return 2
    path, targets = args[0], args[1:]
    tree, errors = parse(path)
    if errors:
        print('Sintaxe recusada:')
        for err in errors:
            print(f'  {err}')
        return 2
    print(f'{path}: sintaxe ok, {count_items(tree)} itens')
    any_failed, target_error = False, False
    for target in targets:
        print(f'\n== {target}')
        tally = {'passed': 0, 'failed': 0, 'warning': 0}
        try:
            run_nodes(tree, target, verbose, tally)
        except TargetError as exc:
            print(f'  ERRO: {exc}')
            target_error = True
            continue
        print(f'  -> {tally["passed"]} passaram, {tally["failed"]} falharam, '
              f'{tally["warning"]} avisos')
        any_failed = any_failed or tally['failed'] > 0
    if target_error:
        return 2
    return 1 if any_failed else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
