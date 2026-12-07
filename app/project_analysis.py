"""Bounded, offline Python project analysis. Uploaded source is never executed."""
import ast
from pathlib import PurePosixPath

MAX_NODES = 60000
MAX_STEPS = 50000
MAX_DEPTH = 12
MAX_FLOWS = 100
NOTICE = (
    'Python only: follows explicit local imports, function arguments and returns, assignments, '
    'and common request inputs. Branches are conservatively merged. Dynamic imports, class dispatch, '
    'closures, decorators, runtime configuration and sanitizer semantics are not resolved. '
    'Candidate flows need review; missing flows do not prove safety. Other languages receive single-file checks only.'
)


def dotted(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return dotted(node.value) + '.' + node.attr
    return ''


def merge(*traces):
    result = []
    for trace in traces:
        for step in trace:
            if step not in result:
                result.append(step)
    return tuple(result[:60])


class BudgetExceeded(Exception):
    pass


class ProjectAnalysis:
    def __init__(self, sources):
        self.trees = {}
        self.modules = {}
        self.functions = {}
        self.bindings = {}
        self.edges = []
        self.flows = []
        self.warnings = []
        self.steps = 0
        self.stack = []
        self.truncated = False
        self.sources = sources
        nodes = 0
        for file, source in sources.items():
            if not file.endswith('.py'):
                continue
            try:
                tree = ast.parse(source)
                nodes += sum(1 for _ in ast.walk(tree))
                if nodes > MAX_NODES:
                    self.warn('Project AST budget reached; remaining Python files were not indexed.')
                    break
                self.trees[file] = tree
            except (SyntaxError, RecursionError, ValueError):
                self.warn(f'{file}: Python project analysis could not parse this file.')
        # Resolve paths exactly, never by a potentially ambiguous basename.
        for file in self.trees:
            path = PurePosixPath(file).with_suffix('')
            if path.name == '__init__':
                path = path.parent
            self.modules[str(path).replace('/', '.')] = file
        for file, tree in self.trees.items():
            self.functions[file] = {node.name: node for node in tree.body
                                    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))}
            self.bindings[file] = {}
            for node in tree.body:
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        target = self.resolve_module(file, alias.name, 0)
                        if target:
                            self.bindings[file][alias.asname or alias.name] = (target, '')
                            self.edge(file, target, node.lineno, 'import')
                elif isinstance(node, ast.ImportFrom):
                    module = node.module or ''
                    target = self.resolve_module(file, module, node.level)
                    for alias in node.names:
                        submodule = self.resolve_module(file, '.'.join(filter(None, (module, alias.name))), node.level)
                        if submodule:
                            self.bindings[file][alias.asname or alias.name] = (submodule, '')
                            self.edge(file, submodule, node.lineno, 'import')
                        elif target:
                            self.bindings[file][alias.asname or alias.name] = (target, alias.name)
                            self.edge(file, target, node.lineno, 'import')

    def warn(self, message):
        self.truncated = True
        if message not in self.warnings:
            self.warnings.append(message)

    def resolve_module(self, file, name, level):
        parent = PurePosixPath(file).parent.parts
        if level:
            prefix = parent[:len(parent) - level + 1] if level <= len(parent) else ()
            return self.modules.get('.'.join((*prefix, name)).strip('.'))
        # Absolute imports first, then the selected folder's package root.
        candidates = [name]
        for count in range(1, len(parent) + 1):
            candidates.append('.'.join((*parent[:count], name)))
        return next((self.modules[key] for key in candidates if key in self.modules), None)

    def edge(self, source, target, line, kind, symbol=''):
        item = dict(source=source, target=target, line=line, kind=kind, symbol=symbol)
        if item not in self.edges:
            self.edges.append(item)

    def step(self, file, node, kind, label):
        return dict(file=file, line=getattr(node, 'lineno', 1), kind=kind, label=label)

    def tick(self):
        self.steps += 1
        if self.steps > MAX_STEPS:
            raise BudgetExceeded

    def target(self, file, name):
        if name in self.functions[file]:
            return file, name
        for binding, (target, symbol) in self.bindings[file].items():
            if name == binding and symbol:
                return target, symbol
            if name.startswith(binding + '.') and not symbol:
                return target, name[len(binding) + 1:]
        return None

    def expr(self, file, node, env):
        self.tick()
        if node is None:
            return ()
        if isinstance(node, ast.Name):
            if node.id == 'request':
                return (self.step(file, node, 'source', 'HTTP request input'),)
            return env.get(node.id, ())
        if isinstance(node, ast.Constant):
            return ()
        name = dotted(node)
        if name == 'request' or name.startswith('request.'):
            return (self.step(file, node, 'source', 'HTTP request input'),)
        if isinstance(node, ast.Call):
            name = dotted(node.func)
            if name == 'input':
                return (self.step(file, node, 'source', 'Console input'),)
            args = [self.expr(file, arg, env) for arg in node.args]
            keywords = {kw.arg: self.expr(file, kw.value, env) for kw in node.keywords}
            receiver = self.expr(file, node.func.value, env) if isinstance(node.func, ast.Attribute) else ()
            trace = merge(*args, *keywords.values(), receiver)
            target = self.target(file, name)
            if target and target[1] in self.functions[target[0]] and name.split('.')[0] not in env:
                self.edge(file, target[0], node.lineno, 'call', target[1])
                call = (self.step(file, node, 'call', f'Call {name}'),)
                return self.invoke(*target, [merge(value, call) if value else () for value in args],
                                   {key: merge(value, call) if value else () for key, value in keywords.items()})
            sink = None
            # Only the SQL query argument is executable SQL; bound values are data.
            if name.endswith(('.execute', '.executemany', '.executescript')):
                trace = args[0] if args else keywords.get('sql', keywords.get('query', ()))
                sink = ('CWE-89', 'SQL injection', 'Bind data with query parameters; allowlist identifiers.')
            elif name in {'eval', 'exec', 'os.system', 'os.popen'}:
                sink = ('CWE-95' if name in {'eval', 'exec'} else 'CWE-78', 'Code or command injection',
                        'Parse data instead of executing it; use subprocess argument lists without a shell.')
            elif name.startswith('subprocess.') and any(kw.arg == 'shell' and isinstance(kw.value, ast.Constant) and kw.value.value is True for kw in node.keywords):
                sink = ('CWE-78', 'Shell command injection', 'Use an argument list with shell=False.')
            elif name in {'pickle.loads', 'pickle.load'}:
                sink = ('CWE-502', 'Unsafe deserialization', 'Use a data-only format such as JSON.')
            if sink and trace and len({step['file'] for step in trace} | {file}) > 1:
                self.flow(file, node, trace, sink)
            return trace
        return merge(*(self.expr(file, child, env) for child in ast.iter_child_nodes(node)
                       if isinstance(child, ast.expr)))

    def flow(self, file, node, trace, sink):
        cwe, title, recommendation = sink
        if len(trace) >= 60:
            self.warn('Evidence trace length limit reached; some intermediate steps were omitted.')
        trace = (*trace[:59], self.step(file, node, 'sink', dotted(node.func)))
        key = (file, node.lineno, cwe, tuple((s['file'], s['line']) for s in trace if s['kind'] == 'source'))
        if any(item['_key'] == key for item in self.flows):
            return
        if len(self.flows) >= MAX_FLOWS:
            self.warn('Flow report limit reached; additional flows were omitted.')
            return
        self.flows.append(dict(_key=key, file=file, line=node.lineno, cwe=cwe, title=title,
                               severity='high', confidence='candidate', trace=list(trace),
                               recommendation=recommendation))

    def block(self, file, statements, env):
        returns = ()
        for node in statements:
            self.tick()
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Import, ast.ImportFrom)):
                continue
            if isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
                value = self.expr(file, node.value, env)
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                for target in targets:
                    if isinstance(target, ast.Name):
                        old = env.get(target.id, ()) if isinstance(node, ast.AugAssign) else ()
                        env[target.id] = merge(old, value, (self.step(file, node, 'assignment', f'Assign {target.id}'),)) if value or old else ()
            elif isinstance(node, ast.Return):
                value = self.expr(file, node.value, env)
                return merge(returns, value, (self.step(file, node, 'return', 'Return value'),)) if value else returns
            elif isinstance(node, ast.Expr):
                self.expr(file, node.value, env)
            else:
                for child in ast.iter_child_nodes(node):
                    if isinstance(child, ast.expr):
                        self.expr(file, child, env)
                # Analyze alternative paths in separate environments, then merge.
                branches = [getattr(node, field, []) for field in ('body', 'orelse', 'finalbody')]
                branches += [handler.body for handler in getattr(node, 'handlers', [])]
                base = dict(env)
                for branch in branches:
                    branch_env = dict(base)
                    returns = merge(returns, self.block(file, branch, branch_env))
                    for key in branch_env:
                        env[key] = merge(env.get(key, ()), branch_env[key])
        return returns

    def invoke(self, file, name, args, keywords):
        key = (file, name)
        if key in self.stack or len(self.stack) >= MAX_DEPTH:
            self.warn('Call depth or recursion limit reached; some paths were not analyzed.')
            return ()
        function = self.functions[file][name]
        parameters = function.args.posonlyargs + function.args.args
        env = {param.arg: args[index] if index < len(args) else keywords.get(param.arg, ())
               for index, param in enumerate(parameters)}
        env.update({param.arg: keywords.get(param.arg, ()) for param in function.args.kwonlyargs})
        self.stack.append(key)
        try:
            return self.block(file, function.body, env)
        finally:
            self.stack.pop()

    def run(self):
        try:
            for file, tree in self.trees.items():
                self.block(file, tree.body, {})
                for name in self.functions[file]:
                    self.invoke(file, name, [], {})
        except (BudgetExceeded, RecursionError):
            self.warn('Project analysis work budget reached; results are partial.')
        return dict(status='partial' if self.truncated else 'complete_for_supported_patterns',
                    python_files=len(self.trees), edges=self.edges,
                    flows=[{k: v for k, v in flow.items() if k != '_key'} for flow in self.flows],
                    warnings=self.warnings, notice=NOTICE)


def analyze_project(sources):
    return ProjectAnalysis(sources).run()
