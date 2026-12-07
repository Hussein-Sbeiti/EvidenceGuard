# Evidence Guard project scans

Choose **Choose folder** (or drop a folder) to recursively include supported files. The expandable tree preserves relative paths and shows skipped files; `.git`, virtual environments, caches, build output and `node_modules` are excluded in browser selection. Existing upload limits apply: 50 supported files, 512 KB per file, 5 MB total. Empty folders are not available through browser file selection.

The **Cross-file connections** report indexes Python modules, resolves explicit local imports (including aliases and relative imports), follows direct function arguments and returns, and tracks common `request.*` inputs through assignments and helpers. Candidate SQL execution, eval/exec, shell execution and pickle flows include file/line traces and mitigations. SQL bound parameter values are not treated as query text. Analysis is static: uploaded code is never imported or executed. JSON and readable exports include connections and traces.

This is a bounded first step toward project understanding, not complete semantic analysis. Branches merge conservatively. Class methods, closures, global state, dynamic dispatch/imports, re-exports, framework decorators, aliased external sinks, and sanitizer semantics are not resolved. JavaScript and other languages retain their single-file checks. The analyzer caps AST nodes, evaluation steps, call depth and flow count; truncation is reported as partial. A completed pass means only that the supported-pattern pass finished. It does not establish security.

For larger projects, the next useful steps are language-specific symbol tables, cached function summaries, framework-aware sources and sanitizers, call graphs for methods, and project-level benchmarks with vulnerable and safe pairs. Supply the deterministic traces to local AI as evidence before adding model-generated explanations of relationships.

## Ten-file vulnerable lab

The folder `examples/evidence_guard_lab` contains exactly ten source/site files, organized across routes, services, database/query helpers, commands, settings, a browser script and an HTML page. Python bytecode caches created during execution are excluded from scans.

From the repository root:

```bash
python3 -B examples/evidence_guard_lab/main.py
```

Open <http://127.0.0.1:8010>. No additional dependencies or database setup are needed. Stop with Ctrl+C. The site intentionally permits code and shell execution: use only your own local practice environment, and do not publish it. It binds to loopback and uses fake accounts in a fresh in-memory database.

In Evidence Guard, select the entire `examples/evidence_guard_lab` folder. Expected results:

- SQL candidate path: `routes/accounts.py` → `services.py` → `queries.py` (query construction) → `db.py` (execution). The request can change query structure.
- Code execution path: `routes/accounts.py` → `services.py` (`eval`).
- Shell injection path: `routes/reports.py` → `services.py` → `commands.py` (`shell=True`).
- Single-file findings: dynamic execution, shell usage, fake hard-coded credentials, and the browser `innerHTML` sink.
- The HTML page is shown as an unsupported input; it is included to make the fixture a working website. There are nine supported code files and one HTML page.

Use normal UI inputs (`alice`, `2 + 2`, `demo`) for a smoke test. Scan without starting the site when you only need static-analysis fixtures.

## Branding compatibility

New desktop downloads and executables use **EvidenceGuard**. Existing v0.1.0 release assets keep their original filenames. Application data directories and environment variable names retain compatibility names so current local runtime/model installations can be reused.
