import {test} from 'node:test';
import assert from 'node:assert/strict';
import {buildFileTree, selectUploadFiles, buildReadableReport} from '../../app/static/ui-utils.mjs';

test('tree groups nested paths, sorts folders first and preserves duplicate basenames', () => {
  const tree = buildFileTree([
    {file: 'demo/b/same.py', description: 'scanned'},
    {file: 'demo/z.py', description: 'scanned'},
    {file: 'demo/a/same.py', description: 'skipped'},
    {file: 'demo/a/<script>.js', description: 'text only'},
  ]);
  assert.equal(tree[0].name, 'demo');
  assert.deepEqual(tree[0].children.map(node => node.name), ['a', 'b', 'z.py']);
  assert.equal(tree[0].children[1].children[0].name, 'same.py');
  assert.equal(tree[0].children[0].children[1].description, 'skipped');
});

test('selection excludes dependency and virtual environment trees', () => {
  const files = ['demo/app.py', 'demo/.venv/lib/a.py', 'demo/node_modules/a.js', 'demo/.git/test.py']
    .map(path => ({name: path.split('/').at(-1), webkitRelativePath: path, size: 20}));
  const config = {supported_extensions: ['.py', '.js'], limits: {files: 50, file_bytes: 1000, total_bytes: 5000}};
  const result = selectUploadFiles(files, config);
  assert.equal(result.accepted.length, 1);
  assert.equal(result.skipped.length, 3);
});

test('readable report includes project links, flow traces and limits', () => {
  const report = buildReadableReport({
    summary: {files_scanned: 2, findings: 0, high: 0, medium: 0}, files_scanned: [], findings: [],
    project_analysis: {status: 'partial', notice: 'Python only', warnings: ['Work budget reached'],
      edges: [{source: 'a.py', line: 1, target: 'b.py', kind: 'import'}],
      flows: [{title: 'Code execution', cwe: 'CWE-95', recommendation: 'Parse data', trace: [
        {file: 'a.py', line: 3, label: 'HTTP request input'}, {file: 'b.py', line: 2, label: 'eval'},
      ]}],
    },
  });
  assert.match(report, /EVIDENCE GUARD REPORT/);
  assert.match(report, /a.py:1 -> b.py/);
  assert.match(report, /b.py:2 — eval/);
  assert.match(report, /Work budget reached/);
});

test('project renderer keeps uploaded paths and trace labels as text', async () => {
  const {readFileSync} = await import('node:fs');
  const vm = await import('node:vm');
  const elements = new Map();
  function element() {
    return {children: [], textContent: '', append(child) { this.children.push(child); }, replaceChildren() { this.children = []; }};
  }
  const document = {
    createElement: element,
    querySelector(selector) {
      if (!elements.has(selector)) elements.set(selector, element());
      return elements.get(selector);
    },
  };
  const context = vm.createContext({document, buildFileTree});
  const source = readFileSync(new URL('../../app/static/project-ui.js', import.meta.url), 'utf8')
    .replace(/\r?\n/g, '\r\n').replace(/^import .*;\r?\n/gm, '').replaceAll('export function', 'function');
  vm.runInContext(source, context);
  const bad = '<img src=x onerror=alert(1)>';
  context.renderFileTree(element(), [{file: `folder/${bad}.py`, description: 'scanned'}]);
  context.renderProjectAnalysis({project_analysis: {python_files: 2, status: 'partial', warnings: ['Limited'], notice: 'Review',
    edges: [{source: bad, target: 'sink.py', line: 1, kind: 'import'}],
    flows: [{title: 'Candidate', cwe: 'CWE-95', recommendation: 'Parse', trace: [{file: bad, line: 4, label: bad}]}],
  }});
  const traceItem = elements.get('#projectFlows').children[0].children[1].children[0];
  assert.equal(traceItem.textContent, `${bad}:4 — ${bad}`);
  assert.equal(elements.get('#projectWarnings').children[0].textContent, 'Limited');
  assert.equal(elements.get('#projectSection').hidden, false);
});
