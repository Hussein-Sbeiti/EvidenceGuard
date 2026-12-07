import {buildFileTree} from './ui-utils.mjs?v=evidence-guard-3';

export function renderFileTree(parent, entries) {
  parent.replaceChildren();
  function render(nodes, container) {
    for (const node of nodes) {
      const row = document.createElement('li');
      if (node.children) {
        const details = document.createElement('details');
        details.open = true;
        const summary = document.createElement('summary');
        summary.textContent = node.name + '/';
        details.append(summary);
        const children = document.createElement('ul');
        render(node.children, children);
        details.append(children);
        row.append(details);
      } else {
        const label = document.createElement('span');
        label.textContent = node.name;
        row.append(label);
        const reason = document.createElement('span');
        reason.className = 'file-reason';
        reason.textContent = node.description || '';
        row.append(reason);
      }
      container.append(row);
    }
  }
  render(buildFileTree(entries), parent);
}

export function renderProjectAnalysis(data) {
  const project = data.project_analysis;
  const section = document.querySelector('#projectSection');
  section.hidden = !project;
  if (!project) return;
  document.querySelector('#projectSummary').textContent = `${project.python_files} Python file(s) indexed · ${project.edges.length} import/call link(s) · ${project.flows.length} candidate cross-file flow(s) · ${project.status.replaceAll('_', ' ')}`;
  document.querySelector('#projectNotice').textContent = project.notice;
  const warnings = document.querySelector('#projectWarnings');
  warnings.replaceChildren();
  for (const message of project.warnings) {
    const p = document.createElement('p');
    p.textContent = message;
    warnings.append(p);
  }
  const links = document.querySelector('#projectLinks');
  links.replaceChildren();
  for (const edge of project.edges) {
    const item = document.createElement('li');
    item.textContent = `${edge.source}:${edge.line} → ${edge.target}${edge.symbol ? ' · ' + edge.symbol : ''} (${edge.kind})`;
    links.append(item);
  }
  const flows = document.querySelector('#projectFlows');
  flows.replaceChildren();
  if (!project.flows.length) {
    const p = document.createElement('p');
    p.textContent = 'No cross-file flows found in the supported patterns. Review the coverage limits below.';
    flows.append(p);
  }
  for (const flow of project.flows) {
    const card = document.createElement('article');
    card.className = 'finding high';
    const title = document.createElement('h3');
    title.textContent = `${flow.title} · ${flow.cwe} · Candidate`;
    card.append(title);
    const trace = document.createElement('ol');
    trace.className = 'flow-trace';
    for (const step of flow.trace) {
      const item = document.createElement('li');
      item.textContent = `${step.file}:${step.line} — ${step.label}`;
      trace.append(item);
    }
    card.append(trace);
    const fix = document.createElement('p');
    fix.textContent = flow.recommendation;
    card.append(fix);
    flows.append(card);
  }
}
