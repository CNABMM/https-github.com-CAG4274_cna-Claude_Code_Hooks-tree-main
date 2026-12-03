// Portal UI. Plain DOM building (textContent only - no innerHTML) so user data can never become markup.
const $ = (sel) => document.querySelector(sel);
const main = $('#main');
let me = null;
let timer = null;

function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === false || v === null || v === undefined) continue;
    if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (k === 'class') el.className = v;
    else if (v === true) el.setAttribute(k, '');
    else el.setAttribute(k, v);
  }
  for (const kid of kids.flat()) if (kid !== null && kid !== undefined && kid !== false) el.append(kid.nodeType ? kid : document.createTextNode(String(kid)));
  return el;
}
const local = (iso) => (iso ? new Date(iso).toLocaleString() : '—'); // NFR-09: stored UTC, shown in local time
const can = (p) => me.perms.includes(p);

async function api(method, path, body, opts = {}) {
  const res = await fetch('/api' + path, {
    method, headers: { 'X-Requested-With': 'vvs', ...(body && !opts.raw ? { 'Content-Type': 'application/json' } : {}), ...(opts.headers || {}) },
    body: opts.raw ?? (body ? JSON.stringify(body) : undefined),
  });
  let data = null;
  try { data = await res.json(); } catch { /* empty */ }
  if (res.status === 401) {
    if (data?.code === 'STEP_UP_REQUIRED') { if (confirm('This action needs stronger authentication. Sign in again with your security key / step-up MFA?')) location.href = '/auth/login?stepup=1'; throw new Error(data.error); }
    location.href = '/auth/login'; throw new Error('Signed out');
  }
  if (!res.ok) throw Object.assign(new Error(data?.error || `Request failed (${res.status})`), { status: res.status, data });
  return data;
}
/**
 * Visible auto-refresh countdown. Calls onRefresh() every `secs` seconds and shows the time left, with a "Refresh now" button.
 * onRefresh may return 'stop' to end the timer. The timer ends by itself when its element leaves the page.
 */
function refreshTimer(secs, onRefresh) {
  const label = document.createTextNode('');
  let left = secs; let stopped = false; let busy = false;
  const render = () => { label.textContent = stopped ? 'Auto-refresh stopped. ' : `Refreshing in ${left}s. `; };
  const run = async () => {
    if (busy) return; busy = true;
    try { if ((await onRefresh()) === 'stop') stopped = true; } catch { /* keep the old data; try again next time */ } finally { busy = false; left = secs; render(); }
  };
  const btn = h('button', { class: 'link', type: 'button', onclick: run }, 'Refresh now');
  const el = h('p', { class: 'muted' }, label, btn);
  render();
  const id = setInterval(() => {
    if (!el.isConnected && el.dataset.mounted) { clearInterval(id); return; }
    if (el.isConnected) el.dataset.mounted = '1';
    if (stopped) return;
    if (--left <= 0) run(); else render();
  }, 1000);
  return el;
}

function toast(msg) { const t = $('#toast'); t.textContent = msg; t.hidden = false; setTimeout(() => { t.hidden = true; }, 4000); }
const errBox = (e) => h('div', { class: 'alert err', role: 'alert' }, e.message || String(e));

// ---------------------------------------------------------------- shared bits
const RESULT_CLASS = { 'Fixed': 'b-ok', 'Still open': 'b-bad', 'Not affected': 'b-info', 'Not assessed': 'b-warn', fixed: 'b-ok', still_open: 'b-bad', not_affected: 'b-info', not_assessed: 'b-warn' };
const STATUS_CLASS = { Queued: 'b-info', Submitted: 'b-info', Running: 'b-warn', Processing: 'b-warn', Completed: 'b-ok', Failed: 'b-bad', Cancelled: 'b-info', Stopped: 'b-bad', Expired: 'b-info', active: 'b-ok', draft: 'b-warn', retired: 'b-info' };
const badge = (text, cls) => h('span', { class: `badge ${cls || STATUS_CLASS[text] || 'b-info'}` }, text);
const RESULT_LABEL = { fixed: 'Fixed', still_open: 'Still open', not_affected: 'Not affected', not_assessed: 'Not assessed' };
const REASONS = { unreachable: 'unreachable', authentication_failed: 'authentication failed', plugin_not_run: 'plugin not run', scan_timeout: 'scan timeout', asset_not_matched: 'ambiguous asset' };
const resultCell = (t) => h('span', null, badge(t.result), t.reason ? ` (${t.reason})` : '');

function table(headers, rows, empty = 'Nothing to show.') {
  if (!rows.length) return h('p', { class: 'muted' }, empty);
  return h('div', { class: 'scroll' }, h('table', null, h('thead', null, h('tr', null, headers.map((x) => h('th', { scope: 'col' }, x)))), h('tbody', null, rows)));
}

// ---------------------------------------------------------------- views
async function viewNew() {
  const profiles = await api('GET', '/profiles');
  const q = await api('GET', '/queue');
  const result = h('div', { 'aria-live': 'polite' });
  const sel = h('select', { id: 'profile', required: true }, h('option', { value: '' }, '— choose a vulnerability scan profile —'), profiles.map((p) => h('option', { value: p.id }, p.name + (p.credentialed ? ' (credentialed)' : ''))));
  const ta = h('textarea', { id: 'targets', placeholder: '10.20.1.15, server01.example.com', 'aria-describedby': 'tg-hint' });
  const ref = h('input', { id: 'ref', maxlength: 100, placeholder: 'e.g. INC0012345 or a vulnerability ID' });
  const file = h('input', { id: 'csv', type: 'file', accept: '.csv,text/csv' });
  const checkBtn = h('button', { class: 'primary', type: 'submit' }, 'Check targets');
  let picks = {};

  file.addEventListener('change', async () => {
    if (!file.files[0]) return;
    try {
      const f = file.files[0];
      const r = await api('POST', '/csv/parse', true, { raw: await f.arrayBuffer(), headers: { 'Content-Type': f.type || 'text/csv' } });
      ta.value = r.targets.join('\n'); toast(`Loaded ${r.targets.length} targets from ${f.name}`);
    } catch (e) { result.replaceChildren(errBox(e)); file.value = ''; }
  });

  const form = h('form', { class: 'card', novalidate: true, onsubmit: async (e) => {
    e.preventDefault(); result.replaceChildren(); picks = {};
    if (!sel.value) return result.replaceChildren(errBox(new Error('Choose a scan profile.')));
    const targets = ta.value.split(/[,\r\n]+/).map((s) => s.trim()).filter(Boolean);
    if (!targets.length) return result.replaceChildren(errBox(new Error('Enter at least one target.')));
    checkBtn.disabled = true;
    try { renderValidation(await api('POST', '/validate', { profile_id: Number(sel.value), targets })); } catch (err) { result.replaceChildren(errBox(err)); } finally { checkBtn.disabled = false; }
  } },
  h('div', { class: 'row' },
    h('div', null, h('label', { for: 'profile' }, 'Scan profile'), sel),
    h('div', null, h('label', { for: 'ref' }, 'Reference ', h('span', { class: 'hint' }, '(optional ServiceNow ticket or vulnerability ID)')), ref)),
  h('label', { for: 'targets' }, 'Targets'),
  ta, h('div', { id: 'tg-hint', class: 'hint' }, 'IP addresses or FQDNs, separated by commas or new lines. Individual hosts only - no ranges or CIDR blocks.'),
  h('label', { for: 'csv' }, 'Or upload a CSV ', h('span', { class: 'hint' }, '(max 100 KB, with a header row) '), h('a', { href: '/api/template.csv' }, 'Download template')), file,
  h('div', { class: 'actions' }, checkBtn));

  function renderValidation(v) {
    const submit = h('button', { class: 'primary', type: 'button' }, 'Confirm and submit');
    const pending = () => v.needsPick.filter((n) => !picks[n.input]).length;
    const refresh = () => { submit.disabled = pending() > 0 || v.valid.length + v.needsPick.length === 0; submit.textContent = `Confirm and submit ${v.valid.length + v.needsPick.length - pending()} valid target${v.valid.length + v.needsPick.length - pending() === 1 ? '' : 's'}${v.rejected.length ? ` (skipping ${v.rejected.length} rejected)` : ''}`; };
    submit.addEventListener('click', async () => {
      submit.disabled = true;
      try {
        const r = await api('POST', '/jobs', { profile_id: Number(sel.value), targets: ta.value.split(/[,\r\n]+/).map((s) => s.trim()).filter(Boolean), reference: ref.value.trim() || undefined, picks });
        const statusEl = h('dd', null, badge(r.status || 'Queued'));
        const posEl = h('dd', null, String(r.queue_position));
        const TERMINAL = ['Completed', 'Failed', 'Cancelled', 'Stopped', 'Expired'];
        result.replaceChildren(h('div', { class: 'card' }, h('div', { class: 'alert ok', role: 'status' }, 'Your scan request is queued.'),
          h('dl', { class: 'kv' }, h('dt', null, 'Job ID'), h('dd', { class: 'mono' }, r.job_id), h('dt', null, 'Status'), statusEl, h('dt', null, 'Queue position'), posEl, h('dt', null, 'Targets accepted'), h('dd', null, String(r.accepted))),
          refreshTimer(10, async () => { // status refreshes every 10 seconds until the job finishes
            const j = await api('GET', `/jobs/${r.job_id}`);
            statusEl.replaceChildren(badge(j.status)); posEl.textContent = j.queue_position ? String(j.queue_position) : '—';
            return TERMINAL.includes(j.status) ? 'stop' : undefined;
          }),
          h('div', { class: 'actions' }, h('a', { class: 'btn primary', href: `#/jobs/${r.job_id}` }, 'Track this job'), h('a', { class: 'btn', href: '#/new' }, 'Submit another'))));
        ta.value = ''; file.value = '';
      } catch (e) { result.replaceChildren(errBox(e)); if (e.data?.needsPick) renderValidation(e.data); }
    });
    result.replaceChildren(h('div', { class: 'card' }, h('h2', null, 'Check your targets'),
      v.valid.length ? h('div', null, h('h3', null, `Valid (${v.valid.length})`), table(['Target', 'Resolved IP'], v.valid.map((x) => h('tr', null, h('td', { class: 'mono' }, x.input), h('td', { class: 'mono' }, x.ip))))) : null,
      v.needsPick.length ? h('div', null, h('h3', null, 'Choose an IP address'), h('p', { class: 'muted' }, 'These FQDNs resolve to more than one IP address. Choose the one to scan.'),
        table(['FQDN', 'IP address'], v.needsPick.map((n) => h('tr', null, h('td', { class: 'mono' }, n.input), h('td', null, h('select', { 'aria-label': `IP for ${n.input}`, onchange: (e) => { picks[n.input] = e.target.value; refresh(); } }, h('option', { value: '' }, '— choose —'), n.candidates.map((c) => h('option', { value: c }, c)))))))) : null,
      v.rejected.length ? h('div', null, h('h3', null, `Rejected (${v.rejected.length})`), table(['Target', 'Reason code', 'Reason'], v.rejected.map((x) => h('tr', null, h('td', { class: 'mono' }, x.input), h('td', null, badge(x.code, 'b-bad')), h('td', null, x.message))))) : null,
      h('div', { class: 'actions' }, submit)));
    refresh();
  }

  return h('div', null, h('h1', null, 'Validate a fix'),
    h('p', { class: 'muted' }, 'Confirm a vulnerability has been fixed without asking the VM team to run a scan. Pick an approved profile, enter your targets, and you will get a report by email link.'),
    q.paused ? h('div', { class: 'alert warn', role: 'status' }, 'The scan queue is currently paused. You can still submit; jobs will wait until it resumes.') : null,
    h('p', { class: 'muted' }, `Today you have used ${me.limits.used_today} of ${me.limits.daily_limit} targets. Up to ${me.limits.max_targets} per request; ${me.limits.per_user_queued} queued and ${me.limits.per_user_running} running jobs at a time.`),
    form, result);
}

async function viewJobs() {
  const params = new URLSearchParams(location.hash.split('?')[1] || '');
  const scope = params.get('scope') === 'all' && can('jobs.view_all') ? 'all' : 'mine';
  const jobs = await api('GET', `/jobs?scope=${scope}`);
  const hdr = ['Job', 'Profile', ...(scope === 'all' ? ['Requester'] : []), 'Targets', 'Status', 'Submitted'];
  const table_ = (list) => table(hdr, list.map((j) => h('tr', null,
    h('td', null, h('a', { href: `#/jobs/${j.id}`, class: 'mono' }, j.id.slice(0, 8)), j.is_test_run ? ' ' : '', j.is_test_run ? badge('test run', 'b-info') : ''),
    h('td', null, j.profile_name, j.reference ? h('div', { class: 'muted' }, j.reference) : null),
    scope === 'all' ? h('td', null, j.requester_email) : null,
    h('td', null, String(j.target_count)),
    h('td', null, badge(j.status), j.status === 'Queued' ? ` #${j.queue_position}` : ''),
    h('td', null, local(j.created_at)))), 'No jobs yet. Start with "New scan".');
  const inProgress = (list) => list.some((j) => !['Completed', 'Failed', 'Cancelled', 'Stopped', 'Expired'].includes(j.status));
  const card = h('div', { class: 'card' }, table_(jobs));
  // Only the jobs card refreshes (the title, buttons and countdown stay put), and only while a submitted job is in progress.
  const timer_ = inProgress(jobs) ? refreshTimer(10, async () => {
    const fresh = await api('GET', `/jobs?scope=${scope}`);
    card.replaceChildren(table_(fresh));
    return inProgress(fresh) ? undefined : 'stop';
  }) : null;
  return h('div', null, h('div', { class: 'bar' }, h('h1', null, scope === 'all' ? 'All jobs' : 'My jobs'),
    can('jobs.view_all') ? h('a', { class: 'btn', href: scope === 'all' ? '#/jobs' : '#/jobs?scope=all' }, scope === 'all' ? 'Show only mine' : 'Show all jobs') : null),
  timer_, card);
}

async function viewJob(id) {
  const j = await api('GET', `/jobs/${id}`);
  if (!['Completed', 'Failed', 'Cancelled', 'Stopped', 'Expired'].includes(j.status)) timer = setTimeout(route, 4000);
  let rep = null;
  if (j.has_report) { try { rep = await api('GET', `/jobs/${id}/report`); } catch { /* shown below */ } }
  const act = h('div', { class: 'actions' });
  if (j.can_cancel) act.append(h('button', { onclick: async () => { if (!confirm('Cancel this queued job?')) return; try { await api('POST', `/jobs/${id}/cancel`); toast('Job cancelled'); route(); } catch (e) { toast(e.message); } } }, 'Cancel job'));
  if (j.can_stop) act.append(h('button', { class: 'danger', onclick: async () => { if (!confirm('STOP this running scan now? Every job in the same batch will also be stopped.')) return; try { const r = await api('POST', `/jobs/${id}/stop`); toast(`Stopped ${r.stopped_jobs.length} job(s)`); route(); } catch (e) { toast(e.message); } } }, 'Stop scan (kill switch)'));
  if (rep) act.append(h('a', { class: 'btn', href: `/api/jobs/${id}/report.pdf` }, 'Download PDF'), h('a', { class: 'btn', href: `/api/jobs/${id}/report.csv` }, 'Download CSV'));
  const counts = rep?.counts;
  return h('div', null, h('p', null, h('a', { href: '#/jobs' }, '← Jobs')),
    h('div', { class: 'bar' }, h('h1', null, 'Job ', h('span', { class: 'mono' }, j.id.slice(0, 8))), h('div', null, badge(j.status), j.queue_position ? ` position ${j.queue_position} in queue` : '')),
    h('div', { class: 'card' }, h('dl', { class: 'kv' },
      h('dt', null, 'Job ID'), h('dd', { class: 'mono' }, j.id), h('dt', null, 'Profile'), h('dd', null, j.profile_name),
      h('dt', null, 'Requester'), h('dd', null, j.requester_email), j.reference ? [h('dt', null, 'Reference'), h('dd', null, j.reference)] : null,
      h('dt', null, 'Submitted'), h('dd', null, local(j.created_at)), h('dt', null, 'Started'), h('dd', null, local(j.started_at)), h('dt', null, 'Finished'), h('dd', null, local(j.finished_at)),
      j.tenable_scan_id ? [h('dt', null, 'Tenable scan / history'), h('dd', { class: 'mono' }, `${j.tenable_scan_id} / ${j.tenable_history_id}`)] : null,
      j.failure_detail ? [h('dt', null, 'Failure'), h('dd', null, j.failure_detail)] : null), act),
    counts ? h('div', { class: 'counts' }, [['Fixed', counts.fixed, 'b-ok'], ['Still open', counts.still_open, 'b-bad'], ['Not affected', counts.not_affected, 'b-info'], ['Not assessed', counts.not_assessed, 'b-warn']].map(([l, n, c]) => h('div', { class: `count ${c}` }, h('b', null, String(n)), l))) : null,
    h('div', { class: 'card' }, h('h2', null, rep ? 'Report' : 'Targets'),
      rep ? h('p', { class: 'muted' }, `Classification: ${rep.classification}. Integrity hash (SHA-256): `, h('span', { class: 'mono' }, rep.integrity.sha256.slice(0, 16) + '…'), rep.integrity.verified ? ' (verified)' : ' (VERIFICATION FAILED)') : null,
      rep ? table(['Target', 'IP', 'Result'], rep.targets.map((t) => h('tr', null, h('td', { class: 'mono' }, t.input), h('td', { class: 'mono' }, t.ip), h('td', null, resultCell(t)))))
        : table(['Target', 'IP'], j.targets.map((t) => h('tr', null, h('td', { class: 'mono' }, t.input), h('td', { class: 'mono' }, t.ip))))),
    h('div', { class: 'card' }, h('h2', null, 'Timeline'), h('ul', { class: 'timeline' }, j.events.map((e) => h('li', null, h('strong', null, e.status), ' — ', local(e.ts), e.note ? h('span', { class: 'muted' }, ` · ${e.note}`) : null)))));
}

// ---- profiles (VM approver)
async function viewProfiles() {
  const list = await api('GET', '/profiles?all=1');
  const editor = h('div');
  const review = (d) => new Date(Date.now() + d * 864e5).toISOString().slice(0, 10);

  function openEditor(p) {
    const f = (id, label, el, hint) => h('div', null, h('label', { for: id }, label, hint ? h('span', { class: 'hint' }, ` ${hint}`) : null), el);
    const name = h('input', { id: 'p-name', value: p?.name || '', required: true });
    const desc = h('input', { id: 'p-desc', value: p?.description || '' });
    const defs = h('textarea', { id: 'p-defs' }); defs.value = (p?.scan_defs || []).map((d) => `${d.scan_id},${d.schedule_uuid}`).join('\n');
    const plugins = h('input', { id: 'p-plugins', value: (p?.plugin_ids || []).join(', ') });
    const group = h('input', { id: 'p-group', value: p?.scanner_group || '' });
    const owner = h('input', { id: 'p-owner', value: p?.owner || '' });
    const evidence = h('input', { id: 'p-ev', value: p?.evidence_plugin_id || '' });
    const cred = h('input', { id: 'p-cred', type: 'checkbox' }); cred.checked = !!p?.credentialed;
    const next = h('input', { id: 'p-next', type: 'date', value: p?.next_review_date || review(180), required: true });
    const att = h('input', { id: 'p-att', type: 'checkbox' }); att.checked = !!p?.safe_checks_attested;
    const msg = h('div', { 'aria-live': 'polite' });
    editor.replaceChildren(h('form', { class: 'card', onsubmit: async (e) => {
      e.preventDefault();
      const body = {
        name: name.value, description: desc.value, scanner_group: group.value, owner: owner.value, credentialed: cred.checked, next_review_date: next.value, safe_checks_attested: att.checked,
        plugin_ids: plugins.value.split(/[,\s]+/).filter(Boolean).map(Number), evidence_plugin_id: evidence.value ? Number(evidence.value) : null,
        scan_defs: defs.value.split('\n').map((l) => l.trim()).filter(Boolean).map((l) => { const [scan_id, schedule_uuid] = l.split(/[,\s]+/); return { scan_id, schedule_uuid }; }),
      };
      try { await api(p ? 'PUT' : 'POST', p ? `/profiles/${p.id}` : '/profiles', body); toast('Profile saved'); route(); } catch (err) { msg.replaceChildren(errBox(err)); }
    } },
    h('h2', null, p ? `Edit ${p.name}` : 'New profile'),
    p?.status === 'active' ? h('div', { class: 'alert warn' }, 'Changing scan definitions, plugins, scanner group or credentialed setting returns this profile to draft: it must be re-attested and pass a new test run.') : null,
    h('div', { class: 'row' }, f('p-name', 'Name', name), f('p-owner', 'Owner', owner)),
    f('p-desc', 'Description', desc),
    f('p-defs', 'Tenable scan definitions', defs, '(one per line: scan_id,schedule_uuid. More than one = a pool that launches rotate across)'),
    h('div', { class: 'row' }, f('p-plugins', 'Plugin IDs', plugins, '(comma separated)'), f('p-group', 'Scanner group', group), f('p-ev', 'Evidence plugin ID', evidence, '(optional: must appear if checks ran)')),
    h('div', { class: 'row' }, f('p-next', 'Next review date', next, '(max 6 months ahead)'), h('div', null, h('label', null, 'Credentialed'), h('label', { for: 'p-cred' }, cred, 'Profile uses credentials stored in Tenable'))),
    h('label', { for: 'p-att' }, att, 'I attest this profile uses safe checks only, excludes denial-of-service plugin families, and has throttling suitable for production hosts (SEC-13).'),
    msg, h('div', { class: 'actions' }, h('button', { class: 'primary', type: 'submit' }, 'Save'), h('button', { type: 'button', onclick: () => editor.replaceChildren() }, 'Cancel'))));
    editor.scrollIntoView();
  }
  const act = (label, fn, cls) => h('button', { class: cls, onclick: async () => { try { await fn(); route(); } catch (e) { toast(e.message); } } }, label);
  return h('div', null, h('div', { class: 'bar' }, h('h1', null, 'Scan profiles'), h('button', { class: 'primary', onclick: () => openEditor(null) }, 'New profile')),
    h('p', { class: 'muted' }, 'A profile must carry a safe-checks attestation and pass a test run before it can be activated. Profiles retire automatically if their review date lapses.'),
    editor,
    h('div', { class: 'card' }, table(['Name', 'Status', 'Plugins', 'Scanner group', 'Review by', 'Checks', ''], list.map((p) => h('tr', null,
      h('td', null, p.name, p.credentialed ? h('div', { class: 'muted' }, 'credentialed') : null), h('td', null, badge(p.status)),
      h('td', { class: 'mono' }, p.plugin_ids.join(', ')), h('td', null, p.scanner_group), h('td', null, p.next_review_date),
      h('td', null, p.safe_checks_attested ? badge('attested', 'b-ok') : badge('not attested', 'b-warn'), ' ', p.test_run_passed ? badge('test passed', 'b-ok') : badge('no test run', 'b-warn')),
      h('td', { class: 'actions' },
        h('button', { onclick: () => openEditor(p) }, 'Edit'),
        h('button', { onclick: async () => { const t = prompt('Lab targets for the test run (comma separated IPs or FQDNs):'); if (!t) return; try { const r = await api('POST', `/profiles/${p.id}/test-run`, { targets: t.split(/[,\s]+/).filter(Boolean) }); location.hash = `#/jobs/${r.job_id}`; } catch (e) { toast(e.message); } } }, 'Test run'),
        p.status !== 'active' ? act('Activate', async () => { await api('POST', `/profiles/${p.id}/activate`); toast('Activated'); }, 'primary') : null,
        p.status !== 'retired' ? act('Retire', async () => { if (!confirm(`Retire ${p.name}?`)) return; await api('POST', `/profiles/${p.id}/retire`); }) : null))), 'No profiles.')));
}

// ---- deny list, permitted ranges, blackouts
async function viewPolicy() {
  const edit = can('lists.manage');
  const [deny, ranges, blackouts] = await Promise.all([api('GET', '/deny-list'), api('GET', '/permitted-ranges'), api('GET', '/blackouts')]);
  const listCard = (title, path, rows, help) => {
    const cidr = h('input', { 'aria-label': 'IP or CIDR', placeholder: '10.20.0.0/16' }); const note = h('input', { 'aria-label': 'Note', placeholder: 'Note' });
    return h('div', { class: 'card' }, h('h2', null, title), h('p', { class: 'muted' }, help),
      table(['Range', 'Note', 'Added by', 'Added', ''], rows.map((r) => h('tr', null, h('td', { class: 'mono' }, r.cidr), h('td', null, r.note), h('td', null, r.created_by), h('td', null, local(r.created_at)),
        h('td', null, edit ? h('button', { onclick: async () => { if (!confirm(`Remove ${r.cidr}?`)) return; try { await api('DELETE', `${path}/${r.id}`); route(); } catch (e) { toast(e.message); } } }, 'Remove') : null))), 'None.'),
      edit ? h('form', { class: 'row', onsubmit: async (e) => { e.preventDefault(); try { await api('POST', path, { cidr: cidr.value, note: note.value }); route(); } catch (er) { toast(er.message); } } }, cidr, note, h('button', { class: 'primary' }, 'Add')) : null);
  };
  const scope = h('select', { 'aria-label': 'Scope' }, h('option', { value: 'global' }, 'Global (all targets)'), h('option', { value: 'range' }, 'Target range'));
  const bc = h('input', { 'aria-label': 'Range', placeholder: 'CIDR (for target range)' }); const bs = h('input', { type: 'datetime-local', 'aria-label': 'Starts' }); const be = h('input', { type: 'datetime-local', 'aria-label': 'Ends' }); const bn = h('input', { 'aria-label': 'Note', placeholder: 'Note' });
  return h('div', null, h('h1', null, 'Target policy'),
    !edit ? h('p', { class: 'muted' }, 'Read-only view. Only VM approvers can change these lists.') : null,
    listCard('Deny list', '/deny-list', deny, 'Targets on this list are always rejected. No role can override it.'),
    listCard('Permitted IP ranges', '/permitted-ranges', ranges, 'Targets outside these ranges are rejected. With no ranges configured, every target is rejected.'),
    h('div', { class: 'card' }, h('h2', null, 'Blackout windows'), h('p', { class: 'muted' }, 'No scans launch during an active window. Queued jobs wait.'),
      table(['Scope', 'Range', 'Starts', 'Ends', 'Note', ''], blackouts.map((b) => h('tr', null, h('td', null, b.scope), h('td', { class: 'mono' }, b.cidr || '—'), h('td', null, local(b.starts_at)), h('td', null, local(b.ends_at)), h('td', null, b.note),
        h('td', null, can('blackouts.manage') ? h('button', { onclick: async () => { try { await api('DELETE', `/blackouts/${b.id}`); route(); } catch (e) { toast(e.message); } } }, 'Remove') : null))), 'None.'),
      can('blackouts.manage') ? h('form', { class: 'row', onsubmit: async (e) => { e.preventDefault(); try { await api('POST', '/blackouts', { scope: scope.value, cidr: bc.value, starts_at: bs.value && new Date(bs.value).toISOString(), ends_at: be.value && new Date(be.value).toISOString(), note: bn.value }); route(); } catch (er) { toast(er.message); } } }, scope, bc, bs, be, bn, h('button', { class: 'primary' }, 'Add window')) : null));
}

// ---- operations
async function viewOps() {
  const [q, s] = await Promise.all([api('GET', '/queue'), api('GET', '/settings')]);
  timer = setTimeout(route, 10000);
  const edit = can('settings.manage'); const inputs = {};
  const cap = q.capacity;
  return h('div', null, h('h1', null, 'Queue & operations'),
    h('div', { class: 'card' }, h('div', { class: 'bar' }, h('h2', null, 'Queue ', q.paused ? badge('PAUSED', 'b-bad') : badge('running', 'b-ok')),
      can('queue.control') ? h('div', { class: 'actions' },
        q.paused ? h('button', { class: 'primary', onclick: async () => { await api('POST', '/queue/resume'); route(); } }, 'Resume queue') : h('button', { onclick: async () => { await api('POST', '/queue/pause'); route(); } }, 'Pause queue'),
        h('button', { class: 'danger', onclick: async () => { if (!confirm('KILL SWITCH: pause the queue and stop every scan launched by this portal?')) return; try { const r = await api('POST', '/queue/killswitch'); toast(`Stopped ${r.stopped_jobs.length} job(s)`); route(); } catch (e) { toast(e.message); } } }, 'Kill switch')) : null),
    h('dl', { class: 'kv' }, h('dt', null, 'Queued jobs'), h('dd', null, String(q.depth)), h('dt', null, 'Active jobs'), h('dd', null, String(q.active)),
      h('dt', null, 'Tenable running scans'), h('dd', null, cap.checked_at ? `${cap.running} of threshold ${cap.threshold}` : 'not checked yet'),
      h('dt', null, 'Scanners online'), h('dd', null, cap.scanners_online ?? '—'), h('dt', null, 'Last capacity check'), h('dd', null, local(cap.checked_at)),
      h('dt', null, 'Active blackouts'), h('dd', null, String(q.blackouts_active)), cap.error ? [h('dt', null, 'Last error'), h('dd', null, cap.error)] : null)),
    h('div', { class: 'card' }, h('h2', null, 'System settings'), !edit ? h('p', { class: 'muted' }, 'Read-only. Platform admins can change these within system-enforced bounds.') : null,
      h('form', { onsubmit: async (e) => {
        e.preventDefault(); const body = {}; for (const [k, el] of Object.entries(inputs)) body[k] = Number(el.value);
        try { await api('PUT', '/settings', body); toast('Settings saved'); route(); } catch (er) { toast(er.message); }
      } }, table(['Setting', 'Value', 'Allowed', 'Description'], Object.entries(s.values).map(([k, v]) => {
        const b = s.bounds[k]; const el = h('input', { id: `s-${k}`, type: 'number', min: b.min, max: b.max, value: v, disabled: !edit, 'aria-label': k }); inputs[k] = el;
        return h('tr', null, h('td', { class: 'mono' }, k), h('td', null, el), h('td', null, `${b.min}–${b.max}`), h('td', { class: 'muted' }, b.help));
      })), edit ? h('div', { class: 'actions' }, h('button', { class: 'primary', type: 'submit' }, 'Save settings')) : null)),
    can('keys.rotate') ? h('div', { class: 'card' }, h('h2', null, 'Tenable API key rotation'), h('p', { class: 'muted' }, 'Pauses the queue, rotates the key in the secrets manager, verifies it, then resumes. The key itself is never shown.'),
      h('button', { onclick: async () => { if (!confirm('Rotate the Tenable API keys now?')) return; try { await api('POST', '/admin/rotate-keys'); toast('Keys rotated and verified'); route(); } catch (e) { toast(e.message); } } }, 'Rotate keys')) : null);
}

// ---- audit
async function viewAudit() {
  const params = new URLSearchParams(location.hash.split('?')[1] || '');
  const q = new URLSearchParams(); for (const k of ['cid', 'action', 'job_id']) if (params.get(k)) q.set(k, params.get(k));
  const rows = await api('GET', `/audit?limit=300&${q}`);
  const cid = h('input', { 'aria-label': 'CID', placeholder: 'CID', value: params.get('cid') || '' }); const act = h('input', { 'aria-label': 'Action prefix', placeholder: 'Action (e.g. LOGIN)', value: params.get('action') || '' }); const job = h('input', { 'aria-label': 'Job ID', placeholder: 'Job ID', value: params.get('job_id') || '' });
  return h('div', null, h('h1', null, 'Audit log'), h('p', { class: 'muted' }, 'Append-only. Every sign-in, submission, validation decision, scan launch, status change, report view and admin change.'),
    h('form', { class: 'row card', onsubmit: (e) => { e.preventDefault(); const p = new URLSearchParams(); if (cid.value) p.set('cid', cid.value); if (act.value) p.set('action', act.value); if (job.value) p.set('job_id', job.value); location.hash = '#/audit?' + p; } }, cid, act, job, h('button', { class: 'primary' }, 'Filter')),
    h('div', { class: 'card' }, table(['Time', 'CID', 'Action', 'Outcome', 'Job', 'Tenable scan', 'Detail'], rows.map((r) => h('tr', null, h('td', null, local(r.ts)), h('td', { class: 'mono' }, r.actor_cid), h('td', { class: 'mono' }, r.action),
      h('td', null, r.outcome === 'ok' ? 'ok' : badge(r.outcome, r.outcome === 'alert' ? 'b-bad' : 'b-warn')), h('td', { class: 'mono' }, r.job_id ? r.job_id.slice(0, 8) : ''), h('td', { class: 'mono' }, r.tenable_scan_id || ''), h('td', { class: 'muted mono' }, r.detail || ''))), 'No entries.')));
}

// ---------------------------------------------------------------- router
const ROUTES = [
  { re: /^#\/new$/, perm: 'scan.submit', label: 'New scan', href: '#/new', view: viewNew },
  { re: /^#\/jobs$/, label: 'Jobs', href: '#/jobs', view: viewJobs },
  { re: /^#\/jobs\/([0-9a-f-]{36})$/, view: (m) => viewJob(m[1]), parent: '#/jobs' },
  { re: /^#\/profiles$/, perm: 'profiles.manage', label: 'Profiles', href: '#/profiles', view: viewProfiles },
  { re: /^#\/policy$/, perm: 'audit.view', label: 'Target policy', href: '#/policy', view: viewPolicy },
  { re: /^#\/ops$/, perm: 'queue.control', label: 'Queue & settings', href: '#/ops', view: viewOps },
  { re: /^#\/audit$/, perm: 'audit.view', label: 'Audit log', href: '#/audit', view: viewAudit },
];

async function route() {
  clearTimeout(timer);
  const hash = (location.hash || (can('scan.submit') ? '#/new' : '#/jobs')).split('?')[0];
  const r = ROUTES.find((x) => x.re.test(hash));
  document.querySelectorAll('#nav a').forEach((a) => a.toggleAttribute('aria-current', a.getAttribute('href') === (r?.parent || hash)));
  if (a11yFocus) { main.focus(); a11yFocus = false; }
  try {
    if (!r || (r.perm && !can(r.perm))) { main.replaceChildren(h('h1', null, 'Not available'), h('p', null, 'You do not have access to this page.')); return; }
    const el = await r.view(hash.match(r.re));
    main.replaceChildren(el);
  } catch (e) { if (e.message !== 'Signed out') main.replaceChildren(h('h1', null, e.status === 403 ? 'Access denied' : 'Something went wrong'), e.status === 403 ? h('p', null, 'You do not have access to this item. The attempt has been logged.') : errBox(e)); }
}
let a11yFocus = false;
window.addEventListener('hashchange', () => { a11yFocus = true; route(); });

async function boot() {
  me = await api('GET', '/me');
  $('#who').textContent = `${me.email} · ${me.roles.join(', ')}`;
  if (me.mock) { $('#env-tag').hidden = false; $('#banner').hidden = false; $('#banner').textContent = 'Running against the built-in Tenable simulator (development). Results are simulated.'; }
  $('#nav').replaceChildren(...ROUTES.filter((r) => r.label && (!r.perm || can(r.perm))).map((r) => h('a', { href: r.href }, r.label)));
  $('#logout').addEventListener('click', async () => { await fetch('/auth/logout', { method: 'POST' }).catch(() => {}); location.href = '/auth/login'; });
  route();
}
boot().catch((e) => { main.replaceChildren(errBox(e)); });
