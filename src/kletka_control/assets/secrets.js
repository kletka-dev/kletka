// The secret editor. Editing starts from metadata only: values are fetched when the user asks for
// them, kept in memory, and dropped when the dialog closes. Only what changed is sent.

const { confirm, showDialog, setBusy, toast } = window.panel;
const MAX_BYTES = 256 * 1024;

const dialog = document.getElementById('secret-editor');
const form = dialog.querySelector('form');
const $ = (sel, root = dialog) => root.querySelector(sel);
const $$ = (sel, root = dialog) => [...root.querySelectorAll(sel)];
const part = (row, name) => $(`[data-f="${name}"]`, row);

let secret = null; // Metadata of the secret being edited, null for a new one.
let revealed = null; // Promise of its values, once asked for.
let shown = false;
let sent = { env: [], files: [], packages: [], commands: [] }; // Rows as last sent, to place errors.
const states = new WeakMap(); // Row element to what is known about it.
const stateOf = (row) => states.get(row);
const rows = (kind) => $$(`[data-rows="${kind}"] > .row`);
const live = (kind) => rows(kind).filter((row) => !stateOf(row).gone);

/* File contents. A textarea only knows \n and only holds text, so anything it would change is
   kept as bytes and can't be edited. */

function decode(bytes) {
  let text;
  try {
    text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    return { why: 'Binary file' };
  }
  if (text.includes('\0')) return { why: 'Binary file' };
  const crlf = text.split('\r\n').length - 1;
  const cr = text.split('\r').length - 1;
  const lf = text.split('\n').length - 1;
  if (cr !== crlf || (crlf > 0 && lf !== crlf)) return { why: "Mixed line endings, can't be edited here" };
  return { text: text.replaceAll('\r\n', '\n'), crlf: crlf > 0 };
}

const encode = (text, crlf) => new TextEncoder().encode(crlf ? text.replaceAll('\n', '\r\n') : text);

function toBase64(bytes) {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 8192) binary += String.fromCharCode(...bytes.subarray(i, i + 8192));
  return btoa(binary);
}

const fromBase64 = (raw) => Uint8Array.from(atob(raw), (c) => c.charCodeAt(0));
const size = (n) => (n < 1024 ? `${n} bytes` : `${(n / 1024).toFixed(1).replace('.0', '')} KiB`);

/* Rows. `current` marks something the secret already has. Its value is "concealed" until it is
   replaced or shown. */

function addRow(kind, state = {}) {
  const row = document.getElementById(`row-${kind}`).content.firstElementChild.cloneNode(true);
  states.set(row, state);
  $(`[data-rows="${kind}"]`).append(row);
  if (kind === 'env') renderEnv(row);
  if (kind === 'files') renderFile(row);
  labelRemove(row);
  return row;
}

const nameOf = (row) => (part(row, 'key') ?? part(row, 'path') ?? part(row, 'package') ?? part(row, 'command')).value;
function labelRemove(row) {
  $('[data-act=remove]', row).setAttribute('aria-label', `Remove ${nameOf(row).trim().split('\n')[0] || 'this row'}`);
  if (stateOf(row).current) (part(row, 'key') ?? part(row, 'path')).title = nameOf(row);
}

const show = (row, act, on) => { $(`[data-act=${act}]`, row).hidden = !on; };

function renderEnv(row) {
  const state = stateOf(row);
  const open = !state.current || state.replacing || state.original !== undefined;
  const input = part(row, 'value');
  input.hidden = !open;
  input.type = shown ? 'text' : 'password';
  $('[data-concealed]', row).hidden = open;
  part(row, 'key').readOnly = !!state.current;
  show(row, 'replace', !open);
  show(row, 'keep', !!state.replacing);
}

function renderFile(row) {
  const state = stateOf(row);
  const { current, loaded, replacing } = state;
  const open = !current || replacing || !!loaded;
  part(row, 'path').readOnly = !!current;
  part(row, 'content').hidden = !open || !!loaded?.why;
  const note = $('[data-note]', row);
  const facts = [];
  if (!open) facts.push('Set, hidden', size(current.size));
  else if (loaded) facts.push(...(loaded.why ? [loaded.why] : []), size(loaded.bytes.length), ...(loaded.crlf ? ['Windows line endings kept'] : []));
  note.textContent = facts.join(' · ');
  note.hidden = !facts.length;
  show(row, 'replace', !open);
  show(row, 'choose', open);
  show(row, 'download', !!current && !replacing);
  show(row, 'keep', !!replacing);
}

function load(row, bytes) {
  const loaded = { bytes, ...decode(bytes) };
  stateOf(row).loaded = loaded;
  part(row, 'content').value = loaded.text ?? '';
}

function contentOf(row) {
  const { loaded } = stateOf(row);
  const text = part(row, 'content').value;
  if (loaded && (loaded.why || text === loaded.text)) return loaded.bytes;
  return encode(text, loaded?.crlf);
}

function conceal(row) {
  const state = stateOf(row);
  state.replacing = false;
  state.original = undefined;
  state.loaded = null;
  (part(row, 'value') ?? part(row, 'content')).value = '';
}

const envChanged = (row) => {
  const { current, replacing, original } = stateOf(row);
  return !current || replacing || (original !== undefined && part(row, 'value').value !== original);
};
const contentChanged = (row) => {
  const { current, replacing, loaded } = stateOf(row);
  return !current || replacing || (!!loaded && !loaded.why && part(row, 'content').value !== loaded.text);
};

function clearError(row) {
  const slot = $('.row-error', row);
  slot.hidden = true;
  slot.textContent = '';
  $$('[aria-invalid]', row).forEach((el) => el.removeAttribute('aria-invalid'));
}

function rowError(row, message, field) {
  const slot = $('.row-error', row);
  slot.textContent = message;
  slot.hidden = false;
  if (!field) return slot.scrollIntoView({ block: 'nearest' });
  const box = field.closest('details');
  if (box) box.open = true;
  field.setAttribute('aria-invalid', 'true');
  field.focus({ preventScroll: true });
  slot.scrollIntoView({ block: 'nearest' });
}

/* Values */

async function request(url, method = 'GET') {
  const res = await fetch(url, { method, cache: 'no-store' });
  if (res.status === 401) location.assign('/login');
  if (!res.ok) {
    const message = (await res.json().catch(() => null))?.error;
    throw new Error(message ?? `The server answered with an error (${res.status}).`);
  }
  return res.json();
}

function reveal() {
  revealed ??= request(`/v1/secrets/${secret.id}/reveal`, 'POST').catch((err) => {
    revealed = null;
    throw err;
  });
  return revealed;
}

async function setShown(on) {
  const button = $('[data-show]');
  const editing = secret;
  if (on && editing) {
    setBusy(button, true);
    let values;
    try {
      values = await reveal();
    } catch (err) {
      if (secret === editing) formError(err.message);
      return;
    } finally {
      setBusy(button, false);
    }
    if (secret !== editing) return; // Closed in the meantime.
    const files = new Map(values.files.map((file) => [file.path, file]));
    live('env').forEach((row) => {
      const state = stateOf(row);
      const value = values.env[nameOf(row)];
      if (!state.current || state.replacing || value === undefined) return;
      state.original = value;
      part(row, 'value').value = value;
    });
    live('files').forEach((row) => {
      const state = stateOf(row);
      const file = files.get(nameOf(row));
      if (state.current && !state.replacing && file) load(row, fromBase64(file.content_base64));
    });
  }
  shown = on;
  if (!on) {
    live('env').forEach((row) => {
      const state = stateOf(row);
      if (state.original === undefined) return;
      if (envChanged(row)) {
        state.replacing = true;
        state.original = undefined;
      } else conceal(row);
    });
    live('files').forEach((row) => {
      const state = stateOf(row);
      if (state.current && state.loaded && !state.replacing && !contentChanged(row)) conceal(row);
    });
  }
  button.textContent = on ? 'Hide values' : 'Show values';
  button.setAttribute('aria-pressed', on);
  live('env').forEach(renderEnv);
  live('files').forEach(renderFile);
}

async function download(row, button) {
  const path = nameOf(row);
  setBusy(button, true);
  try {
    const file = (await reveal()).files.find((f) => f.path === path);
    if (!file) throw new Error('This file is gone. Close the editor and open it again.');
    const link = document.createElement('a');
    link.href = URL.createObjectURL(new Blob([fromBase64(file.content_base64)]));
    link.download = path.split('/').pop();
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 1000);
  } catch (err) {
    rowError(row, err.message);
  } finally {
    setBusy(button, false);
  }
}

/* .env, read the way `kletka secret` reads it. Errors name the line but never quote it. */

function parseDotenv(raw) {
  const found = new Map();
  raw.split(/\r?\n/).forEach((full, index) => {
    const line = full.trim().replace(/^export /, '');
    if (!line || line.startsWith('#')) return;
    const fail = (what) => { throw new Error(`Line ${index + 1}: ${what}`); };
    const at = line.indexOf('=');
    if (at < 0) fail('expected NAME=value');
    found.set(line.slice(0, at).trimEnd(), parseValue(line.slice(at + 1).trimStart(), fail));
  });
  return found;
}

function parseValue(raw, fail) {
  const quote = raw[0];
  if (quote !== '"' && quote !== "'") return raw.replace(/(^|[ \t])#.*$/s, '').trimEnd();
  let value = '';
  for (let i = 1; i < raw.length; i += 1) {
    if (raw[i] === quote) {
      if (!/^\s*(#.*)?$/s.test(raw.slice(i + 1))) fail('unexpected text after the closing quote');
      return value;
    }
    if (raw[i] === '\\' && quote === '"' && i + 1 < raw.length) {
      i += 1;
      const plain = { n: '\n', t: '\t', '"': '"', '\\': '\\', $: '$', '`': '`' }[raw[i]];
      value += plain ?? `\\${raw[i]}`;
    } else value += raw[i];
  }
  return fail("the quote is not closed. Values can't span lines, use a file instead");
}

function addVariables(found) {
  let replaced = 0;
  rows('env').forEach((row) => {
    if (!stateOf(row).current && !nameOf(row) && !part(row, 'value').value) row.remove();
  });
  for (const [key, value] of found) {
    let row = rows('env').find((el) => nameOf(el) === key);
    if (row) {
      if (stateOf(row).gone) restore(row);
      if (stateOf(row).current) {
        conceal(row);
        stateOf(row).replacing = true;
      }
      replaced += 1;
    } else {
      row = addRow('env');
      part(row, 'key').value = key;
    }
    part(row, 'value').value = value;
    renderEnv(row);
    labelRemove(row);
  }
  const added = found.size - replaced;
  $('[data-dotenv-status]').textContent = [added && `${added} added`, replaced && `${replaced} replaced`]
    .filter(Boolean).join(', ') || 'Nothing to add';
}

function dotenvError(message) {
  const slot = $('[data-dotenv-error]');
  slot.textContent = message;
  slot.hidden = !message;
}

function openDotenv(open) {
  const box = $('[data-dotenv]');
  box.hidden = !open;
  $('textarea', box).value = '';
  dotenvError('');
  $('[data-dotenv-status]').textContent = '';
  (open ? $('textarea', box) : $('[data-dotenv-open]')).focus();
}

function takeDotenv() {
  const raw = $('[data-dotenv] textarea').value;
  const found = parseDotenv(raw);
  openDotenv(false);
  addVariables(found);
}

/* Removing and undoing */

function remove(row) {
  const list = row.parentElement;
  const kind = list.dataset.rows;
  const state = stateOf(row);
  const all = rows(kind);
  const next = all[all.indexOf(row) + 1] ?? all[all.indexOf(row) - 1];
  if (state.current && kind !== 'packages') {
    conceal(row);
    state.gone = true;
    clearError(row);
    const gone = document.getElementById('row-gone').content.firstElementChild.cloneNode(true);
    $('[data-gone]', gone).textContent = nameOf(row);
    row.classList.add('is-gone');
    row.append(gone);
    $('[data-act=undo]', gone).focus();
    return;
  }
  row.remove();
  (next ? $('[data-act=remove]:not([hidden]),[data-act=undo]', next) : $(`[data-add="${kind}"]`)).focus();
}

function restore(row) {
  stateOf(row).gone = false;
  row.classList.remove('is-gone');
  $('.gone', row)?.remove();
  if (part(row, 'key')) renderEnv(row);
  else renderFile(row);
}

/* What to send */

const text = (name) => form.elements[name].value;

function collect() {
  const data = {};
  const now = { env: [], files: [], packages: [], commands: [] };
  if (!secret || text('name').trim() !== secret.name) data.name = text('name');
  if (text('description').trim() !== (secret?.description ?? '')) data.description = text('description');

  now.env = live('env').filter((row) => envChanged(row) && (stateOf(row).current || nameOf(row).trim() || part(row, 'value').value));
  if (now.env.length) {
    data.env = now.env.map((row) => ({ key: nameOf(row), value: part(row, 'value').value, replace: !!stateOf(row).current }));
  }
  const goneNames = (kind) => rows(kind).filter((row) => stateOf(row).gone).map(nameOf);
  if (goneNames('env').length) data.remove_env = goneNames('env');

  now.files = [];
  const files = [];
  live('files').forEach((row) => {
    const { current, loaded } = stateOf(row);
    const mode = part(row, 'mode').value.trim();
    const owner = part(row, 'owner').value;
    const file = {};
    if (contentChanged(row)) file.bytes = contentOf(row);
    if (mode && mode !== current?.mode) file.mode = mode;
    if (owner && owner !== current?.owner) file.owner = owner;
    const blank = !current && !nameOf(row).trim() && !loaded && !file.bytes.length;
    if (blank || !Object.keys(file).length) return;
    now.files.push(row);
    files.push({ path: nameOf(row), replace: !!current, ...file });
  });
  if (files.length) data.files = files;
  if (goneNames('files').length) data.remove_files = goneNames('files');

  now.packages = live('packages').filter((row) => nameOf(row).trim());
  const packages = now.packages.map((row) => nameOf(row).trim());
  if (packages.join('\n') !== (secret?.packages ?? []).join('\n')) data.packages = packages;

  now.commands = live('commands').filter((row) => nameOf(row).trim());
  const commands = now.commands.map((row) => nameOf(row).trim());
  if (JSON.stringify(commands) !== JSON.stringify(secret?.commands ?? [])) data.commands = commands;
  return { data, rows: now };
}

form.panelBody = () => {
  $$('.row').forEach(clearError);
  if ($('[data-dotenv] textarea').value.trim()) {
    try {
      takeDotenv();
    } catch (err) {
      dotenvError(err.message);
      $('[data-dotenv] textarea').focus();
      throw new Error('Fix the pasted variables, or cancel the paste.');
    }
  }
  const { data, rows: now } = collect();
  if (!Object.keys(data).length) return null;
  const total = (data.files ?? []).reduce((sum, file) => sum + (file.bytes?.length ?? 0), 0);
  if (total > MAX_BYTES) throw new Error(`The files are ${size(total)}. A secret holds up to ${size(MAX_BYTES)}.`);
  data.files?.forEach((file) => {
    if (file.bytes) file.content_base64 = toBase64(file.bytes);
    delete file.bytes;
  });
  sent = now;
  return data;
};

form.panelError = (field, message) => {
  const [kind, index, name] = field.split('-');
  const row = sent[kind]?.[index];
  if (!row?.isConnected) return false;
  rowError(row, message, part(row, name ?? (kind === 'commands' ? 'command' : 'package')));
  return true;
};

const isDirty = () => Object.keys(collect().data).some((key) => key !== 'name' || text('name')) || !!$('[data-dotenv] textarea').value;
dialog.panelDirty = isDirty;
dialog.panelGuard = () => !isDirty() || confirm({ title: 'Discard changes?', body: 'What you entered is not saved yet.', label: 'Discard', danger: true });

const formError = (message) => window.panel.showError(dialog, message);

/* Opening and closing */

function clear() {
  $$('[data-rows]').forEach((list) => list.replaceChildren());
  $('[data-dotenv]').hidden = true;
  $('[data-dotenv] textarea').value = '';
  $('[data-dotenv-status]').textContent = '';
  dotenvError('');
  formError('');
  form.reset();
  secret = null;
  revealed = null;
  shown = false;
  sent = { env: [], files: [], packages: [], commands: [] };
  $('[data-show]').textContent = 'Show values';
  $('[data-show]').setAttribute('aria-pressed', 'false');
}

function open(info) {
  clear();
  secret = info;
  form.setAttribute('action', info ? `/secrets/${info.id}` : '/secrets');
  $('#secret-editor-title').textContent = info ? `Edit ${info.name}` : 'Create secret';
  $('[data-submit]').textContent = info ? 'Save' : 'Create';
  form.elements.name.value = info?.name ?? '';
  form.elements.description.value = info?.description ?? '';
  info?.env.forEach((key) => {
    const row = addRow('env', { current: true });
    part(row, 'key').value = key;
    labelRemove(row);
  });
  info?.files.forEach((file) => {
    const row = addRow('files', { current: file });
    part(row, 'path').value = file.path;
    part(row, 'mode').value = file.mode;
    part(row, 'owner').value = file.owner;
    $('[value=""]', part(row, 'owner')).remove();
    $('[data-owner-hint]', row).remove();
    labelRemove(row);
  });
  info?.packages.forEach((name) => {
    const row = addRow('packages');
    part(row, 'package').value = name;
    labelRemove(row);
  });
  info?.commands.forEach((command) => {
    const row = addRow('commands');
    part(row, 'command').value = command;
    labelRemove(row);
  });
  if (!info) addRow('env');
  showDialog(dialog);
  form.elements.name.focus();
}

dialog.addEventListener('close', clear);
addEventListener('pagehide', () => { // Or the back button would bring the values back.
  dialog.close();
  clear();
});

document.addEventListener('click', async (e) => {
  const opener = e.target.closest('[data-secret-new],[data-secret-edit]');
  if (!opener) return;
  if (opener.dataset.secretEdit === undefined) return open(null);
  try {
    open(await request(`/v1/secrets/${opener.dataset.secretEdit}`));
  } catch (err) {
    toast(err.message, true);
  }
});

form.addEventListener('click', (e) => {
  const button = e.target.closest('button');
  if (!button || button.classList.contains('is-busy')) return;
  const { add, act } = button.dataset;
  const row = button.closest('.row');
  if (add) $('input,textarea', addRow(add)).focus();
  else if (button.matches('[data-show]')) setShown(!shown);
  else if (button.matches('[data-dotenv-open]')) openDotenv(true);
  else if (button.matches('[data-dotenv-cancel]')) openDotenv(false);
  else if (button.matches('[data-dotenv-add]')) {
    try { takeDotenv(); } catch (err) { dotenvError(err.message); }
  } else if (act === 'remove') remove(row);
  else if (act === 'undo') {
    restore(row);
    $('[data-act=remove]', row).focus();
  } else if (act === 'download') download(row, button);
  else if (act === 'choose') part(row, 'file').click();
  else if (act === 'replace') {
    stateOf(row).replacing = true;
    if (part(row, 'key')) renderEnv(row);
    else renderFile(row);
    (part(row, 'value') ?? part(row, 'content')).focus();
  } else if (act === 'keep') {
    conceal(row);
    clearError(row);
    if (part(row, 'key')) renderEnv(row);
    else renderFile(row);
    $('[data-act=replace]', row).focus();
    if (shown) setShown(true);
  }
});

form.addEventListener('change', async (e) => {
  if (e.target.dataset.f !== 'file') return;
  const row = e.target.closest('.row');
  const file = e.target.files[0];
  if (!file) return;
  clearError(row);
  if (file.size > MAX_BYTES) rowError(row, `This file is ${size(file.size)}. A secret holds up to ${size(MAX_BYTES)}.`);
  else {
    const bytes = new Uint8Array(await file.arrayBuffer());
    if (!row.isConnected) return;
    if (stateOf(row).current) stateOf(row).replacing = true;
    load(row, bytes);
    if (!nameOf(row)) part(row, 'path').value = `~/${file.name}`;
    renderFile(row);
    labelRemove(row);
    part(row, stateOf(row).current ? 'content' : 'path').focus();
  }
  e.target.value = '';
});

form.addEventListener('input', (e) => {
  const row = e.target.closest('.row');
  if (!row) return;
  clearError(row);
  if (['key', 'path', 'package', 'command'].includes(e.target.dataset.f)) labelRemove(row);
});

// Enter moves on, and past the last row it adds one.
form.addEventListener('keydown', (e) => {
  const name = e.target.dataset.f;
  if (e.key !== 'Enter' || e.isComposing || !['key', 'value', 'path', 'package'].includes(name)) return;
  e.preventDefault();
  const row = e.target.closest('.row');
  if (name === 'key') return (part(row, 'value').hidden ? $('[data-act=replace]', row) : part(row, 'value')).focus();
  if (name === 'path') return (part(row, 'content').hidden ? $('[data-act=choose]', row) : part(row, 'content')).focus();
  const kind = row.parentElement.dataset.rows;
  const next = live(kind)[live(kind).indexOf(row) + 1];
  if (next) $('input:not([hidden])', next).focus();
  else if (nameOf(row)) $('input', addRow(kind)).focus();
});

form.addEventListener('paste', (e) => {
  const pasted = e.clipboardData.getData('text/plain');
  const name = e.target.dataset.f;
  const lines = pasted.split(/\r?\n/).filter((line) => line.trim());
  if (name === 'package' && /\s/.test(pasted.trim())) {
    e.preventDefault();
    const row = e.target.closest('.row');
    pasted.trim().split(/\s+/).forEach((word, index) => {
      const at = index === 0 && !nameOf(row) ? row : addRow('packages');
      part(at, 'package').value = word;
      labelRemove(at);
    });
    return;
  }
  const isEnv = name === 'key' && !e.target.readOnly && /^\s*(export\s+)?[A-Za-z_]\w*\s*=/m.test(pasted);
  const isBlock = name === 'value' && lines.length > 1 && lines.every((line) => /^\s*(#|(export\s+)?[A-Za-z_]\w*\s*=)/.test(line));
  if (!isEnv && !isBlock) return;
  let found;
  try { found = parseDotenv(pasted); } catch { return; }
  e.preventDefault();
  addVariables(found);
  $('[data-add=env]').focus();
});

if (location.hash === '#new') {
  history.replaceState(null, '', location.pathname);
  open(null);
}
