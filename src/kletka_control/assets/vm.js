// The VM page: running a command, uploads and downloads.

const vmId = document.querySelector('[data-vm]').dataset.vm;
const api = `/v1/vms/${vmId}`;
const CHUNK = 8 * 1024 * 1024;
const MAX_OUTPUT = 200000;

const actions = { exec, upload, download };

document.addEventListener('submit', async (e) => {
  const form = e.target;
  const name = Object.keys(actions).find((key) => form.dataset[key] !== undefined);
  if (!name) return;
  e.preventDefault();
  const button = form.querySelector('[type=submit]');
  if (button.classList.contains('is-busy')) return;
  button.classList.add('is-busy');
  button.setAttribute('aria-disabled', 'true');
  try {
    await actions[name](form);
  } finally {
    button.classList.remove('is-busy');
    button.removeAttribute('aria-disabled');
  }
});

function exec(form) {
  const out = form.querySelector('[data-output]');
  const cmd = form.elements.cmd.value;
  const decoder = new TextDecoder();
  const write = (text) => {
    const atEnd = out.scrollTop + out.clientHeight >= out.scrollHeight - 4;
    out.textContent = (out.textContent + text).slice(-MAX_OUTPUT);
    if (atEnd) out.scrollTop = out.scrollHeight;
  };
  out.hidden = false;
  out.textContent = `$ ${cmd}\n`;
  return new Promise((resolve) => {
    const ws = new WebSocket(`${location.origin.replace(/^http/, 'ws')}${api}/exec`);
    ws.binaryType = 'arraybuffer';
    let exited = false;
    ws.onopen = () => {
      ws.send(JSON.stringify({ kind: 'exec', cmd: ['sh', '-c', cmd], pty: false }));
      ws.send(new Uint8Array([]));
    };
    ws.onmessage = (ev) => {
      if (typeof ev.data !== 'string') return write(decoder.decode(ev.data, { stream: true }));
      let exit;
      try { exit = JSON.parse(ev.data).exit; } catch { return write(ev.data); }
      if (exit === undefined) return;
      exited = true;
      if (exit !== 0) write(`\n[exit code ${exit}]`);
      ws.close();
    };
    ws.onclose = (ev) => {
      if (!exited) write(`\n[connection closed${ev.reason ? `: ${ev.reason}` : ''}]`);
      resolve();
    };
  });
}

function report(form, message, bad = false) {
  const state = form.querySelector('[data-state]');
  state.textContent = message;
  state.classList.toggle('is-error', bad);
}

async function call(url, init) {
  const res = await fetch(url, init);
  if (res.ok) return res;
  const text = await res.text();
  let message = text;
  try { message = JSON.parse(text).error ?? text; } catch { /* plain text */ }
  throw new Error(message || `The server answered with an error (${res.status}).`);
}

const size = (bytes) => (bytes < 1048576 ? `${Math.ceil(bytes / 1024)} KiB` : `${(bytes / 1048576).toFixed(1)} MiB`);

async function upload(form) {
  const file = form.elements.file.files[0];
  const path = form.elements.path.value.trim();
  const bar = form.querySelector('[data-progress]');
  const base = `${api}/file/push`;
  const query = new URLSearchParams({ dst: path, size: file.size });
  if (form.elements.sudo.checked) query.set('sudo', 'true');
  report(form, '');
  bar.value = 0;
  bar.hidden = false;
  let id = null;
  try {
    id = (await (await call(`${base}/start?${query}`, { method: 'POST' })).json()).upload;
    const at = `upload=${encodeURIComponent(id)}`;
    for (let offset = 0; offset < file.size; offset += CHUNK) {
      await call(`${base}/chunk?${at}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/octet-stream' },
        body: file.slice(offset, offset + CHUNK),
      });
      bar.value = (100 * Math.min(offset + CHUNK, file.size)) / file.size;
    }
    await call(`${base}/finish?${at}`, { method: 'POST' });
    report(form, `Saved ${path} (${size(file.size)})`);
  } catch (err) {
    if (id) fetch(`${base}/abort?upload=${encodeURIComponent(id)}`, { method: 'POST' }).catch(() => {});
    report(form, err.message, true);
  } finally {
    bar.hidden = true;
  }
}

async function download(form) {
  const path = form.elements.path.value.trim();
  const query = new URLSearchParams({ src: path });
  if (form.elements.sudo.checked) query.set('sudo', 'true');
  report(form, '');
  try {
    const blob = await (await call(`${api}/file/pull?${query}`)).blob();
    const link = document.createElement('a');
    link.href = URL.createObjectURL(blob);
    link.download = path.split('/').pop() || 'file';
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 1000);
    report(form, `Downloaded ${size(blob.size)}`);
  } catch (err) {
    report(form, err.message, true);
  }
}

// "Save as" follows the chosen file until it is edited by hand.
document.addEventListener('change', (e) => {
  if (e.target.name !== 'file' || !e.target.files[0]) return;
  const path = e.target.form.elements.path;
  if (!path.value || path.value === path.dataset.suggested) {
    path.value = path.dataset.suggested = `/tmp/${e.target.files[0].name}`;
  }
});
