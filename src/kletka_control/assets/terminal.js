// The terminal page. Nothing to do when the VM is not running and the page shows a Start button.

const el = document.getElementById('term');
if (el) start();

function start() {
  const term = new Terminal({
    cursorBlink: !matchMedia('(prefers-reduced-motion: reduce)').matches,
    fontSize: 14,
    lineHeight: 1.15,
    fontFamily: '"JetBrains Mono", ui-monospace, Menlo, monospace',
    theme: {
      background: '#05080a', foreground: '#c9d4dc', cursor: '#e5484d',
      cursorAccent: '#05080a', selectionBackground: '#7f2b2f',
    },
  });
  const fit = new FitAddon.FitAddon();
  term.loadAddon(fit);
  term.open(el);
  fit.fit();

  const MAX_ATTEMPTS = 12;
  const encoder = new TextEncoder();
  let ws = null;
  let retry = null;
  let attempts = 0;
  const isSerial = () => document.querySelector('[name=console]:checked').value === 'serial';
  const isOpen = () => ws?.readyState === WebSocket.OPEN;

  function setState(state, text) {
    const pill = document.getElementById('term-state');
    pill.className = `pill pill-${state}`;
    pill.lastElementChild.textContent = text;
  }

  function connect() {
    clearTimeout(retry);
    if (ws) {
      ws.onclose = ws.onmessage = null;
      ws.close();
    }
    const serial = isSerial();
    let received = false;
    setState('pending', attempts ? `connecting, try ${attempts + 1} of ${MAX_ATTEMPTS}` : 'connecting');
    const socket = new WebSocket(`${location.origin.replace(/^http/, 'ws')}/v1/vms/${el.dataset.vm}/console`);
    ws = socket;
    socket.binaryType = 'arraybuffer';
    socket.onopen = () => {
      socket.send(JSON.stringify({
        kind: 'console', serial, pty_cols: term.cols, pty_rows: term.rows,
        term: 'xterm-256color', colorterm: 'truecolor',
      }));
      // A serial console stays silent until a key is pressed.
      if (serial) setState('connected', 'connected');
    };
    socket.onmessage = (ev) => {
      if (!received) {
        received = true;
        attempts = 0;
        setState('connected', 'connected');
      }
      term.write(typeof ev.data === 'string' ? ev.data : new Uint8Array(ev.data));
    };
    socket.onclose = (ev) => {
      if (!received && attempts + 1 < MAX_ATTEMPTS) {
        attempts += 1;
        const wait = Math.min(1000 * 2 ** (attempts - 1), 15000);
        setState('pending', `not reachable yet, retrying in ${Math.round(wait / 1000)} s`);
        retry = setTimeout(connect, wait);
        return;
      }
      setState('disconnected', 'disconnected');
      if (ev.reason) term.writeln(`\r\n[${ev.reason}]`);
    };
  }

  term.onData((data) => { if (isOpen()) ws.send(encoder.encode(data)); });
  new ResizeObserver(() => {
    fit.fit();
    if (isOpen() && !isSerial()) ws.send(JSON.stringify({ pty_cols: term.cols, pty_rows: term.rows }));
  }).observe(el);

  const reconnect = () => {
    attempts = 0;
    term.reset();
    connect();
    term.focus();
  };
  document.getElementById('reconnect').onclick = reconnect;
  document.querySelectorAll('[name=console]').forEach((radio) => radio.addEventListener('change', reconnect));
  connect();
  term.focus();
}
