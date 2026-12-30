// Behaviour shared by every page, driven by data attributes. See templates/ui.html for the markup.
//
//   data-modal="id"            opens <dialog id>. data-modal-action sets its form's action,
//                              data-set-<name> fills the field <name> and [data-text="<name>"]
//   data-close[="reset"]       closes the dialog it is in, "reset" also drops what was typed
//   form[data-ajax]            submits in place; errors show in [data-error] or a toast
//     data-confirm[-body|-label]  asks first
//     data-danger                 with a red button, implied by a .is-danger or .btn-danger submit
//     data-lock                   blocks other submits until it is done
//     data-insert="sel"           puts the returned row at the top of sel, data-keep="n" trims it
//     data-remove="sel"           removes sel afterwards
//     data-then="reload"          reloads afterwards
//     form.panelBody, form.panelError   set by page code: see send() below
//     dialog.panelGuard                 set by page code: may refuse to close
//   data-when="field=value"    shown and enabled only while the form's field has that value
//   data-live, data-live="list"  replaced by polling when the server's markup changed
//   data-filter="#tbody"       filters rows; .chip[data-status] narrows them by status

const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];
const CONTROLS = 'a[href],button,input,select,textarea,summary';

/* Toasts */

export function toast(message, bad = false) {
  const item = document.createElement('div');
  item.className = bad ? 'toast toast-bad' : 'toast';
  if (bad) item.setAttribute('role', 'alert');
  const text = document.createElement('span');
  text.textContent = message;
  const close = document.createElement('button');
  close.type = 'button';
  close.textContent = '\u00d7';
  close.setAttribute('aria-label', 'Dismiss');
  close.onclick = () => item.remove();
  item.append(text, close);
  const region = $('#toasts');
  region.append(item);
  while (region.children.length > 4) region.firstChild.remove();
  let timer;
  const arm = () => { timer = setTimeout(() => item.remove(), bad ? 12000 : 5000); };
  item.onmouseenter = () => clearTimeout(timer);
  item.onmouseleave = arm;
  arm();
}

function go(url, message) {
  if (message) sessionStorage.setItem('toast', message);
  location.assign(url);
}

/* Menus */

const openMenus = () => $$('details[data-menu][open]');
const closeMenus = () => openMenus().forEach((menu) => { menu.open = false; });

function placeMenu(menu) {
  const panel = $('[data-menu-panel]', menu);
  const at = $('summary', menu).getBoundingClientRect();
  if (panel.dataset.menuPanel === 'fill') {
    panel.style.left = `${at.left}px`;
    panel.style.width = `${at.width}px`;
    panel.style.maxWidth = 'none';
  } else if (panel.dataset.menuPanel === 'start') {
    panel.style.left = `${at.left}px`;
  } else {
    panel.style.right = `${Math.max(8, document.documentElement.clientWidth - at.right)}px`;
  }
  const below = at.bottom + 4;
  const fits = below + panel.offsetHeight <= innerHeight - 8;
  panel.style.top = `${fits ? below : Math.max(8, at.top - 4 - panel.offsetHeight)}px`;
}

document.addEventListener('toggle', (e) => {
  if (!e.target.matches?.('details[data-menu]') || !e.target.open) return;
  openMenus().forEach((menu) => { if (menu !== e.target) menu.open = false; });
  placeMenu(e.target);
}, true);
addEventListener('resize', closeMenus);
addEventListener('scroll', (e) => { if (!e.target.closest?.('.menu')) closeMenus(); }, true);

document.addEventListener('keydown', (e) => {
  const menu = openMenus()[0];
  if (!menu) return;
  if (e.key === 'Escape') {
    e.preventDefault(); // or the dialog around it closes too
    menu.open = false;
    $('summary', menu).focus();
  } else if (['ArrowDown', 'ArrowUp', 'Home', 'End'].includes(e.key)) {
    e.preventDefault();
    const items = $$('.menu-item:not([hidden])', menu);
    const at = items.indexOf(document.activeElement);
    const next = { ArrowDown: at + 1, ArrowUp: at < 0 ? -1 : at - 1, Home: 0, End: -1 }[e.key];
    items.at(next % items.length)?.focus();
  }
});

/* Dialogs */

const formOf = (dialog) => $('form', dialog);

function isDirty(root) {
  return $$('input,select,textarea', root).some((el) => {
    if (el.type === 'hidden') return false;
    if (el.type === 'radio' || el.type === 'checkbox') return el.checked !== el.defaultChecked;
    if (el.type === 'file') return el.files.length > 0;
    if (el.tagName === 'SELECT') {
      const initial = Math.max(0, [...el.options].findIndex((option) => option.defaultSelected));
      return el.selectedIndex !== initial;
    }
    return el.value !== el.defaultValue;
  });
}

function showDialog(dialog) {
  // The menu entry that opened it disappears with its menu, so hand the focus to the menu first.
  const menu = document.activeElement?.closest('details[data-menu]');
  closeMenus();
  if (menu) $('summary', menu).focus();
  dialog.showModal();
}

function openModal(opener) {
  const dialog = document.getElementById(opener.dataset.modal);
  const form = formOf(dialog);
  const action = opener.dataset.modalAction;
  if (action && form.getAttribute('action') !== action) {
    form.setAttribute('action', action);
    form.reset();
    showError(dialog, '');
  }
  for (const { name, value } of opener.attributes) {
    if (!name.startsWith('data-set-')) continue;
    const key = name.slice('data-set-'.length);
    $$('[data-text]', dialog).forEach((el) => { if (el.dataset.text === key) el.textContent = value; });
    $$('input', form).forEach((el) => {
      if (el.name !== key) return;
      if (el.type === 'radio') el.checked = el.defaultChecked = el.value === value;
      else el.value = el.defaultValue = value;
    });
  }
  syncWhen(form);
  showDialog(dialog);
  $$('.modal-body input,.modal-body select,.modal-body textarea', dialog)
    .find((el) => !el.disabled && el.type !== 'hidden' && (el.type !== 'radio' || el.checked))?.focus();
}

async function closeByUser(dialog, reset) {
  if (dialog.panelGuard && !(await dialog.panelGuard())) return;
  dialog.close();
  if (reset) {
    formOf(dialog).reset();
    showError(dialog, '');
  }
}
document.addEventListener('cancel', (e) => {
  if (!e.target.panelGuard) return;
  e.preventDefault();
  closeByUser(e.target);
}, true);

let pressedOn = null;
document.addEventListener('pointerdown', (e) => { pressedOn = e.target; });

document.addEventListener('close', (e) => {
  if (e.target.matches?.('dialog') && document.activeElement === document.body) $('#main')?.focus();
}, true);

function showError(dialog, message) {
  const slot = $('[data-error]', dialog);
  slot.textContent = message;
  slot.hidden = !message;
}

function markField(form, name) {
  const field = [...form.elements].find((el) => el.name === name && !el.disabled);
  if (!field) return;
  for (let box = field.closest('details'); box; box = box.parentElement.closest('details')) box.open = true;
  field.setAttribute('aria-invalid', 'true');
  field.focus();
}

document.addEventListener('input', (e) => e.target.removeAttribute?.('aria-invalid'));

function syncWhen(root) {
  $$('[data-when]', root).forEach((el) => {
    const [name, wanted] = el.dataset.when.split('=');
    const form = el.closest('form');
    const field = form.elements[name];
    const show = field?.value === wanted;
    el.hidden = !show;
    $$('input,select,textarea', el).forEach((control) => { control.disabled = !show; });
  });
}
document.addEventListener('change', (e) => { if (e.target.form) syncWhen(e.target.form); });
document.addEventListener('reset', (e) => {
  $$('[aria-invalid]', e.target).forEach((el) => el.removeAttribute('aria-invalid'));
  setTimeout(() => syncWhen(e.target));
});

/* Submitting */

const pending = new Set();
let locked = false;
const LOCKED = 'Wait for the snapshot operation to finish.';

const keyOf = (form, submitter) =>
  [form.getAttribute('action'), submitter?.name, submitter?.value].join(' ');

function setBusy(button, busy) {
  button?.classList.toggle('is-busy', busy);
  if (busy) button?.setAttribute('aria-disabled', 'true');
  else button?.removeAttribute('aria-disabled');
}

/** Re-applies the busy look to markup that polling replaced while a request was running. */
function syncBusy(root) {
  $$('form[data-ajax]', root).forEach((form) => {
    $$('button[type=submit]', form).forEach((button) => {
      if (pending.has(keyOf(form, button.name ? button : null))) setBusy(button, true);
    });
  });
}

async function send(form, submitter, dialog) {
  const key = keyOf(form, submitter?.name ? submitter : null);
  if (pending.has(key)) return;
  const report = (message) => (dialog?.open ? showError(dialog, message) : toast(message, true));
  if (locked) return report(LOCKED);
  const { lock, insert, keep, remove, then } = form.dataset;
  const headers = { 'HX-Request': 'true' };
  let body;
  if (form.panelBody) {
    // JSON instead of the form's fields. null means there is nothing to save, an Error is shown.
    try {
      const data = form.panelBody();
      if (data === null) return dialog.close();
      body = JSON.stringify(data);
    } catch (err) {
      return report(err.message);
    }
    headers['Content-Type'] = 'application/json';
  } else body = new URLSearchParams(new FormData(form, submitter));
  const confirmed = dialog?.id === 'confirm';
  const button = confirmed ? $('#confirm-ok') : submitter;
  if (dialog) showError(dialog, '');
  pending.add(key);
  setBusy(button, true);
  if (lock !== undefined) locked = true;
  let leaving = false;
  try {
    const res = await fetch(form.getAttribute('action'), {
      method: 'POST', body, headers,
    });
    const text = await res.text();
    if (!res.ok) {
      const field = res.headers.get('x-field');
      if (field && form.panelError?.(field, text)) return;
      report(text || `The server answered with an error (${res.status}).`);
      if (field && dialog?.open && !confirmed) markField(form, field);
      return;
    }
    const trigger = res.headers.get('HX-Trigger');
    const message = trigger && JSON.parse(trigger).toast;
    const to = res.headers.get('HX-Redirect') || (res.redirected && res.url) || (then === 'reload' && location.href);
    if (to) {
      leaving = true;
      go(to, message);
      return;
    }
    if (dialog?.open) dialog.close();
    if (form.closest('dialog')?.open) form.closest('dialog').close();
    if (form.closest('dialog')) form.reset();
    if (remove) $$(remove).forEach((el) => el.remove());
    if (insert && $(insert)) {
      $(insert).insertAdjacentHTML('afterbegin', text);
      while (keep && $(insert).children.length > Number(keep)) $(insert).lastElementChild.remove();
    }
    if (message) toast(message);
  } catch {
    report("Can't reach the server. Check your connection and try again.");
  } finally {
    if (lock !== undefined) locked = false;
    if (!leaving) {
      pending.delete(key);
      setBusy(button, false);
      $$('form[data-ajax]').forEach((other) => $$('.is-busy', other).forEach((el) => {
        if (!pending.has(keyOf(other, el.name ? el : null))) setBusy(el, false);
      }));
      document.body.dispatchEvent(new Event('refresh'));
    }
  }
}

let onConfirm = null;
function openConfirm({ title, body = '', label = 'Continue', danger = false }, onOk) {
  const dialog = $('#confirm');
  onConfirm = onOk;
  $('#confirm-title').textContent = title;
  $('#confirm-body').textContent = body;
  const ok = $('#confirm-ok');
  ok.textContent = label;
  ok.className = `btn ${danger ? 'btn-danger' : 'btn-primary'}`;
  setBusy(ok, false);
  showError(dialog, '');
  showDialog(dialog);
  $('[data-close].btn', dialog).focus();
}

function askFirst(form, submitter) {
  const { confirm: title, confirmBody: body, confirmLabel: label } = form.dataset;
  const danger = submitter?.matches('.is-danger,.btn-danger') || form.dataset.danger !== undefined;
  openConfirm({ title, body, label, danger }, () => send(form, submitter, $('#confirm')));
  setBusy($('#confirm-ok'), pending.has(keyOf(form, submitter?.name ? submitter : null)));
}

/** Asks in the shared confirm dialog and resolves to the answer. */
const confirm = (options) => new Promise((resolve) => {
  const dialog = $('#confirm');
  let answer = false;
  dialog.addEventListener('close', () => resolve(answer), { once: true });
  openConfirm(options, () => {
    answer = true;
    dialog.close();
  });
});

document.addEventListener('submit', (e) => {
  const form = e.target;
  if (!form.matches('form[data-ajax]')) return;
  e.preventDefault();
  if (form.dataset.confirm) askFirst(form, e.submitter);
  else {
    closeMenus();
    send(form, e.submitter, form.closest('dialog'));
  }
});

/* Clicks */

async function copy(button) {
  const value = button.dataset.copy;
  try {
    await navigator.clipboard.writeText(value);
  } catch {
    // Plain HTTP has no clipboard API.
    const field = document.createElement('textarea');
    field.value = value;
    field.style.position = 'fixed';
    document.body.append(field);
    field.select();
    const copied = document.execCommand('copy');
    field.remove();
    button.focus();
    if (!copied) return toast("Couldn't copy. Select the text instead.", true);
  }
  toast('Copied');
}

document.addEventListener('click', (e) => {
  const target = e.target;
  openMenus().forEach((menu) => { if (!menu.contains(target)) menu.open = false; });
  if (target.matches('dialog') && pressedOn === target) {
    if (target.panelDirty ? !target.panelDirty() : !isDirty(target)) target.close();
    return;
  }
  const button = target.closest('button,a');
  if (!button) return;
  if (button.getAttribute('aria-disabled') === 'true') e.preventDefault();
  else if (button.id === 'confirm-ok') onConfirm();
  else if (button.dataset.modal) openModal(button);
  else if (button.dataset.close !== undefined) {
    const dialog = button.closest('dialog');
    closeByUser(dialog, button.dataset.close === 'reset' && dialog.id !== 'confirm');
  } else if (button.dataset.copy !== undefined) copy(button);
  else if (button.matches('.chip')) {
    status = button.dataset.status;
    filterRows();
  }
});

/* Filtering */

let status = '';
function filterRows() {
  const input = $('[data-filter]');
  if (!input) return;
  const chips = $$('.chip[data-status]');
  if (!chips.some((chip) => chip.dataset.status === status)) status = '';
  chips.forEach((chip) => chip.setAttribute('aria-pressed', chip.dataset.status === status));
  const words = input.value.trim().toLowerCase().split(/\s+/);
  const rows = $$(':scope > tr', $(input.dataset.filter));
  let shown = 0;
  rows.forEach((row) => {
    const text = `${row.cells[0].textContent} ${row.cells[1].textContent}`.toLowerCase();
    row.hidden = !!(status && row.dataset.status !== status) || !words.every((word) => text.includes(word));
    if (!row.hidden) shown += 1;
  });
  $('[data-no-match]').hidden = shown > 0 || rows.length === 0;
}
document.addEventListener('input', (e) => { if (e.target.matches('[data-filter]')) filterRows(); });

/* Live updates: htmx polls, this patches only what the server changed and nothing in use. */

const sources = new WeakMap();
const sourceOf = (el) => sources.get(el) ?? el.outerHTML;
const unitsIn = (root) => $$('[data-live]', root).flatMap((el) => (el.dataset.live === 'list' ? [...el.children] : [el]));

const inUse = (el) =>
  !!el.closest('dialog[open]') || !!$('dialog[open],details[data-menu][open]', el) || isDirty(el)
  || (el.contains(document.activeElement) && document.activeElement.matches('input:not([type=radio]),textarea,select'));

function replace(old, next) {
  const source = next.outerHTML;
  if (sourceOf(old) === source || inUse(old)) return;
  const focused = old.contains(document.activeElement) ? document.activeElement : null;
  const index = focused ? $$(CONTROLS, old).indexOf(focused) : -1;
  const label = focused?.getAttribute('aria-label');
  sources.set(next, source);
  old.replaceWith(next);
  htmx.process(next);
  next.dispatchEvent(new Event('live', { bubbles: true }));
  if (focused) {
    const options = $$(CONTROLS, next);
    const same = options.find((el) => label && el.getAttribute('aria-label') === label) ?? options[index];
    (same && !same.disabled ? same : $('#main'))?.focus();
  }
}

function patchList(list, next) {
  const fresh = [...next.children];
  const ids = new Set(fresh.map((el) => el.id));
  [...list.children].forEach((el) => { if (!ids.has(el.id)) el.remove(); });
  fresh.forEach((el, index) => {
    const old = document.getElementById(el.id);
    if (!old) {
      sources.set(el, el.outerHTML);
      list.insertBefore(el, list.children[index] ?? null);
      htmx.process(el);
      return;
    }
    if (list.children[index] !== old) list.insertBefore(old, list.children[index] ?? null);
    replace(old, el);
  });
}

htmx.defineExtension('live', {
  isInlineSwap: (style) => style === 'live',
  handleSwap(style, target, fragment) {
    if (style !== 'live') return false;
    $$('[data-live]', fragment).forEach((next) => {
      const old = document.getElementById(next.id);
      if (!old) return;
      if (next.dataset.live === 'list') patchList(old, next);
      else replace(old, next);
    });
    syncBusy(document);
    filterRows();
    return true;
  },
});
unitsIn(document).forEach((el) => sources.set(el, el.outerHTML));

document.addEventListener('htmx:beforeRequest', (e) => {
  if (e.detail.elt.dataset.lock === undefined) return;
  if (locked) {
    e.preventDefault();
    toast(LOCKED, true);
  } else locked = true;
});
document.addEventListener('htmx:afterRequest', (e) => {
  // The button itself may have been swapped out by now, and then detail.elt is its parent.
  if (e.detail.requestConfig.elt.dataset.lock !== undefined) locked = false;
});
document.addEventListener('htmx:responseError', (e) => {
  const { xhr, target, pathInfo } = e.detail;
  if (xhr.status === 401) return go('/login');
  if (!target.matches('[data-loads]')) return;
  const box = document.createElement('div');
  box.className = 'card-empty';
  const text = document.createElement('span');
  text.textContent = xhr.responseText || 'Loading failed.';
  const retry = document.createElement('button');
  retry.type = 'button';
  retry.className = 'btn';
  retry.textContent = 'Try again';
  retry.dataset.lock = '';
  retry.setAttribute('hx-get', pathInfo.requestPath);
  retry.setAttribute('hx-target', 'closest [data-loads]');
  retry.setAttribute('hx-swap', 'innerHTML');
  const line = document.createElement('p');
  line.append(retry);
  box.append(text, line);
  target.replaceChildren(box);
  htmx.process(box);
});

let offline = false;
document.addEventListener('htmx:sendError', () => {
  if (!offline) toast("Can't reach the server. What you see may be out of date.", true);
  offline = true;
});
document.addEventListener('htmx:afterOnLoad', () => { offline = false; });

/* Start */

window.panel = { toast, confirm, showDialog, showError, setBusy };
$$('form').forEach(syncWhen);
$('.tabs [aria-current]')?.scrollIntoView({ block: 'nearest', inline: 'center' });
const waiting = sessionStorage.getItem('toast');
if (waiting && $('#toasts')) {
  sessionStorage.removeItem('toast');
  toast(waiting);
}
