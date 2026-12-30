// Ordered choice of secrets for a VM. Markup: templates/_secret_picker.html.

const all = (sel, root) => [...root.querySelectorAll(sel)];

function setUp(picker) {
  const list = picker.querySelector('[data-picked]');
  if (!list) return;
  const options = new Map(all('[data-pick]', picker).map((el) => [el.dataset.pick, el]));
  const attached = picker.dataset.attached.split(',').filter(Boolean);
  const form = picker.closest('form');
  let ids = [...attached];

  function render() {
    list.replaceChildren(...ids.map((id, index) => {
      const { name, other } = options.get(id).dataset;
      const row = picker.querySelector('template').content.firstElementChild.cloneNode(true);
      row.dataset.id = id;
      row.querySelector('.picked-name').textContent = name;
      row.querySelector('.tag').hidden = other === undefined;
      const [up, down] = all('[data-move]', row);
      up.setAttribute('aria-label', `Move ${name} up`);
      down.setAttribute('aria-label', `Move ${name} down`);
      row.querySelector('[data-unpick]').setAttribute('aria-label', `Remove ${name}`);
      up.disabled = index === 0;
      down.disabled = index === ids.length - 1;
      up.hidden = down.hidden = ids.length < 2;
      return row;
    }));
    options.forEach((el, id) => { el.hidden = ids.includes(id); });
    picker.querySelector('details').hidden = ids.length === options.size;
    picker.querySelector('[data-order-hint]').hidden = ids.length < 2;
    const shared = picker.querySelector('[data-shared-hint]');
    if (shared) shared.hidden = ids.length === 0;

    const dropped = attached.filter((id) => !ids.includes(id) && options.get(id).dataset.other !== undefined);
    form.elements.secrets.value = ids.join();
    form.elements.detach_others.value = dropped.join();
    if (dropped.length) {
      const names = dropped.map((id) => options.get(id).dataset.name).join(', ');
      form.dataset.confirm = "Detach another user's secrets?";
      form.dataset.confirmBody = `Only the owner of ${names} can attach ${dropped.length > 1 ? 'them' : 'it'} again.`;
      form.dataset.confirmLabel = 'Detach and save';
      form.dataset.danger = '';
    } else {
      ['confirm', 'confirmBody', 'confirmLabel', 'danger'].forEach((key) => delete form.dataset[key]);
    }
  }

  const focusAdd = () => {
    const add = picker.querySelector('details');
    (add.hidden ? list.querySelector('li:last-child [data-unpick]') : add.querySelector('summary'))?.focus();
  };

  picker.addEventListener('click', (e) => {
    const button = e.target.closest('button');
    if (!button) return;
    if (button.dataset.pick) {
      ids.push(button.dataset.pick);
      picker.querySelector('details').open = false;
      render();
      focusAdd();
      return;
    }
    const id = button.closest('li').dataset.id;
    const at = ids.indexOf(id);
    if (button.dataset.unpick !== undefined) {
      ids.splice(at, 1);
      render();
      focusAdd();
      return;
    }
    const step = Number(button.dataset.move);
    ids.splice(at, 1);
    ids.splice(at + step, 0, id);
    render();
    const buttons = all(`li[data-id="${id}"] [data-move]:not(:disabled)`, list);
    (buttons.find((el) => el.dataset.move === button.dataset.move) ?? buttons[0]).focus();
  });
  form.addEventListener('reset', () => {
    ids = [...attached];
    setTimeout(render);
  });
  render();
}

all('[data-picker]', document).forEach(setUp);
document.addEventListener('live', (e) => all('[data-picker]', e.target).forEach(setUp));
