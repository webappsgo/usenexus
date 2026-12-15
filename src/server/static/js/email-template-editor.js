(() => {
  const form = document.getElementById('email-template-editor');
  const subject = document.getElementById('template-subject');
  const body = document.getElementById('template-body');
  const suggestions = document.getElementById('variable-suggestions');
  const preview = document.getElementById('live-email-preview');
  const highlighted = document.getElementById('email-template-highlighting');
  const validation = document.getElementById('template-validation');
  if (!form || !subject || !body || !suggestions || !preview || !highlighted || !validation) return;

  const variables = Array.from(document.querySelectorAll('.email-template-variable'))
    .map((button) => button.dataset.variable);
  let matches = [];
  let active = 0;
  let previewTimer;

  const insert = (value) => {
    body.setRangeText(`{${value}}`, body.selectionStart, body.selectionEnd, 'end');
    body.focus();
    body.dispatchEvent(new Event('input', { bubbles: true }));
  };

  document.querySelectorAll('.email-template-variable').forEach((button) => {
    button.addEventListener('click', () => insert(button.dataset.variable));
  });

  const closeSuggestions = () => {
    suggestions.hidden = true;
    suggestions.replaceChildren();
    matches = [];
  };

  const updateHighlight = () => {
    highlighted.replaceChildren();
    const pieces = body.value.split(/(\{[a-z][a-z0-9_]*\})/gi);
    for (const piece of pieces) {
      if (/^\{[a-z][a-z0-9_]*\}$/i.test(piece)) {
        const mark = document.createElement('mark');
        mark.textContent = piece;
        highlighted.append(mark);
      } else {
        highlighted.append(document.createTextNode(piece));
      }
    }
  };

  const updateValidation = () => {
    const used = new Set(Array.from((subject.value + '\n' + body.value).matchAll(/\{([a-z][a-z0-9_]*)\}/gi))
      .map((match) => match[1].toLowerCase()));
    const unknown = Array.from(used).filter((value) => !variables.includes(value));
    validation.textContent = unknown.length
      ? `Unknown variable${unknown.length === 1 ? '' : 's'}: ${unknown.map((value) => `{${value}}`).join(', ')}. Remove or replace ${unknown.length === 1 ? 'it' : 'them'} before saving.`
      : 'Unknown variables block saving. Preview validates and renders the submitted content without saving it.';
    validation.setAttribute('aria-invalid', String(unknown.length > 0));
  };

  const updatePreview = () => {
    clearTimeout(previewTimer);
    previewTimer = setTimeout(async () => {
      const values = new URLSearchParams(new FormData(form));
      try {
        const response = await fetch(`${form.action}/preview`, {
          method: 'POST',
          credentials: 'same-origin',
          headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'text/html' },
          body: values,
        });
        const documentPreview = new DOMParser().parseFromString(await response.text(), 'text/html');
        const rendered = documentPreview.querySelector('.preview[aria-label="Email preview"]');
        if (!response.ok || !rendered) {
          preview.textContent = documentPreview.querySelector('[role="alert"]')?.textContent
            || 'Preview unavailable. Use Preview template to see validation details.';
          return;
        }
        preview.replaceChildren(...rendered.childNodes);
      } catch {
        preview.textContent = 'Preview unavailable. Use Preview template to see validation details.';
      }
    }, 500);
  };

  const handleEdit = () => {
    updateHighlight();
    updateValidation();
    updatePreview();
  };

  subject.addEventListener('input', handleEdit);
  body.addEventListener('input', () => {
    handleEdit();
    const before = body.value.slice(0, body.selectionStart);
    const token = before.match(/\{([a-z0-9_]*)$/i);
    if (!token) {
      closeSuggestions();
      return;
    }
    matches = variables.filter((value) => value.startsWith(token[1].toLowerCase())).slice(0, 8);
    active = 0;
    suggestions.replaceChildren();
    for (const value of matches) {
      const option = document.createElement('button');
      option.type = 'button';
      option.setAttribute('role', 'option');
      option.textContent = `{${value}}`;
      option.addEventListener('click', () => {
        body.setRangeText(`{${value}}`, body.selectionStart - token[0].length, body.selectionStart, 'end');
        body.focus();
        body.dispatchEvent(new Event('input', { bubbles: true }));
        closeSuggestions();
      });
      suggestions.append(option);
    }
    suggestions.hidden = matches.length === 0;
  });

  body.addEventListener('keydown', (event) => {
    if (suggestions.hidden) return;
    if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
      event.preventDefault();
      active = (active + (event.key === 'ArrowDown' ? 1 : matches.length - 1)) % matches.length;
      suggestions.querySelectorAll('button').forEach((button, index) => {
        button.setAttribute('aria-selected', String(index === active));
      });
    } else if (event.key === 'Enter' || event.key === 'Tab') {
      event.preventDefault();
      suggestions.querySelectorAll('button')[active]?.click();
    } else if (event.key === 'Escape') {
      closeSuggestions();
    }
  });

  updateHighlight();
  updateValidation();
  updatePreview();
})();
