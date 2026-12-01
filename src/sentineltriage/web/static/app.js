// Incident actions: status, verdict and note. Sent as JSON with an X-Requested-With header,
// which the server requires (it blocks cross-site form posts, see web/app.py).
document.addEventListener('DOMContentLoaded', () => {
  const box = document.querySelector('[data-incident]');
  if (!box) return;
  const id = box.dataset.incident;
  const message = box.querySelector('[data-message]');
  const note = box.querySelector('[data-note]');

  const labels = { tp: 'true positive', fp: 'false positive' };

  async function update(body) {
    message.textContent = 'Saving…';
    try {
      const response = await fetch(`/api/incidents/${id}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'fetch' },
        body: JSON.stringify(body),
      });
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      const data = await response.json();
      const status = box.querySelector('[data-field=status]');
      status.textContent = data.status;
      status.className = `status status-${data.status}`;
      const verdict = box.querySelector('[data-field=verdict]');
      verdict.textContent = labels[data.verdict] || '';
      verdict.className = data.verdict ? `verdict verdict-${data.verdict}` : 'verdict';
      message.textContent = 'Saved';
    } catch (error) {
      message.textContent = `Could not save (${error.message})`;
    }
  }

  box.querySelectorAll('[data-set]').forEach((button) => {
    button.addEventListener('click', () => update({ [button.dataset.set]: button.dataset.value }));
  });
  box.querySelector('[data-save-note]').addEventListener('click', () => update({ note: note.value }));
});
