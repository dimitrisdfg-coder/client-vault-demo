(function () {
  'use strict';
  const V = window.Vault;
  const $ = (id) => document.getElementById(id);
  // Invented businesses. Nothing is stored or sent: reloading the page resets the list.
  let records = [
    { name: 'Example Beauty Studio', stage: 'onboarding', note: 'Wants online booking in Greek and English.' },
    { name: 'Sample Auto Service', stage: 'lead', note: 'Asked how reminders would work.' },
    { name: 'Demo Fitness Club', stage: 'active', note: 'Monthly review of support requests.' }
  ];
  const say = (msg, bad) => { $('status').textContent = msg; $('status').className = bad ? 'bad' : 'ok'; };
  const render = () => {
    $('rows').innerHTML = records.map((r) => `<tr><td data-l="Client">${V.escapeHtml(r.name)}</td><td data-l="Stage"><span class="tag">${r.stage}</span></td><td data-l="Note">${V.escapeHtml(r.note)}</td></tr>`).join('');
  };
  $('add').onsubmit = (e) => {
    e.preventDefault();
    const entry = { name: $('name').value, stage: $('stage').value, note: $('note').value };
    if (V.hasSecret(entry)) return say('Not saved: this looks like a password or an API key.', true);
    const [r] = V.sanitizeRecords([entry]);
    if (!r) return say('A client name is required.', true);
    records.push(r); render(); e.target.reset(); say('Added.');
  };
  $('export').onclick = async () => {
    try {
      const file = await V.encrypt(records, $('pass').value);
      const a = document.createElement('a');
      a.href = URL.createObjectURL(new Blob([JSON.stringify(file)], { type: 'application/json' }));
      a.download = 'clients.encrypted.json'; a.click(); URL.revokeObjectURL(a.href);
      say('Encrypted file downloaded.');
    } catch { say(`Use a passphrase of at least ${V.MIN_PASSPHRASE} characters.`, true); }
  };
  $('import').onchange = async (e) => {
    try {
      records = V.sanitizeRecords(await V.decrypt(JSON.parse(await e.target.files[0].text()), $('pass').value));
      render(); say('File opened.');
    } catch { say('Could not open: wrong passphrase or changed file.', true); }
    e.target.value = '';
  };
  render();
  // ?demo=secret shows the refusal of a pasted key (the value is made up).
  if (location.search === '?demo=secret') {
    $('name').value = 'Example Bakery'; $('note').value = 'api_key: not-a-real-key-1234';
    $('add').requestSubmit();
  }
})();
