const $ = (id) => document.getElementById(id);
let presets = [];
let pollTimer = null;
let currentAuthURL = '';

function b64urlToBuf(s) {
  const pad = '='.repeat((4 - (s.length % 4)) % 4);
  const bin = atob((s + pad).replace(/-/g, '+').replace(/_/g, '/'));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out.buffer;
}

function bufToB64url(buf) {
  const bytes = new Uint8Array(buf);
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

async function loadPresets() {
  const res = await fetch('/api/presets');
  presets = await res.json();
  const sel = $('preset-select');
  sel.textContent = '';
  for (const p of presets) {
    const opt = document.createElement('option');
    opt.value = p.id;
    opt.textContent = `${p.name} (${p.format})`;
    sel.appendChild(opt);
  }
  updatePresetDesc();
}

function updatePresetDesc() {
  const p = presets.find((x) => x.id === $('preset-select').value);
  $('preset-desc').textContent = p ? p.description : '';
}

function renderUserSummary(data) {
  const container = $('user-summary');
  container.textContent = '';

  const p = document.createElement('p');
  p.style.margin = '.4rem 0 0';

  p.append('Signed in as ');
  const strongName = document.createElement('strong');
  strongName.textContent = data.display_name;
  p.append(strongName, ' via ');

  const badge = document.createElement('span');
  badge.className = 'badge';
  badge.textContent = data.auth_method;
  p.append(badge, ' · Passkeys bound: ');

  const strongCount = document.createElement('strong');
  strongCount.textContent = String(data.passkeys.length);
  p.append(strongCount);

  container.appendChild(p);

  const list = $('passkey-list');
  list.textContent = '';
  for (const pk of data.passkeys) {
    const row = document.createElement('div');
    row.className = 'pk-row';

    const info = document.createElement('div');
    const title = document.createElement('strong');
    title.textContent = pk.label;
    const meta = document.createElement('span');
    meta.className = 'pk-meta';
    const synced = pk.backup_state ? 'Synced' : 'Device-bound';
    meta.textContent = ` · ${synced} · sign count ${pk.sign_count}`;
    info.append(title, meta);

    const delBtn = document.createElement('button');
    delBtn.className = 'secondary small';
    delBtn.textContent = 'Remove';
    delBtn.addEventListener('click', async () => {
      const res = await fetch(`/api/passkeys/${encodeURIComponent(pk.id)}`, { method: 'DELETE' });
      if (res.ok) await refreshMe();
    });

    row.append(info, delBtn);
    list.appendChild(row);
  }
}

async function refreshMe() {
  const res = await fetch('/api/me');
  if (!res.ok) {
    $('signed-in-card').classList.add('hidden');
    return;
  }
  const data = await res.json();
  $('signed-in-card').classList.remove('hidden');
  renderUserSummary(data);
  $('user-json').textContent = JSON.stringify(data, null, 2);
}

$('preset-select').addEventListener('change', updatePresetDesc);

$('btn-start-verify').addEventListener('click', async () => {
  if (pollTimer) clearInterval(pollTimer);
  const preset = $('preset-select').value;
  const statusEl = $('verify-status');
  statusEl.className = 'status';
  statusEl.textContent = 'Creating OID4VP 1.0 verification session…';
  $('qr-container').classList.remove('hidden');

  const res = await fetch('/api/oid4vp/start', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ preset }),
  });
  const data = await res.json();
  if (!res.ok) {
    statusEl.className = 'status err';
    statusEl.textContent = data.error || 'Failed to create verification session';
    return;
  }

  currentAuthURL = data.authorization_url;
  $('qr-img').src = data.qr_url;
  $('deep-link').href = data.authorization_url;
  statusEl.textContent = 'Scan QR code with your wallet (or tap Open in Wallet App)…';

  pollTimer = setInterval(async () => {
    const poll = await fetch(`/api/oid4vp/status/${encodeURIComponent(data.flow_id)}`);
    const st = await poll.json();
    if (!poll.ok) {
      clearInterval(pollTimer);
      statusEl.className = 'status err';
      statusEl.textContent = st.error || 'Verification failed';
      return;
    }
    if (st.status === 'SUCCESSFUL') {
      clearInterval(pollTimer);
      statusEl.className = 'status ok';
      statusEl.textContent = 'Credential verified & PII purged from verifier. Signed in!';
      await refreshMe();
    } else if (st.status === 'FAILED' || st.status === 'EXPIRED') {
      clearInterval(pollTimer);
      statusEl.className = 'status err';
      statusEl.textContent = `Verification ${st.status.toLowerCase()}: ${st.reason || ''}`;
    } else {
      statusEl.textContent = `Status: ${st.status}…`;
    }
  }, 2000);
});

$('btn-copy-uri').addEventListener('click', async () => {
  if (!currentAuthURL) return;
  try {
    await navigator.clipboard.writeText(currentAuthURL);
    const btn = $('btn-copy-uri');
    const prev = btn.textContent;
    btn.textContent = 'Copied!';
    setTimeout(() => { btn.textContent = prev; }, 1500);
  } catch {
    // Clipboard API may be unavailable on non-HTTPS origins.
  }
});

$('btn-bind-passkey').addEventListener('click', async () => {
  const out = $('passkey-bind-status');
  out.className = 'status';
  out.textContent = 'Requesting WebAuthn registration challenge…';
  try {
    const beginRes = await fetch('/api/passkeys/register/begin', { method: 'POST' });
    const opts = await beginRes.json();
    if (!beginRes.ok) throw new Error(opts.error || 'Failed to begin registration');

    const pk = opts.publicKey;
    pk.challenge = b64urlToBuf(pk.challenge);
    pk.user.id = b64urlToBuf(pk.user.id);
    if (pk.excludeCredentials) {
      pk.excludeCredentials = pk.excludeCredentials.map((c) => ({ ...c, id: b64urlToBuf(c.id) }));
    }

    const cred = await navigator.credentials.create({ publicKey: pk });
    const payload = {
      id: cred.id,
      rawId: bufToB64url(cred.rawId),
      type: cred.type,
      response: {
        attestationObject: bufToB64url(cred.response.attestationObject),
        clientDataJSON: bufToB64url(cred.response.clientDataJSON),
        transports: cred.response.getTransports ? cred.response.getTransports() : [],
      },
    };

    const label = $('passkey-label').value.trim();
    const finishRes = await fetch('/api/passkeys/register/finish' + (label ? `?label=${encodeURIComponent(label)}` : ''), {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    const finishData = await finishRes.json();
    if (!finishRes.ok) throw new Error(finishData.error || 'Failed to bind passkey');

    out.className = 'status ok';
    out.textContent = 'Passkey bound to your verified identity.';
    $('passkey-label').value = '';
    await refreshMe();
  } catch (err) {
    out.className = 'status err';
    out.textContent = err.message;
  }
});

$('btn-passkey-login').addEventListener('click', async () => {
  const out = $('login-status');
  out.className = 'status';
  out.textContent = 'Requesting WebAuthn login challenge…';
  try {
    const beginRes = await fetch('/api/passkeys/login/begin', { method: 'POST' });
    const opts = await beginRes.json();
    if (!beginRes.ok) throw new Error(opts.error || 'Failed to begin login');

    const pk = opts.publicKey;
    pk.challenge = b64urlToBuf(pk.challenge);
    if (pk.allowCredentials) {
      pk.allowCredentials = pk.allowCredentials.map((c) => ({ ...c, id: b64urlToBuf(c.id) }));
    }

    const assertion = await navigator.credentials.get({ publicKey: pk });
    const payload = {
      id: assertion.id,
      rawId: bufToB64url(assertion.rawId),
      type: assertion.type,
      response: {
        authenticatorData: bufToB64url(assertion.response.authenticatorData),
        clientDataJSON: bufToB64url(assertion.response.clientDataJSON),
        signature: bufToB64url(assertion.response.signature),
        userHandle: assertion.response.userHandle ? bufToB64url(assertion.response.userHandle) : null,
      },
    };

    const finishRes = await fetch('/api/passkeys/login/finish', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    const finishData = await finishRes.json();
    if (!finishRes.ok) throw new Error(finishData.error || 'Passkey sign-in failed');

    out.className = 'status ok';
    out.textContent = 'Signed in with Passkey.';
    await refreshMe();
  } catch (err) {
    out.className = 'status err';
    out.textContent = err.message;
  }
});

$('btn-logout').addEventListener('click', async () => {
  await fetch('/api/logout', { method: 'POST' });
  await refreshMe();
});

loadPresets();
refreshMe();
