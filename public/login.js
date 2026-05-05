let filterOn = false;
let logCounter = 0;

const INJECTION_RE = [
  /'\s*OR\s+['"]?1['"]?\s*=\s*['"]?1/i,
  /'\s*OR\s+['"\w]/i,
  /--/,
  /;\s*(DROP|DELETE|INSERT|UPDATE|CREATE|ALTER)\s/i,
  /UNION\s+SELECT/i,
  /'\s*;/,
];

function hasInjection(v) { return INJECTION_RE.some(r => r.test(v)); }

function escHtml(s) {
  return String(s)
    .replace(/&/g,'&amp;')
    .replace(/</g,'&lt;')
    .replace(/>/g,'&gt;');
}

function updateSqlPreview() {
  const u = document.getElementById('username').value;
  const p = document.getElementById('password').value;
  const injU = hasInjection(u);
  const injP = hasInjection(p);

  const uHtml = injU
    ? `<span class="sql-inj">${escHtml(u)}</span>`
    : `<span class="sql-str">'<span id="sqlUser">${escHtml(u)}</span>'</span>`;
  const pHtml = injP
    ? `<span class="sql-inj">${escHtml(p)}</span>`
    : `<span class="sql-str">'<span id="sqlPass">${escHtml(p)}</span>'</span>`;

  document.getElementById('sqlDisplay').innerHTML =
    `<span class="sql-kw">SELECT</span> * <span class="sql-kw">FROM</span> users ` +
    `<span class="sql-kw">WHERE</span> username = ${uHtml} ` +
    `<span class="sql-kw">AND</span> password = ${pHtml}`;
}

function setPayload(user, pass) {
  document.getElementById('username').value = user;
  document.getElementById('password').value = pass;
  updateSqlPreview();
}

function setResult(type, msg) {
  const el = document.getElementById('result');
  el.className = `result ${type}`;
  el.textContent = msg;
}

function renderLogs(logs) {
  const list = document.getElementById('logList');
  list.innerHTML = '';
  logs.forEach(l => {
    const div = document.createElement('div');
    const cls = { normal:'log-normal', attack:'log-attack', blocked:'log-blocked', system:'log-system' }[l.type] || 'log-normal';
    div.className = `log-entry ${cls}`;
    div.innerHTML = `<div class="log-lbl">#${l.id} ${l.ts} — ${escHtml(l.label)}</div><div class="log-msg">${escHtml(l.msg)}</div>`;
    list.appendChild(div);
  });
  list.scrollTop = list.scrollHeight;
}

function renderUnionDump(rows) {
  const area = document.getElementById('unionDumpArea');
  if (!rows || !rows.length) { area.style.display = 'none'; return; }
  area.style.display = '';
  area.innerHTML = `
    <div class="dump-table-wrap">
      <div class="hint-header">&#x26A0; UNION dump — full credential exfiltration (${rows.length} rows)</div>
      <table>
        <thead><tr><th>id</th><th>username</th><th>password</th><th>role</th><th>email</th><th>dept</th></tr></thead>
        <tbody>
          ${rows.map(r => `<tr>
            <td>${escHtml(r.id)}</td>
            <td>${escHtml(r.username)}</td>
            <td>${escHtml(r.password)}</td>
            <td>${escHtml(r.role)}</td>
            <td>${escHtml(r.email)}</td>
            <td>${escHtml(r.dept)}</td>
          </tr>`).join('')}
        </tbody>
      </table>
    </div>`;
}

function toBase64(value) {
  return btoa(unescape(encodeURIComponent(value)));
}

async function doLogin() {
  const username = document.getElementById('username').value;
  const password = document.getElementById('password').value;

  document.getElementById('unionDumpArea').style.display = 'none';

  const res = await fetch('/api/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      usernameB64: toBase64(username),
      passwordB64: toBase64(password)
    })
  });
  const data = await res.json();

  renderLogs(data.logs || []);

  if (data.blocked) {
    setResult('blocked', `\u26A0 Blocked by TDS Proxy\nThreat: ${data.threat}`);
    return;
  }

  if (data.dropped) {
    setResult('fail', '\uD83D\uDCA5 DROP TABLE executed!\nTable "users" has been destroyed in data/securecorp.db.');
    return;
  }

  if (data.unionDump) {
    setResult('attack', `\uD83D\uDD13 UNION dump successful!\n${data.dumpedRows.length} rows exfiltrated \u2014 see panel below.`);
    renderUnionDump(data.dumpedRows);
    return;
  }

  if (data.dbError) {
    setResult('fail', `\uD83D\uDEAB DB Error: ${data.dbError}`);
    return;
  }

  if (data.ok && data.user) {
    // Store user for dashboard
    sessionStorage.setItem('user', JSON.stringify(data.user));

    const isInjected = hasInjection(username) || hasInjection(password);
    sessionStorage.setItem('injected', String(isInjected));
    if (isInjected) {
      setResult('attack', `\u2705 Auth bypassed via SQL Injection!\nLogged in as: ${data.user.fullname} (${data.user.role})\nRedirecting to dashboard...`);
    } else {
      setResult('success', `\u2705 Welcome, ${data.user.fullname}\nRole: ${data.user.role} | Redirecting...`);
    }
    setTimeout(() => { window.location.href = '/dashboard.html'; }, 1400);
    return;
  }

  if (data.invalid) {
    setResult('fail', '\u274C Invalid username or password.\nPlease check your credentials and try again.');
    return;
  }

  setResult('fail', `\u274C Login failed.`);
}

// Filter toggle
document.getElementById('filterToggle').addEventListener('change', async function () {
  const enabled = this.checked;
  await fetch('/api/filter', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ enabled })
  });
  filterOn = enabled;
  document.getElementById('statusPill').textContent = enabled ? 'ON' : 'OFF';
  document.getElementById('statusPill').className = 'status-pill ' + (enabled ? 'pill-on' : 'pill-off');
  document.getElementById('filterStatusText').textContent = `filter: ${enabled ? 'ON — injections blocked' : 'OFF'}`;
  document.getElementById('filterStatusText').style.color = enabled ? '#3FB950' : '#6E7681';

  // Refresh logs
  const r = await fetch('/api/logs');
  const logs = await r.json();
  renderLogs(logs.slice(-8));
});

// Live SQL preview
['username', 'password'].forEach(id =>
  document.getElementById(id).addEventListener('input', updateSqlPreview)
);

// Enter key on password
document.getElementById('password').addEventListener('keydown', e => {
  if (e.key === 'Enter') doLogin();
});

// Init
updateSqlPreview();
