const express = require('express');
const fs      = require('fs');
const path    = require('path');
const initSql = require('./node_modules/sql.js/dist/sql-asm.js');

const app = express();
const PORT = process.env.PORT || 3000;
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

let db, tableDropped = false, filterEnabled = false;
const logs = [];
const DATA_DIR = path.join(__dirname, 'data');
const DB_FILE = path.join(DATA_DIR, 'securecorp.db');

const SEED = `
  CREATE TABLE users (
    id       INTEGER PRIMARY KEY,
    username TEXT NOT NULL,
    password TEXT NOT NULL,
    role     TEXT NOT NULL,
    email    TEXT NOT NULL,
    fullname TEXT NOT NULL,
    dept     TEXT NOT NULL,
    joined   TEXT NOT NULL
  );
  INSERT INTO users VALUES (1,'admin',    'admin123', 'Administrator','admin@corp.io',  'System Admin','IT Security', '2022-01-15');
  INSERT INTO users VALUES (2,'john_doe', 'pass456',  'Employee',     'john@corp.io',   'John Doe',    'Engineering', '2022-08-03');
  INSERT INTO users VALUES (3,'jane_smith','mypass789','Manager',     'jane@corp.io',   'Jane Smith',  'Operations',  '2023-01-22');
  INSERT INTO users VALUES (4,'bob_jones','bobpass!', 'Employee',     'bob@corp.io',    'Bob Jones',   'Marketing',   '2023-05-17');
`;

const SIGNATURES = [
  { re: /'\s*OR\s+['"]?1['"]?\s*=\s*['"]?1/i, label: 'Tautology (OR 1=1)'      },
  { re: /'\s*OR\s+['"\w]/i,                    label: 'OR-based bypass'          },
  { re: /--/,                                  label: 'Comment injection (--)' },
  { re: /;\s*(DROP|DELETE|INSERT|UPDATE|CREATE|ALTER)\s/i, label: 'Stacked query / DDL' },
  { re: /UNION\s+SELECT/i,                     label: 'UNION-based data dump'    },
  { re: /'\s*;/,                               label: 'Statement terminator'     },
];

function detect(val) {
  for (const s of SIGNATURES) if (s.re.test(val)) return s.label;
  return null;
}

function addLog(type, label, msg) {
  logs.push({ id: logs.length + 1, type, label, msg, ts: new Date().toLocaleTimeString('en-GB') });
}

function rowsFromResult(result) {
  if (!result || !result.length) return [];
  const { columns, values } = result[0];
  return values.map(row => {
    const obj = {};
    columns.forEach((col, i) => { obj[col] = row[i]; });
    return obj;
  });
}

function decodeBase64Field(value) {
  return Buffer.from(String(value || ''), 'base64').toString('utf8');
}

function saveDb() {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  fs.writeFileSync(DB_FILE, Buffer.from(db.export()));
}

function usersTableExists() {
  const rows = rowsFromResult(db.exec(
    "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'users'"
  ));
  return rows.length > 0;
}

function resetDatabase(SQL) {
  db = new SQL.Database();
  db.run(SEED);
  tableDropped = false;
  saveDb();
}

app.post('/api/login', (req, res) => {
  const username = req.body.usernameB64
    ? decodeBase64Field(req.body.usernameB64)
    : (req.body.username || '');
  const password = req.body.passwordB64
    ? decodeBase64Field(req.body.passwordB64)
    : (req.body.password || '');
  const query = `SELECT * FROM users WHERE username = '${username}' AND password = '${password}'`;
  const threat = detect(username) || detect(password);

  if (filterEnabled && threat) {
    addLog('blocked', 'PROXY — BLOCKED', `[${threat}] Query dropped before reaching DB.\n-> ${query}`);
    return res.json({ ok: false, blocked: true, threat, query, logs: logs.slice(-8) });
  }

  addLog(threat ? 'attack' : 'normal',
    threat ? `ATTACK — ${threat}` : 'QUERY — forwarded to DB', query);

  const combined = username + ' ' + password;

  if (/DROP\s+TABLE/i.test(combined)) {
    try { db.run('DROP TABLE IF EXISTS users'); } catch (_) {}
    tableDropped = true;
    saveDb();
    addLog('attack', 'DB — DDL executed', 'DROP TABLE users — table destroyed. 4 rows lost. Use /api/reset-db to reseed.');
    return res.json({ ok: false, dropped: true, query, logs: logs.slice(-8) });
  }

  if (tableDropped) {
    addLog('attack', 'DB — error', 'Table "users" does not exist.');
    return res.json({ ok: false, dbError: 'Table "users" does not exist.', query, logs: logs.slice(-8) });
  }

  if (/UNION\s+SELECT/i.test(combined)) {
    const all = rowsFromResult(db.exec('SELECT * FROM users'));
    addLog('attack', 'DB — UNION dump', `${all.length} rows exfiltrated via UNION SELECT.`);
    return res.json({ ok: false, unionDump: true, dumpedRows: all, query, logs: logs.slice(-8) });
  }

  let rows;
  try {
    rows = rowsFromResult(db.exec(query));
  } catch (e) {
    addLog('attack', 'DB — error', e.message);
    return res.json({ ok: false, dbError: e.message, query, logs: logs.slice(-8) });
  }

  if (rows.length > 0) {
    const user = rows[0];
    addLog('normal', 'DB — match found', `id=${user.id} | ${user.username} | ${user.role} — session granted`);
    return res.json({ ok: true, user, query, logs: logs.slice(-8) });
  }

  addLog('normal', 'DB — no match', '0 rows returned. Login denied.');
  return res.json({ ok: false, invalid: true, query, logs: logs.slice(-8) });
});

app.get('/api/filter',  (req, res) => res.json({ enabled: filterEnabled }));
app.post('/api/filter', (req, res) => {
  filterEnabled = req.body.enabled;
  addLog('system', `PROXY — filter ${filterEnabled ? 'ENABLED' : 'DISABLED'}`,
    filterEnabled
      ? 'Signature filter active. Injections intercepted before reaching the database.'
      : 'Filter disabled. All queries pass through unmodified.');
  res.json({ enabled: filterEnabled });
});

app.get('/api/logs', (req, res) => res.json(logs));

initSql().then(SQL => {
  fs.mkdirSync(DATA_DIR, { recursive: true });

  if (fs.existsSync(DB_FILE)) {
    db = new SQL.Database(fs.readFileSync(DB_FILE));
    tableDropped = !usersTableExists();
    addLog(
      'system',
      'SERVER — started',
      `Express + SQLite file ready: ${DB_FILE}. Users table: ${tableDropped ? 'missing' : 'available'}. Filter: OFF.`
    );
  } else {
    resetDatabase(SQL);
    addLog('system', 'SERVER — started', `Express + SQLite file created: ${DB_FILE}. 4 users seeded. Filter: OFF.`);
  }

  app.post('/api/reset-db', (_req, res) => {
    resetDatabase(SQL);
    addLog('system', 'DB — reset', `Database reseeded from demo data: ${DB_FILE}`);
    res.json({ ok: true, dbFile: DB_FILE, logs: logs.slice(-8) });
  });

  app.listen(PORT, () => console.log(`\n  SQL Injection Demo  ->  http://localhost:${PORT}\n`));
});
