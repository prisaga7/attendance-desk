const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const os = require('os');

const ROOT = __dirname;
const DATA_DIR = process.env.DATA_DIR ? path.resolve(process.env.DATA_DIR) : path.join(ROOT, 'data');
const DATA_FILE = path.join(DATA_DIR, 'attendance-data.json');
const PUBLIC_DIR = path.join(ROOT, 'public');
const HOST = process.env.HOST || '0.0.0.0';
const PORT = Number(process.env.PORT || 8080);
const DEFAULT_ADMIN_PASSWORD = process.env.DEFAULT_ADMIN_PASSWORD || process.env.ADMIN_PASSWORD || 'admin123';
const HASH_ITERATIONS = 120000;
const SESSION_HOURS = 12;
const sessions = new Map();

function id(prefix) {
  return prefix + '_' + Date.now().toString(36) + '_' + crypto.randomBytes(4).toString('hex');
}

function nowIso() { return new Date().toISOString(); }
function todayIso() {
  const now = new Date();
  return new Date(now.getTime() - now.getTimezoneOffset() * 60000).toISOString().slice(0, 10);
}
function nowTime() {
  const now = new Date();
  return String(now.getHours()).padStart(2, '0') + ':' + String(now.getMinutes()).padStart(2, '0');
}

function passwordHash(password, salt) {
  return crypto.pbkdf2Sync(String(password), salt, HASH_ITERATIONS, 32, 'sha256').toString('hex');
}
function setPassword(target, password) {
  target.passwordSalt = crypto.randomBytes(16).toString('hex');
  target.passwordHash = passwordHash(password, target.passwordSalt);
}
function verifyPassword(password, target) {
  if (!target || !target.passwordSalt || !target.passwordHash) return false;
  const hash = passwordHash(password, target.passwordSalt);
  const a = Buffer.from(hash, 'hex');
  const b = Buffer.from(target.passwordHash, 'hex');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

function employeePublic(employee) {
  return { id: employee.id, name: employee.name, role: employee.role || '', active: employee.active !== false, createdAt: employee.createdAt || nowIso() };
}

function normalize(data) {
  data = data && typeof data === 'object' ? data : {};
  data.settings = data.settings && typeof data.settings === 'object' ? data.settings : {};
  if (!data.settings.passwordHash || !data.settings.passwordSalt) setPassword(data.settings, data.settings.adminPassword || DEFAULT_ADMIN_PASSWORD);
  delete data.settings.adminPassword;
  data.employees = Array.isArray(data.employees) ? data.employees : [];
  data.records = Array.isArray(data.records) ? data.records : [];
  data.employees = data.employees.map(function(employee, index) {
    const clean = {
      id: String(employee.id || id('emp')),
      name: String(employee.name || ('Employee ' + (index + 1))).trim() || ('Employee ' + (index + 1)),
      role: String(employee.role || '').trim(),
      active: employee.active !== false,
      createdAt: employee.createdAt || nowIso(),
      passwordSalt: employee.passwordSalt,
      passwordHash: employee.passwordHash
    };
    if (!clean.passwordHash || !clean.passwordSalt) setPassword(clean, employee.password || ('emp' + (index + 1)));
    return clean;
  });
  data.records = data.records.map(function(record) {
    return {
      id: String(record.id || id('rec')),
      employeeId: String(record.employeeId || ''),
      date: String(record.date || todayIso()).slice(0, 10),
      inTime: String(record.inTime || ''),
      outTime: String(record.outTime || ''),
      note: String(record.note || ''),
      createdAt: record.createdAt || nowIso(),
      updatedAt: record.updatedAt || nowIso()
    };
  }).filter(function(record) { return record.employeeId && record.inTime; });
  return data;
}

function defaultData() {
  const data = { settings: { adminPassword: DEFAULT_ADMIN_PASSWORD }, employees: [], records: [] };
  for (let i = 0; i < 10; i += 1) {
    data.employees.push({ id: 'emp_' + (i + 1), name: 'Employee ' + (i + 1), role: i === 0 ? 'Manager' : 'Team Member', active: true, password: 'emp' + (i + 1), createdAt: nowIso() });
  }
  return normalize(data);
}

function loadData() {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  if (!fs.existsSync(DATA_FILE)) {
    const fresh = defaultData();
    saveData(fresh);
    return fresh;
  }
  try { return normalize(JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'))); }
  catch (error) {
    fs.copyFileSync(DATA_FILE, DATA_FILE + '.broken-' + Date.now());
    const fresh = defaultData();
    saveData(fresh);
    return fresh;
  }
}
function saveData(data) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  fs.writeFileSync(DATA_FILE, JSON.stringify(normalize(data), null, 2));
}
let db = loadData();

function createSession(role, employeeId) {
  const token = crypto.randomBytes(32).toString('hex');
  sessions.set(token, { role: role, employeeId: employeeId || '', expiresAt: Date.now() + SESSION_HOURS * 60 * 60 * 1000 });
  return token;
}
function sessionFrom(req) {
  const auth = req.headers.authorization || '';
  const token = auth.startsWith('Bearer ') ? auth.slice(7) : '';
  const session = token ? sessions.get(token) : null;
  if (!session) return null;
  if (session.expiresAt < Date.now()) { sessions.delete(token); return null; }
  return session;
}
function employeeById(employeeId) { return db.employees.find(function(employee) { return employee.id === employeeId; }); }
function todayRecord(employeeId) { return db.records.find(function(record) { return record.employeeId === employeeId && record.date === todayIso(); }); }
function isAdmin(session) { return session && session.role === 'admin'; }

function stateFor(session) {
  if (session.role === 'admin') {
    return { role: 'admin', today: todayIso(), employees: db.employees.map(employeePublic), records: db.records.slice().sort(function(a, b) { return (b.date + ' ' + b.inTime).localeCompare(a.date + ' ' + a.inTime); }) };
  }
  const employee = employeeById(session.employeeId);
  return { role: 'employee', today: todayIso(), employee: employee ? employeePublic(employee) : null, todayRecord: employee ? (todayRecord(employee.id) || null) : null };
}

function sendJson(res, status, body) {
  res.writeHead(status, securityHeaders({ 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' }));
  res.end(JSON.stringify(body));
}
function sendError(res, status, message) { sendJson(res, status, { error: message }); }
function securityHeaders(extra) {
  return Object.assign({
    'x-content-type-options': 'nosniff',
    'x-frame-options': 'DENY',
    'referrer-policy': 'same-origin'
  }, extra || {});
}
function readJson(req) {
  return new Promise(function(resolve, reject) {
    let body = '';
    req.on('data', function(chunk) { body += chunk; if (body.length > 5 * 1024 * 1024) reject(new Error('Request is too large')); });
    req.on('end', function() { if (!body) return resolve({}); try { resolve(JSON.parse(body)); } catch (error) { reject(new Error('Invalid JSON')); } });
    req.on('error', reject);
  });
}
function requireAdmin(res, session) { if (isAdmin(session)) return true; sendError(res, 403, 'Admin access required'); return false; }

function durationText(inTime, outTime) {
  if (!inTime || !outTime) return '';
  const start = inTime.split(':').map(Number);
  const end = outTime.split(':').map(Number);
  let mins = (end[0] * 60 + end[1]) - (start[0] * 60 + start[1]);
  if (mins < 0) mins += 1440;
  return Math.floor(mins / 60) + 'h ' + String(mins % 60).padStart(2, '0') + 'm';
}
function csvEscape(value) {
  const text = String(value == null ? '' : value);
  return /[",\n\r]/.test(text) ? '"' + text.replace(/"/g, '""') + '"' : text;
}
function csvRecords() {
  const lines = [['Date', 'Employee', 'Role', 'Punch In', 'Punch Out', 'Hours', 'Status', 'Note'].join(',')];
  db.records.forEach(function(record) {
    const employee = employeeById(record.employeeId);
    const status = record.outTime ? 'Completed' : (record.date === todayIso() ? 'On duty' : 'Missing out');
    lines.push([record.date, employee ? employee.name : 'Deleted employee', employee ? employee.role : '', record.inTime, record.outTime, durationText(record.inTime, record.outTime), status, record.note].map(csvEscape).join(','));
  });
  return lines.join('\n');
}

async function handleApi(req, res, url) {
  if (req.method === 'GET' && url.pathname === '/api/bootstrap') {
    sendJson(res, 200, { today: todayIso(), employees: db.employees.filter(function(employee) { return employee.active !== false; }).map(employeePublic) });
    return;
  }
  if (req.method === 'POST' && url.pathname === '/api/login') {
    const body = await readJson(req);
    if (body.role === 'admin') {
      if (!verifyPassword(body.password || '', db.settings)) return sendError(res, 401, 'Wrong admin password');
      const token = createSession('admin');
      sendJson(res, 200, { token: token, state: stateFor({ role: 'admin' }) });
      return;
    }
    if (body.role === 'employee') {
      const employee = employeeById(String(body.employeeId || ''));
      if (!employee || employee.active === false) return sendError(res, 401, 'Employee is not active');
      if (!verifyPassword(body.password || '', employee)) return sendError(res, 401, 'Wrong employee password');
      const token = createSession('employee', employee.id);
      sendJson(res, 200, { token: token, state: stateFor({ role: 'employee', employeeId: employee.id }) });
      return;
    }
    return sendError(res, 400, 'Unknown login type');
  }

  const session = sessionFrom(req);
  if (!session) return sendError(res, 401, 'Please login again');

  if (req.method === 'POST' && url.pathname === '/api/logout') { sendJson(res, 200, { ok: true }); return; }
  if (req.method === 'GET' && url.pathname === '/api/state') { sendJson(res, 200, stateFor(session)); return; }

  if (req.method === 'POST' && url.pathname === '/api/punch-in') {
    const body = await readJson(req);
    const employeeId = isAdmin(session) ? String(body.employeeId || '') : session.employeeId;
    const employee = employeeById(employeeId);
    if (!employee || employee.active === false) return sendError(res, 400, 'Employee is not active');
    if (todayRecord(employeeId)) return sendError(res, 400, 'This employee already has a record today');
    db.records.push({ id: id('rec'), employeeId: employeeId, date: todayIso(), inTime: nowTime(), outTime: '', note: isAdmin(session) ? String(body.note || '') : '', createdAt: nowIso(), updatedAt: nowIso() });
    saveData(db); sendJson(res, 200, { state: stateFor(session) }); return;
  }
  if (req.method === 'POST' && url.pathname === '/api/punch-out') {
    const body = await readJson(req);
    const employeeId = isAdmin(session) ? String(body.employeeId || '') : session.employeeId;
    const record = todayRecord(employeeId);
    if (!record || record.outTime) return sendError(res, 400, 'No open punch for this employee');
    record.outTime = nowTime();
    if (isAdmin(session) && body.note) record.note = record.note ? record.note + '; ' + body.note : String(body.note);
    record.updatedAt = nowIso();
    saveData(db); sendJson(res, 200, { state: stateFor(session) }); return;
  }

  if (req.method === 'POST' && url.pathname === '/api/admin/employees') {
    if (!requireAdmin(res, session)) return;
    const body = await readJson(req);
    const name = String(body.name || '').trim();
    if (!name) return sendError(res, 400, 'Employee name is required');
    let employee = body.id ? employeeById(String(body.id)) : null;
    if (!employee) { employee = { id: id('emp'), createdAt: nowIso(), active: true, role: '' }; setPassword(employee, String(body.password || 'employee123')); db.employees.push(employee); }
    employee.name = name;
    employee.role = String(body.role || '').trim();
    employee.active = body.active !== false;
    if (String(body.password || '').trim()) setPassword(employee, String(body.password).trim());
    saveData(db); sendJson(res, 200, { state: stateFor(session) }); return;
  }
  if (req.method === 'DELETE' && url.pathname.indexOf('/api/admin/employees/') === 0) {
    if (!requireAdmin(res, session)) return;
    const employeeId = decodeURIComponent(url.pathname.split('/').pop());
    const employee = employeeById(employeeId);
    if (!employee) return sendError(res, 404, 'Employee not found');
    if (db.records.some(function(record) { return record.employeeId === employeeId; })) employee.active = false;
    else db.employees = db.employees.filter(function(item) { return item.id !== employeeId; });
    saveData(db); sendJson(res, 200, { state: stateFor(session) }); return;
  }
  if (req.method === 'POST' && url.pathname === '/api/admin/records') {
    if (!requireAdmin(res, session)) return;
    const body = await readJson(req);
    const employee = employeeById(String(body.employeeId || ''));
    if (!employee) return sendError(res, 400, 'Employee is required');
    if (!body.date || !body.inTime) return sendError(res, 400, 'Date and punch in time are required');
    let record = body.id ? db.records.find(function(item) { return item.id === body.id; }) : null;
    if (!record) { record = { id: id('rec'), createdAt: nowIso() }; db.records.push(record); }
    record.employeeId = employee.id; record.date = String(body.date).slice(0, 10); record.inTime = String(body.inTime); record.outTime = String(body.outTime || ''); record.note = String(body.note || ''); record.updatedAt = nowIso();
    saveData(db); sendJson(res, 200, { state: stateFor(session) }); return;
  }
  if (req.method === 'DELETE' && url.pathname.indexOf('/api/admin/records/') === 0) {
    if (!requireAdmin(res, session)) return;
    const recordId = decodeURIComponent(url.pathname.split('/').pop());
    db.records = db.records.filter(function(record) { return record.id !== recordId; });
    saveData(db); sendJson(res, 200, { state: stateFor(session) }); return;
  }
  if (req.method === 'POST' && url.pathname === '/api/admin/password') {
    if (!requireAdmin(res, session)) return;
    const body = await readJson(req);
    if (String(body.password || '').length < 4) return sendError(res, 400, 'Use at least 4 characters');
    setPassword(db.settings, String(body.password)); saveData(db); sendJson(res, 200, { ok: true }); return;
  }
  if (req.method === 'GET' && url.pathname === '/api/admin/export.csv') {
    if (!requireAdmin(res, session)) return;
    res.writeHead(200, securityHeaders({ 'content-type': 'text/csv; charset=utf-8', 'content-disposition': 'attachment; filename="attendance-records.csv"', 'cache-control': 'no-store' }));
    res.end(csvRecords()); return;
  }
  if (req.method === 'GET' && url.pathname === '/api/admin/backup') {
    if (!requireAdmin(res, session)) return;
    sendJson(res, 200, { version: 2, exportedAt: nowIso(), employees: db.employees, records: db.records, settings: db.settings }); return;
  }
  if (req.method === 'POST' && url.pathname === '/api/admin/restore') {
    if (!requireAdmin(res, session)) return;
    db = normalize(await readJson(req)); saveData(db); sendJson(res, 200, { state: stateFor(session) }); return;
  }
  sendError(res, 404, 'Not found');
}

function serveStatic(req, res, url) {
  let routePath = decodeURIComponent(url.pathname);
  if (routePath === '/') routePath = '/index.html';
  const target = path.resolve(PUBLIC_DIR, '.' + routePath);
  if (!target.startsWith(path.resolve(PUBLIC_DIR))) { res.writeHead(403); res.end('Forbidden'); return; }
  fs.readFile(target, function(error, content) {
    if (error) { res.writeHead(404); res.end('Not found'); return; }
    const ext = path.extname(target).toLowerCase();
    const mime = ext === '.html' ? 'text/html; charset=utf-8' : ext === '.js' ? 'application/javascript; charset=utf-8' : ext === '.css' ? 'text/css; charset=utf-8' : 'application/octet-stream';
    res.writeHead(200, securityHeaders({ 'content-type': mime, 'cache-control': 'no-store' }));
    res.end(content);
  });
}

function networkAddresses() {
  return Object.values(os.networkInterfaces()).flat().filter(function(item) { return item && item.family === 'IPv4' && !item.internal; }).map(function(item) { return item.address; });
}

const server = http.createServer(function(req, res) {
  const url = new URL(req.url, 'http://' + (req.headers.host || 'localhost'));
  if (url.pathname.indexOf('/api/') === 0) handleApi(req, res, url).catch(function(error) { console.error(error); sendError(res, 500, error.message || 'Server error'); });
  else serveStatic(req, res, url);
});
server.listen(PORT, HOST, function() {
  console.log('Attendance Desk is running at http://localhost:' + PORT);
  networkAddresses().forEach(function(address) { console.log('Network address: http://' + address + ':' + PORT); });
  console.log('Data file: ' + DATA_FILE);
  if (DEFAULT_ADMIN_PASSWORD === 'admin123') {
    console.log('Important: change the admin password after first login before using this publicly.');
  }
});
