const express = require('express');
const cors = require('cors');
const http = require('http');
const { Server } = require('socket.io');
const { Pool } = require('pg');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');

const app = express();
const server = http.createServer(app);

app.use(cors());
app.use(express.json({ limit: '2mb' }));

const io = new Server(server, {
  cors: { origin: '*', methods: ['GET', 'POST', 'PATCH'] }
});

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: { rejectUnauthorized: false }
});

async function q(sql, params = []) {
  const result = await pool.query(sql, params);
  return result.rows;
}

function cleanEmployee(e) {
  if (!e) return e;
  const { password_hash, ...safe } = e;
  return safe;
}

// ---------- AUTH ----------
function auth(req, res, next) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : null;
  if (!token) return res.status(401).json({ error: 'login required' });
  try {
    req.user = jwt.verify(token, process.env.JWT_SECRET);
    next();
  } catch (e) {
    return res.status(401).json({ error: 'session expired, login again' });
  }
}

function onlyRoles(...roles) {
  return (req, res, next) => {
    if (!roles.includes(req.user.role)) {
      return res.status(403).json({ error: 'permission denied' });
    }
    next();
  };
}

// First time mathram: password illatha employee-ku password set cheyyam
app.post('/api/auth/setup-password', async (req, res) => {
  try {
    const { emp_code, password } = req.body;
    if (!emp_code || !password || password.length < 6) {
      return res.status(400).json({ error: 'emp_code and 6+ character password required' });
    }
    const rows = await q('select * from employees where emp_code=$1', [emp_code]);
    const emp = rows[0];
    if (!emp) return res.status(404).json({ error: 'employee not found' });
    if (emp.password_hash) {
      return res.status(400).json({ error: 'password already set' });
    }
    const hash = await bcrypt.hash(password, 10);
    await q('update employees set password_hash=$1 where id=$2', [hash, emp.id]);
    res.json({ ok: true, message: 'password set, now login' });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'setup failed' });
  }
});

app.post('/api/auth/login', async (req, res) => {
  try {
    const { emp_code, password } = req.body;
    if (!emp_code || !password) {
      return res.status(400).json({ error: 'emp_code and password required' });
    }
    const rows = await q('select * from employees where emp_code=$1', [emp_code]);
    const emp = rows[0];
    if (!emp || !emp.password_hash) {
      return res.status(401).json({ error: 'invalid EMP ID or password' });
    }
    if (emp.is_active === false || (emp.warnings || 0) >= 3) {
      return res.status(403).json({ error: 'ID suspended, contact SM' });
    }
    const ok = await bcrypt.compare(password, emp.password_hash);
    if (!ok) return res.status(401).json({ error: 'invalid EMP ID or password' });

    const token = jwt.sign(
      { id: emp.id, emp_code: emp.emp_code, name: emp.name, role: emp.role, store_id: emp.store_id },
      process.env.JWT_SECRET,
      { expiresIn: '12h' }
    );
    res.json({ ok: true, token, employee: cleanEmployee(emp) });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'login failed' });
  }
});

app.get('/api/auth/me', auth, async (req, res) => {
  const rows = await q('select * from employees where id=$1', [req.user.id]);
  if (!rows[0]) return res.status(404).json({ error: 'employee not found' });
  res.json(cleanEmployee(rows[0]));
});

// ---------- HEALTH ----------
app.get('/', (req, res) => res.json({ ok: true, app: 'BlinkDash Backend' }));

app.get('/health', async (req, res) => {
  try {
    await q('select 1');
    res.json({ ok: true, database: 'connected' });
  } catch (e) {
    console.error(e);
    res.status(500).json({ ok: false, database: 'error' });
  }
});

// ---------- EMPLOYEES ----------
app.get('/api/employees', async (req, res) => {
  try {
    const { store_id } = req.query;
    const rows = store_id
      ? await q('select * from employees where store_id=$1 order by name', [store_id])
      : await q('select * from employees order by name');
    res.json(rows.map(cleanEmployee));
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'employees load failed' });
  }
});

app.post('/api/employees', async (req, res) => {
  try {
    const { emp_code, name, phone, role, store_id, password } = req.body;
    if (!name || !role) return res.status(400).json({ error: 'name and role required' });
    const roles = ['SM', 'ASM', 'CAPTAIN', 'PICKER', 'RIDER'];
    const cleanRole = String(role).toUpperCase();
    if (!roles.includes(cleanRole)) return res.status(400).json({ error: 'invalid role' });
    const hash = password ? await bcrypt.hash(password, 10) : null;
    const r = await q(
      'insert into employees(emp_code,name,phone,role,store_id,password_hash) values($1,$2,$3,$4,$5,$6) returning *',
      [emp_code || null, name.trim(), phone || null, cleanRole, store_id || null, hash]
    );
    io.emit('employee:new', cleanEmployee(r[0]));
    res.status(201).json(cleanEmployee(r[0]));
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'employee save failed' });
  }
});

// ---------- ORDERS ----------
app.get('/api/orders', async (req, res) => {
  try {
    const { store_id } = req.query;
    const rows = store_id
      ? await q('select * from orders where store_id=$1 order by placed_at desc limit 100', [store_id])
      : await q('select * from orders order by placed_at desc limit 100');
    res.json(rows);
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'orders load failed' });
  }
});

app.post('/api/orders', async (req, res) => {
  try {
    const { order_code, store_id, total_amount } = req.body;
    if (!order_code) return res.status(400).json({ error: 'order_code required' });
    const r = await q(
      'insert into orders(order_code,store_id,total_amount) values($1,$2,$3) returning *',
      [order_code, store_id || null, total_amount || 0]
    );
    io.emit('order:new', r[0]);
    res.status(201).json(r[0]);
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'order save failed' });
  }
});

app.patch('/api/orders/:id/status', async (req, res) => {
  try {
    const status = String(req.body.status || '').toUpperCase();
    const allowed = ['PLACED','PICKING','PACKED','ASSIGNED','PICKED_UP','DELIVERED','CANCELLED'];
    if (!allowed.includes(status)) return res.status(400).json({ error: 'invalid status' });
    const r = await q('update orders set status=$1 where id=$2 returning *', [status, req.params.id]);
    if (!r[0]) return res.status(404).json({ error: 'order not found' });
    io.emit('order:updated', r[0]);
    res.json(r[0]);
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'status update failed' });
  }
});

// ---------- ATTENDANCE / QR SCAN ----------
app.post('/api/attendance/scan', async (req, res) => {
  try {
    const { employee_id, store_id } = req.body;
    if (!employee_id) return res.status(400).json({ error: 'employee_id required' });
    const r = await q(
      'insert into attendance(employee_id,store_id) values($1,$2) returning *',
      [employee_id, store_id || null]
    );
    io.emit('attendance:new', r[0]);
    res.status(201).json(r[0]);
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'attendance save failed' });
  }
});

// ---------- SOCKET ----------
io.on('connection', (socket) => {
  console.log('connected:', socket.id);
  socket.on('disconnect', () => console.log('disconnected:', socket.id));
});

app.use((req, res) => res.status(404).json({ error: 'route not found' }));

const PORT = process.env.PORT || 3000;
server.listen(PORT, () => console.log('BlinkDash backend running on port', PORT));
