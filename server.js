const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const express = require('express');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const multer = require('multer');
const { openDatabase, initDatabase, run, get, all } = require('./db/init');

const PORT = process.env.PORT || 3000;
const UPLOAD_DIR = path.join(__dirname, 'uploads');
fs.mkdirSync(UPLOAD_DIR, { recursive: true });

// In-memory session store for prototype simplicity
const sessions = new Map();

const app = express();
app.use(cors());
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// Prescription file upload config (JPG, PNG, PDF <= 5MB)
const storage = multer.diskStorage({
  destination: (_req, _file, cb) => cb(null, UPLOAD_DIR),
  filename: (_req, file, cb) => {
    const ext = path.extname(file.originalname).toLowerCase();
    const safeName = `rx-${Date.now()}-${crypto.randomBytes(4).toString('hex')}${ext}`;
    cb(null, safeName);
  }
});

const upload = multer({
  storage,
  limits: { fileSize: 5 * 1024 * 1024 },
  fileFilter: (_req, file, cb) => {
    const allowed = ['image/jpeg', 'image/png', 'application/pdf'];
    if (!allowed.includes(file.mimetype)) {
      return cb(new Error('Only JPG, PNG, and PDF files (<= 5 MB) are allowed.'));
    }
    cb(null, true);
  }
});

function round2(num) {
  return Math.round((Number(num) + Number.EPSILON) * 100) / 100;
}

function todayISO() {
  return new Date().toISOString().slice(0, 10);
}

function requireAuth(roles = []) {
  return (req, res, next) => {
    const header = req.headers.authorization || '';
    const token = header.startsWith('Bearer ') ? header.slice(7) : req.query.token;
    if (!token || !sessions.has(token)) {
      return res.status(401).json({ error: 'Authentication required.' });
    }
    const user = sessions.get(token);
    if (roles.length > 0 && !roles.includes(user.role)) {
      return res.status(403).json({ error: 'Access denied for your role.' });
    }
    req.user = user;
    req.token = token;
    next();
  };
}

let db;

// Auth Routes
app.post('/api/auth/register', async (req, res) => {
  try {
    const { name, email, phone, password, address } = req.body || {};
    if (!name || !email || !phone || !password || !address) {
      return res.status(400).json({ error: 'All fields (name, email, phone, password, address) are required.' });
    }
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      return res.status(400).json({ error: 'Invalid email format.' });
    }
    if (!/^\d{10}$/.test(String(phone).trim())) {
      return res.status(400).json({ error: 'Phone number must be 10 digits.' });
    }
    if (String(password).length < 6) {
      return res.status(400).json({ error: 'Password must be at least 6 characters.' });
    }

    const existing = await get(
      db,
      'SELECT id FROM users WHERE LOWER(email) = LOWER(?) OR phone = ?',
      [email.trim(), String(phone).trim()]
    );
    if (existing) {
      return res.status(409).json({ error: 'An account with this email or phone already exists.' });
    }

    const passwordHash = await bcrypt.hash(password, 10);
    const result = await run(
      db,
      'INSERT INTO users (name, email, phone, password_hash, address, role) VALUES (?, ?, ?, ?, ?, ?)',
      [name.trim(), email.trim().toLowerCase(), String(phone).trim(), passwordHash, address.trim(), 'customer']
    );

    const user = await get(
      db,
      'SELECT id, name, email, phone, address, role, created_at FROM users WHERE id = ?',
      [result.lastID]
    );
    const token = crypto.randomBytes(24).toString('hex');
    sessions.set(token, user);
    res.status(201).json({ message: 'Registration successful.', token, user });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body || {};
    if (!email || !password) {
      return res.status(400).json({ error: 'Email and password are required.' });
    }
    const row = await get(db, 'SELECT * FROM users WHERE LOWER(email) = LOWER(?)', [email.trim()]);
    if (!row) {
      return res.status(401).json({ error: 'Invalid email or password.' });
    }
    const ok = await bcrypt.compare(password, row.password_hash);
    if (!ok) {
      return res.status(401).json({ error: 'Invalid email or password.' });
    }

    const user = {
      id: row.id,
      name: row.name,
      email: row.email,
      phone: row.phone,
      address: row.address,
      role: row.role
    };
    const token = crypto.randomBytes(24).toString('hex');
    sessions.set(token, user);
    res.json({ message: 'Login successful.', token, user });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/auth/logout', requireAuth(), (req, res) => {
  sessions.delete(req.token);
  res.json({ message: 'Logged out.' });
});

// Medicine Catalog & Management
app.get('/api/medicines', async (req, res) => {
  try {
    const q = (req.query.q || '').trim().toLowerCase();
    const category = (req.query.category || '').trim();
    const today = todayISO();

    const rows = await all(
      db,
      `SELECT m.*,
        COALESCE((
          SELECT SUM(b.quantity) FROM medicine_batches b
          WHERE b.medicine_id = m.id AND b.quantity > 0 AND b.expiry_date >= ?
        ), 0) AS available_quantity,
        (
          SELECT MIN(b.expiry_date) FROM medicine_batches b
          WHERE b.medicine_id = m.id AND b.quantity > 0 AND b.expiry_date >= ?
        ) AS earliest_expiry
      FROM medicines m
      ORDER BY m.name ASC`,
      [today, today]
    );

    const batches = await all(
      db,
      'SELECT * FROM medicine_batches WHERE quantity > 0 ORDER BY expiry_date ASC'
    );
    const batchMap = new Map();
    for (const b of batches) {
      if (!batchMap.has(b.medicine_id)) batchMap.set(b.medicine_id, []);
      batchMap.get(b.medicine_id).push(b);
    }

    const filtered = rows
      .filter((m) => {
        const matchesQ =
          !q ||
          m.name.toLowerCase().includes(q) ||
          m.salt_composition.toLowerCase().includes(q) ||
          m.category.toLowerCase().includes(q) ||
          m.code.toLowerCase().includes(q);
        const matchesCat = !category || category === 'All' || m.category === category;
        return matchesQ && matchesCat;
      })
      .map((m) => ({
        ...m,
        rx_required: Boolean(m.rx_required),
        batches: batchMap.get(m.id) || []
      }));

    res.json({ medicines: filtered });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/medicines', requireAuth(['admin']), async (req, res) => {
  try {
    const {
      code,
      name,
      salt_composition,
      category,
      manufacturer,
      price,
      rx_required,
      schedule_type,
      description,
      batch_number,
      quantity,
      expiry_date
    } = req.body || {};

    if (!name || !salt_composition || !category || !manufacturer || price === undefined || !expiry_date || quantity === undefined) {
      return res.status(400).json({ error: 'Missing required medicine or batch fields.' });
    }
    if (Number(price) < 0) {
      return res.status(400).json({ error: 'Medicine price cannot be negative.' });
    }
    if (Number(quantity) < 0) {
      return res.status(400).json({ error: 'Quantity cannot be negative.' });
    }
    if (expiry_date <= todayISO()) {
      return res.status(400).json({ error: 'Expiry date must be in the future.' });
    }

    const medCode = (code || `MED-${Math.floor(100 + Math.random() * 900)}`).trim().toUpperCase();
    const result = await run(
      db,
      `INSERT INTO medicines (code, name, salt_composition, category, manufacturer, price, rx_required, schedule_type, description)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        medCode,
        name.trim(),
        salt_composition.trim(),
        category.trim(),
        manufacturer.trim(),
        round2(price),
        rx_required ? 1 : 0,
        rx_required ? (schedule_type || 'Schedule H') : 'OTC',
        (description || '').trim()
      ]
    );

    await run(
      db,
      'INSERT INTO medicine_batches (medicine_id, batch_number, quantity, expiry_date) VALUES (?, ?, ?, ?)',
      [result.lastID, (batch_number || `B-${Date.now().toString().slice(-4)}`).trim(), Number(quantity), expiry_date]
    );

    res.status(201).json({ message: 'Medicine added successfully.', id: result.lastID });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.put('/api/medicines/:id', requireAuth(['admin']), async (req, res) => {
  try {
    const id = Number(req.params.id);
    const { price, name, category, manufacturer, rx_required, schedule_type, add_batch_number, add_quantity, add_expiry_date } = req.body || {};

    if (price !== undefined && Number(price) < 0) {
      return res.status(400).json({ error: 'Medicine price cannot be negative.' });
    }

    const existing = await get(db, 'SELECT * FROM medicines WHERE id = ?', [id]);
    if (!existing) {
      return res.status(404).json({ error: 'Medicine not found.' });
    }

    await run(
      db,
      `UPDATE medicines
       SET name = ?, category = ?, manufacturer = ?, price = ?, rx_required = ?, schedule_type = ?
       WHERE id = ?`,
      [
        name ? name.trim() : existing.name,
        category ? category.trim() : existing.category,
        manufacturer ? manufacturer.trim() : existing.manufacturer,
        price !== undefined ? round2(price) : existing.price,
        rx_required !== undefined ? (rx_required ? 1 : 0) : existing.rx_required,
        schedule_type || existing.schedule_type,
        id
      ]
    );

    if (add_quantity && Number(add_quantity) > 0) {
      if (!add_expiry_date || add_expiry_date <= todayISO()) {
        return res.status(400).json({ error: 'New batch expiry date must be in the future.' });
      }
      await run(
        db,
        'INSERT INTO medicine_batches (medicine_id, batch_number, quantity, expiry_date) VALUES (?, ?, ?, ?)',
        [id, (add_batch_number || `B-${Date.now().toString().slice(-4)}`).trim(), Number(add_quantity), add_expiry_date]
      );
    }

    res.json({ message: 'Medicine updated.' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.delete('/api/medicines/:id', requireAuth(['admin']), async (req, res) => {
  try {
    const id = Number(req.params.id);
    await run(db, 'DELETE FROM medicines WHERE id = ?', [id]);
    res.json({ message: 'Medicine removed.' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Prescription Upload & Verification
app.post('/api/prescriptions', requireAuth(['customer', 'admin']), (req, res) => {
  upload.single('prescription')(req, res, async (err) => {
    if (err) {
      return res.status(400).json({ error: err.message });
    }
    if (!req.file) {
      return res.status(400).json({ error: 'Prescription file (JPG, PNG, or PDF <= 5MB) is required.' });
    }
    try {
      const result = await run(
        db,
        `INSERT INTO prescriptions (user_id, file_path, original_name, mime_type, file_size, status)
         VALUES (?, ?, ?, ?, ?, 'Pending')`,
        [req.user.id, req.file.filename, req.file.originalname, req.file.mimetype, req.file.size]
      );
      const rx = await get(db, 'SELECT * FROM prescriptions WHERE id = ?', [result.lastID]);
      res.status(201).json({ message: 'Prescription uploaded for pharmacist verification.', prescription: rx });
    } catch (dbErr) {
      res.status(500).json({ error: dbErr.message });
    }
  });
});

app.get('/api/prescriptions', requireAuth(), async (req, res) => {
  try {
    let rows;
    if (req.user.role === 'pharmacist' || req.user.role === 'admin') {
      rows = await all(
        db,
        `SELECT p.*, u.name AS patient_name, u.email AS patient_email
         FROM prescriptions p
         JOIN users u ON u.id = p.user_id
         ORDER BY CASE WHEN p.status = 'Pending' THEN 0 ELSE 1 END, p.uploaded_at DESC`
      );
    } else {
      rows = await all(
        db,
        'SELECT * FROM prescriptions WHERE user_id = ? ORDER BY uploaded_at DESC',
        [req.user.id]
      );
    }
    res.json({ prescriptions: rows });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/prescriptions/:id/file', requireAuth(), async (req, res) => {
  try {
    const rx = await get(db, 'SELECT * FROM prescriptions WHERE id = ?', [Number(req.params.id)]);
    if (!rx) return res.status(404).json({ error: 'Prescription not found.' });
    if (rx.user_id !== req.user.id && !['pharmacist', 'admin'].includes(req.user.role)) {
      return res.status(403).json({ error: 'Unauthorized to view this prescription.' });
    }
    const fullPath = path.join(UPLOAD_DIR, rx.file_path);
    if (!fs.existsSync(fullPath)) return res.status(404).json({ error: 'File missing on server.' });
    res.sendFile(fullPath);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.patch('/api/prescriptions/:id/verify', requireAuth(['pharmacist', 'admin']), async (req, res) => {
  try {
    const id = Number(req.params.id);
    const { status, notes } = req.body || {};
    if (!['Approved', 'Rejected'].includes(status)) {
      return res.status(400).json({ error: 'Status must be Approved or Rejected.' });
    }

    await run(db, 'BEGIN IMMEDIATE');
    try {
      const rx = await get(db, 'SELECT * FROM prescriptions WHERE id = ?', [id]);
      if (!rx) {
        await run(db, 'ROLLBACK');
        return res.status(404).json({ error: 'Prescription not found.' });
      }

      await run(
        db,
        `UPDATE prescriptions
         SET status = ?, reviewer_id = ?, review_notes = ?, reviewed_at = CURRENT_TIMESTAMP
         WHERE id = ?`,
        [status, req.user.id, (notes || '').trim(), id]
      );

      // Update linked orders waiting on this prescription
      const linkedOrders = await all(
        db,
        "SELECT * FROM orders WHERE prescription_id = ? AND order_status = 'Placed'",
        [id]
      );
      for (const ord of linkedOrders) {
        if (status === 'Approved') {
          await run(
            db,
            "UPDATE orders SET order_status = 'Verified', updated_at = CURRENT_TIMESTAMP WHERE id = ?",
            [ord.id]
          );
        } else {
          await run(
            db,
            "UPDATE orders SET order_status = 'Rejected', updated_at = CURRENT_TIMESTAMP WHERE id = ?",
            [ord.id]
          );
          // Restore stock on rejection
          const items = await all(db, 'SELECT * FROM order_items WHERE order_id = ?', [ord.id]);
          for (const item of items) {
            if (item.batch_id) {
              await run(
                db,
                'UPDATE medicine_batches SET quantity = quantity + ? WHERE id = ?',
                [item.quantity, item.batch_id]
              );
            }
          }
        }
      }

      await run(db, 'COMMIT');
      res.json({ message: `Prescription ${status.toLowerCase()}.` });
    } catch (innerErr) {
      await run(db, 'ROLLBACK');
      throw innerErr;
    }
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Orders & Atomic FEFO Stock Deduction
app.post('/api/orders', requireAuth(['customer', 'admin']), async (req, res) => {
  try {
    const { items, delivery_address, payment_method, prescription_id, simulate_payment_fail } = req.body || {};
    if (!Array.isArray(items) || items.length === 0) {
      return res.status(400).json({ error: 'Cart is empty.' });
    }
    if (!delivery_address || !delivery_address.trim()) {
      return res.status(400).json({ error: 'Delivery address is required.' });
    }
    if (!['ONLINE', 'COD'].includes(payment_method)) {
      return res.status(400).json({ error: 'Payment method must be ONLINE or COD.' });
    }
    if (payment_method === 'ONLINE' && simulate_payment_fail) {
      return res.status(402).json({ error: 'Online payment failed at gateway. Please retry or select COD.' });
    }

    const today = todayISO();
    await run(db, 'BEGIN IMMEDIATE');
    try {
      let requiresRx = false;
      let subtotal = 0;
      const allocatedItems = [];

      for (const reqItem of items) {
        const medId = Number(reqItem.medicine_id);
        const qtyNeeded = Number(reqItem.quantity);
        if (!medId || qtyNeeded <= 0) {
          throw new Error('Invalid medicine or quantity in cart.');
        }

        const med = await get(db, 'SELECT * FROM medicines WHERE id = ?', [medId]);
        if (!med) throw new Error(`Medicine #${medId} not found.`);
        if (med.rx_required) requiresRx = true;

        // FEFO: allocate from earliest non-expired batches first
        const batches = await all(
          db,
          'SELECT * FROM medicine_batches WHERE medicine_id = ? AND quantity > 0 AND expiry_date >= ? ORDER BY expiry_date ASC',
          [medId, today]
        );
        const totalAvail = batches.reduce((acc, b) => acc + b.quantity, 0);
        if (totalAvail < qtyNeeded) {
          throw new Error(`Insufficient stock for ${med.name}. Available: ${totalAvail}`);
        }

        let remaining = qtyNeeded;
        for (const b of batches) {
          if (remaining <= 0) break;
          const take = Math.min(b.quantity, remaining);
          await run(db, 'UPDATE medicine_batches SET quantity = quantity - ? WHERE id = ?', [take, b.id]);
          const lineSub = round2(med.price * take);
          subtotal = round2(subtotal + lineSub);
          allocatedItems.push({
            medicine_id: med.id,
            batch_id: b.id,
            medicine_name: med.name,
            quantity: take,
            unit_price: med.price,
            subtotal: lineSub
          });
          remaining -= take;
        }
      }

      let rxStatus = null;
      if (requiresRx) {
        if (!prescription_id) {
          throw new Error('A valid prescription upload is required for Schedule H/H1 Rx medicines.');
        }
        const rx = await get(db, 'SELECT * FROM prescriptions WHERE id = ? AND user_id = ?', [
          Number(prescription_id),
          req.user.id
        ]);
        if (!rx) throw new Error('Uploaded prescription not found.');
        if (rx.status === 'Rejected') throw new Error('Selected prescription was rejected. Please upload a valid one.');
        rxStatus = rx.status;
      }

      const gstAmount = round2(subtotal * 0.05);
      const totalAmount = round2(subtotal + gstAmount);
      const orderCode = `OPMS-${Date.now().toString().slice(-6)}`;
      const trackingId = `TRK-${crypto.randomBytes(3).toString('hex').toUpperCase()}`;
      const paymentStatus = payment_method === 'ONLINE' ? 'Paid' : 'Pending COD';
      const transactionId = payment_method === 'ONLINE' ? `TXN-${crypto.randomBytes(4).toString('hex').toUpperCase()}` : null;
      const initialOrderStatus = requiresRx ? (rxStatus === 'Approved' ? 'Verified' : 'Placed') : 'Verified';

      const orderRes = await run(
        db,
        `INSERT INTO orders (
          order_code, user_id, delivery_address, prescription_id,
          subtotal, gst_amount, total_amount, payment_method, payment_status,
          transaction_id, order_status, tracking_id
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        [
          orderCode,
          req.user.id,
          delivery_address.trim(),
          prescription_id ? Number(prescription_id) : null,
          subtotal,
          gstAmount,
          totalAmount,
          payment_method,
          paymentStatus,
          transactionId,
          initialOrderStatus,
          trackingId
        ]
      );

      for (const ai of allocatedItems) {
        await run(
          db,
          `INSERT INTO order_items (order_id, medicine_id, batch_id, medicine_name, quantity, unit_price, subtotal)
           VALUES (?, ?, ?, ?, ?, ?, ?)`,
          [orderRes.lastID, ai.medicine_id, ai.batch_id, ai.medicine_name, ai.quantity, ai.unit_price, ai.subtotal]
        );
      }

      await run(db, 'COMMIT');
      const created = await get(db, 'SELECT * FROM orders WHERE id = ?', [orderRes.lastID]);
      res.status(201).json({ message: 'Order placed successfully.', order: created, items: allocatedItems });
    } catch (innerErr) {
      await run(db, 'ROLLBACK');
      return res.status(400).json({ error: innerErr.message });
    }
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/orders', requireAuth(), async (req, res) => {
  try {
    let orders;
    if (['admin', 'pharmacist', 'delivery'].includes(req.user.role)) {
      orders = await all(
        db,
        `SELECT o.*, u.name AS customer_name, u.phone AS customer_phone, p.status AS prescription_status
         FROM orders o
         JOIN users u ON u.id = o.user_id
         LEFT JOIN prescriptions p ON p.id = o.prescription_id
         ORDER BY o.created_at DESC`
      );
    } else {
      orders = await all(
        db,
        `SELECT o.*, p.status AS prescription_status
         FROM orders o
         LEFT JOIN prescriptions p ON p.id = o.prescription_id
         WHERE o.user_id = ?
         ORDER BY o.created_at DESC`,
        [req.user.id]
      );
    }

    for (const o of orders) {
      o.items = await all(db, 'SELECT * FROM order_items WHERE order_id = ?', [o.id]);
    }
    res.json({ orders });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/orders/track/:identifier', async (req, res) => {
  try {
    const key = req.params.identifier.trim();
    const order = await get(
      db,
      `SELECT o.*, p.status AS prescription_status
       FROM orders o
       LEFT JOIN prescriptions p ON p.id = o.prescription_id
       WHERE o.order_code = ? OR o.tracking_id = ?`,
      [key, key]
    );
    if (!order) {
      return res.status(404).json({ error: 'Invalid Order ID or Tracking ID.' });
    }
    order.items = await all(db, 'SELECT * FROM order_items WHERE order_id = ?', [order.id]);
    res.json({ order });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.patch('/api/orders/:id/status', requireAuth(['admin', 'delivery', 'pharmacist']), async (req, res) => {
  try {
    const id = Number(req.params.id);
    const { order_status } = req.body || {};
    const validStatuses = ['Placed', 'Verified', 'Packed', 'Out for Delivery', 'Delivered', 'Rejected'];
    if (!validStatuses.includes(order_status)) {
      return res.status(400).json({ error: 'Invalid order status.' });
    }

    const order = await get(
      db,
      `SELECT o.*, p.status AS prescription_status
       FROM orders o
       LEFT JOIN prescriptions p ON p.id = o.prescription_id
       WHERE o.id = ?`,
      [id]
    );
    if (!order) return res.status(404).json({ error: 'Order not found.' });

    // Regulatory safety check: Schedule H/H1 orders cannot move past Placed without Approved Rx
    if (
      order.prescription_id &&
      order.prescription_status !== 'Approved' &&
      ['Verified', 'Packed', 'Out for Delivery', 'Delivered'].includes(order_status)
    ) {
      return res.status(400).json({
        error: 'Cannot dispatch Rx order: Prescription must be Approved by a licensed pharmacist first.'
      });
    }

    const paymentUpdate =
      order_status === 'Delivered' && order.payment_method === 'COD' ? 'Paid' : order.payment_status;

    await run(
      db,
      'UPDATE orders SET order_status = ?, payment_status = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?',
      [order_status, paymentUpdate, id]
    );
    res.json({ message: `Order status updated to ${order_status}.` });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Admin Inventory Alerts & Sales Summary
app.get('/api/admin/dashboard', requireAuth(['admin', 'pharmacist']), async (_req, res) => {
  try {
    const today = todayISO();
    const in90Days = new Date(Date.now() + 90 * 86400000).toISOString().slice(0, 10);

    const lowStock = await all(
      db,
      `SELECT m.id, m.code, m.name, m.rx_required,
        COALESCE(SUM(CASE WHEN b.expiry_date >= ? THEN b.quantity ELSE 0 END), 0) AS total_stock
       FROM medicines m
       LEFT JOIN medicine_batches b ON b.medicine_id = m.id
       GROUP BY m.id
       HAVING total_stock <= 15
       ORDER BY total_stock ASC`,
      [today]
    );

    const expiringSoon = await all(
      db,
      `SELECT m.name, m.code, b.batch_number, b.quantity, b.expiry_date
       FROM medicine_batches b
       JOIN medicines m ON m.id = b.medicine_id
       WHERE b.quantity > 0 AND b.expiry_date <= ?
       ORDER BY b.expiry_date ASC`,
      [in90Days]
    );

    const sales = await get(
      db,
      `SELECT COUNT(*) AS total_orders,
        COALESCE(SUM(CASE WHEN order_status != 'Rejected' THEN total_amount ELSE 0 END), 0) AS total_revenue
       FROM orders`
    );

    res.json({ lowStock, expiringSoon, sales });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

async function start() {
  db = openDatabase();
  await initDatabase(db);
  app.listen(PORT, () => {
    console.log(`OPMS Server running at http://localhost:${PORT}`);
  });
}

start().catch((err) => {
  console.error('Failed to start OPMS server:', err);
  process.exit(1);
});
