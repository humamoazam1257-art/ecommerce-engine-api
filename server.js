require("dotenv").config();
const express = require("express");
const cors = require("cors");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const sqlite3 = require("sqlite3").verbose();

const app = express();
const PORT = process.env.PORT || 4000;
const JWT_SECRET = process.env.JWT_SECRET || "dev_secret";

app.use(cors());
app.use(express.json());

const db = new sqlite3.Database("./store.db");

db.serialize(() => {
  db.run(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      email TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL
    )
  `);

  db.run(`
    CREATE TABLE IF NOT EXISTS products (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      title TEXT NOT NULL,
      price_cents INTEGER NOT NULL,
      stock INTEGER NOT NULL DEFAULT 0
    )
  `);

  db.run(`
    CREATE TABLE IF NOT EXISTS cart_items (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      product_id INTEGER NOT NULL,
      quantity INTEGER NOT NULL DEFAULT 1,
      UNIQUE(user_id, product_id)
    )
  `);

  db.run(`
    CREATE TABLE IF NOT EXISTS orders (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      total_cents INTEGER NOT NULL,
      payment_ref TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'PAID',
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )
  `);

  // Seed sample products if empty
  db.get("SELECT COUNT(*) AS count FROM products", (err, row) => {
    if (!err && row && row.count === 0) {
      const stmt = db.prepare("INSERT INTO products (title, price_cents, stock) VALUES (?, ?, ?)");
      stmt.run("Mechanical Keyboard", 8500, 10);
      stmt.run("Wireless Mouse", 4500, 15);
      stmt.run("USB-C Hub", 3500, 8);
      stmt.finalize();
    }
  });
});

function authMiddleware(req, res, next) {
  const header = req.headers.authorization || "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : null;
  if (!token) return res.status(401).json({ error: "Missing JWT token" });

  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    return res.status(401).json({ error: "Invalid or expired token" });
  }
}

// Register
app.post("/api/auth/register", async (req, res) => {
  const { name, email, password } = req.body;
  if (!name || !email || !password || password.length < 6) {
    return res.status(400).json({ error: "Name, email, and password (min 6 chars) required" });
  }
  const hash = await bcrypt.hash(password, 10);
  db.run(
    "INSERT INTO users (name, email, password_hash) VALUES (?, ?, ?)",
    [name.trim(), email.trim().toLowerCase(), hash],
    function (err) {
      if (err) return res.status(409).json({ error: "Email already registered" });
      const token = jwt.sign({ id: this.lastID, email: email.trim().toLowerCase() }, JWT_SECRET, {
        expiresIn: "2h",
      });
      res.status(201).json({ token, user: { id: this.lastID, name: name.trim(), email } });
    }
  );
});

// Login
app.post("/api/auth/login", (req, res) => {
  const { email, password } = req.body;
  db.get("SELECT * FROM users WHERE email = ?", [(email || "").trim().toLowerCase()], async (err, user) => {
    if (err || !user) return res.status(401).json({ error: "Invalid credentials" });
    const ok = await bcrypt.compare(password || "", user.password_hash);
    if (!ok) return res.status(401).json({ error: "Invalid credentials" });
    const token = jwt.sign({ id: user.id, email: user.email }, JWT_SECRET, { expiresIn: "2h" });
    res.json({ token, user: { id: user.id, name: user.name, email: user.email } });
  });
});

// Products (catalog + live inventory)
app.get("/api/products", (req, res) => {
  db.all("SELECT * FROM products ORDER BY id ASC", [], (err, rows) => {
    if (err) return res.status(500).json({ error: err.message });
    res.json(rows);
  });
});

// Get persistent cart
app.get("/api/cart", authMiddleware, (req, res) => {
  db.all(
    `SELECT c.id, c.product_id, c.quantity, p.title, p.price_cents, p.stock
     FROM cart_items c
     JOIN products p ON p.id = c.product_id
     WHERE c.user_id = ?`,
    [req.user.id],
    (err, rows) => {
      if (err) return res.status(500).json({ error: err.message });
      res.json(rows);
    }
  );
});

// Add / update cart item
app.post("/api/cart", authMiddleware, (req, res) => {
  const { product_id, quantity = 1 } = req.body;
  if (!product_id || quantity < 1) {
    return res.status(400).json({ error: "Valid product_id and quantity required" });
  }

  db.get("SELECT * FROM products WHERE id = ?", [product_id], (err, product) => {
    if (err || !product) return res.status(404).json({ error: "Product not found" });
    if (product.stock < quantity) return res.status(400).json({ error: "Insufficient stock" });

    db.run(
      `INSERT INTO cart_items (user_id, product_id, quantity)
       VALUES (?, ?, ?)
       ON CONFLICT(user_id, product_id)
       DO UPDATE SET quantity = MIN(quantity + excluded.quantity, ?)`,
      [req.user.id, product_id, quantity, product.stock],
      function (err2) {
        if (err2) return res.status(500).json({ error: err2.message });
        res.status(201).json({ message: "Added to cart" });
      }
    );
  });
});

// Checkout sandbox + atomic inventory deduction
app.post("/api/checkout", authMiddleware, (req, res) => {
  const { sandbox_card_last4 = "4242" } = req.body || {};

  db.all(
    `SELECT c.product_id, c.quantity, p.title, p.price_cents, p.stock
     FROM cart_items c
     JOIN products p ON p.id = c.product_id
     WHERE c.user_id = ?`,
    [req.user.id],
    (err, items) => {
      if (err) return res.status(500).json({ error: err.message });
      if (!items.length) return res.status(400).json({ error: "Cart is empty" });

      for (const item of items) {
        if (item.stock < item.quantity) {
          return res.status(409).json({ error: `Out of stock: ${item.title}` });
        }
      }

      const totalCents = items.reduce((sum, i) => sum + i.price_cents * i.quantity, 0);
      const paymentRef = `pi_sandbox_${Date.now()}_${sandbox_card_last4}`;

      db.serialize(() => {
        db.run("BEGIN TRANSACTION");

        const updateStmt = db.prepare("UPDATE products SET stock = stock - ? WHERE id = ?");
        for (const item of items) {
          updateStmt.run(item.quantity, item.product_id);
        }
        updateStmt.finalize();

        db.run(
          "INSERT INTO orders (user_id, total_cents, payment_ref, status) VALUES (?, ?, ?, 'PAID')",
          [req.user.id, totalCents, paymentRef],
          function (orderErr) {
            if (orderErr) {
              db.run("ROLLBACK");
              return res.status(500).json({ error: orderErr.message });
            }

            db.run("DELETE FROM cart_items WHERE user_id = ?", [req.user.id], (delErr) => {
              if (delErr) {
                db.run("ROLLBACK");
                return res.status(500).json({ error: delErr.message });
              }

              db.run("COMMIT");
              res.status(201).json({
                order_id: this.lastID,
                payment_ref: paymentRef,
                total_cents: totalCents,
                status: "PAID",
              });
            });
          }
        );
      });
    }
  );
});

app.listen(PORT, () => {
  console.log(`E-Commerce Engine running at http://localhost:${PORT}`);
});