"use strict";

require("dotenv").config();
const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const crypto = require("crypto");
const admin = require("firebase-admin");
const Razorpay = require("razorpay");

/* ============================================================================
   1. FIREBASE ADMIN & RAZORPAY INITIALIZATION
   ============================================================================ */
if (!admin.apps.length) {
  if (process.env.FIREBASE_SERVICE_ACCOUNT_JSON) {
    const serviceAccount = JSON.parse(process.env.FIREBASE_SERVICE_ACCOUNT_JSON);
    admin.initializeApp({
      credential: admin.credential.cert(serviceAccount),
      projectId: process.env.FIREBASE_PROJECT_ID || "shopenest-c7c02",
      storageBucket: process.env.FIREBASE_STORAGE_BUCKET || "shopenest-c7c02.firebasestorage.app"
    });
  } else {
    admin.initializeApp({
      projectId: process.env.FIREBASE_PROJECT_ID || "shopenest-c7c02"
    });
  }
}

const db = admin.firestore();

const RAZORPAY_ENABLED =
  process.env.RAZORPAY_ENABLED === "true" &&
  Boolean(process.env.RAZORPAY_KEY_ID) &&
  Boolean(process.env.RAZORPAY_KEY_SECRET);

const razorpay = RAZORPAY_ENABLED
  ? new Razorpay({
      key_id: process.env.RAZORPAY_KEY_ID,
      key_secret: process.env.RAZORPAY_KEY_SECRET
    })
  : null;

const FREE_SHIPPING_THRESHOLD = 499;
const STANDARD_DELIVERY_FEE = 49;

const ALLOWED_ORIGINS = [
  "https://shopenest-c7c02.web.app",
  "https://shopenest-c7c02.firebaseapp.com",
  "http://localhost:3000",
  "http://localhost:5173",
  "http://127.0.0.1:5500"
];

/* ============================================================================
   2. EXPRESS APP & SECURITY MIDDLEWARE
   ============================================================================ */
const app = express();
app.use(helmet());
app.use(
  cors({
    origin(origin, callback) {
      if (!origin || ALLOWED_ORIGINS.includes(origin)) {
        return callback(null, true);
      }
      return callback(new Error("CORS origin not allowed"));
    },
    credentials: true
  })
);
app.use(express.json({ limit: "1mb" }));

/* ============================================================================
   3. AUTH & RBAC MIDDLEWARE
   ============================================================================ */
async function optionalAuth(req, _res, next) {
  const authHeader = req.headers.authorization || "";
  if (authHeader.startsWith("Bearer ")) {
    const token = authHeader.slice(7).trim();
    try {
      req.user = await admin.auth().verifyIdToken(token);
    } catch (_err) {
      req.user = null;
    }
  } else {
    req.user = null;
  }
  next();
}

async function requireAuth(req, res, next) {
  const authHeader = req.headers.authorization || "";
  if (!authHeader.startsWith("Bearer ")) {
    return res.status(401).json({ ok: false, error: "Unauthorized: Bearer token required" });
  }
  try {
    req.user = await admin.auth().verifyIdToken(authHeader.slice(7).trim());
    return next();
  } catch (_err) {
    return res.status(401).json({ ok: false, error: "Invalid or expired token" });
  }
}

async function requireAdmin(req, res, next) {
  await requireAuth(req, res, async () => {
    if (!req.user || req.user.admin !== true) {
      return res.status(403).json({ ok: false, error: "Forbidden: Admin privileges required" });
    }
    return next();
  });
}

/* ============================================================================
   4. VALIDATION & SERVER-SIDE PRICING HELPERS
   ============================================================================ */
function validateCustomer(customer) {
  if (!customer || typeof customer !== "object") return "Customer details missing";
  const fullName = String(customer.fullName || "").trim();
  const mobile = String(customer.mobile || "").trim();
  const email = String(customer.email || "").trim();
  const address = String(customer.address || "").trim();
  const city = String(customer.city || "").trim();
  const stateVal = String(customer.state || "").trim();
  const pin = String(customer.pin || "").trim();

  if (!/^[a-zA-Z\s.'-]{3,60}$/.test(fullName)) return "Invalid full name";
  if (!/^[6-9]\d{9}$/.test(mobile)) return "Invalid 10-digit Indian mobile number";
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email)) return "Invalid email address";
  if (address.length < 10 || address.length > 250) return "Invalid delivery address";
  if (!/^[a-zA-Z\s]{2,50}$/.test(city)) return "Invalid city name";
  if (!stateVal) return "State is required";
  if (!/^[1-9][0-9]{5}$/.test(pin)) return "Invalid 6-digit PIN code";

  return null;
}

async function calculateVerifiedCart(items) {
  if (!Array.isArray(items) || items.length === 0) {
    throw new Error("Cart items cannot be empty");
  }

  let mrpTotal = 0;
  let subtotal = 0;
  const verifiedItems = [];

  for (const rawItem of items) {
    const productId = String(rawItem.productId || "").trim();
    const qty = Number(rawItem.qty);

    if (!productId || !Number.isInteger(qty) || qty <= 0 || qty > 50) {
      throw new Error(`Invalid quantity for product ${productId}`);
    }

    const doc = await db.collection("products").doc(productId).get();
    if (!doc.exists) {
      throw new Error(`Product not found: ${productId}`);
    }

    const prod = doc.data();
    const stock = Number(prod.stock || 0);
    if (stock < qty) {
      throw new Error(`Insufficient stock for ${prod.name || productId}`);
    }

    const unitMrp = Number(prod.originalPrice ?? prod.sellingPrice);
    const unitPrice = Number(prod.sellingPrice);
    const lineTotal = unitPrice * qty;

    mrpTotal += unitMrp * qty;
    subtotal += lineTotal;

    verifiedItems.push({
      productId,
      name: String(prod.name || productId),
      qty,
      unitPrice,
      lineTotal
    });
  }

  const discount = Math.max(0, mrpTotal - subtotal);
  const delivery = subtotal >= FREE_SHIPPING_THRESHOLD ? 0 : STANDARD_DELIVERY_FEE;
  const finalAmount = subtotal + delivery;

  return {
    verifiedItems,
    pricing: {
      mrpTotal,
      discount,
      subtotal,
      delivery,
      finalAmount
    }
  };
}

function generateOrderId() {
  const dateStr = new Date().toISOString().slice(0, 10).replace(/-/g, "");
  const code = crypto.randomInt(100000, 999999);
  return `ORD-${dateStr}-${code}`;
}

/* ============================================================================
   5. PUBLIC CATALOG & HEALTH ROUTES
   ============================================================================ */
app.get("/api/v1/health", (_req, res) => {
  res.json({
    ok: true,
    project: "shopenest-c7c02",
    razorpayEnabled: RAZORPAY_ENABLED,
    timestamp: new Date().toISOString()
  });
});

app.get("/api/v1/products", async (_req, res) => {
  try {
    const snap = await db.collection("products").get();
    const products = snap.docs.map(d => ({ id: d.id, ...d.data() }));
    res.json({ ok: true, products });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

/* ============================================================================
   6. ORDER CREATION & RAZORPAY VERIFICATION ROUTES
   ============================================================================ */
app.post("/api/v1/orders", optionalAuth, async (req, res) => {
  try {
    const customerError = validateCustomer(req.body.customer);
    if (customerError) {
      return res.status(400).json({ ok: false, error: customerError });
    }

    const { verifiedItems, pricing } = await calculateVerifiedCart(req.body.items);
    const orderId = generateOrderId();

    const orderDoc = {
      orderId,
      userId: req.user ? req.user.uid : null,
      orderDate: new Date().toISOString(),
      customer: {
        fullName: req.body.customer.fullName.trim(),
        mobile: req.body.customer.mobile.trim(),
        email: req.body.customer.email.trim(),
        address: req.body.customer.address.trim(),
        city: req.body.customer.city.trim(),
        state: req.body.customer.state.trim(),
        pin: req.body.customer.pin.trim()
      },
      items: verifiedItems,
      pricing,
      orderStatus: "Pending",
      paymentStatus: "Pending Backend Verification",
      paymentMethod: req.body.paymentMethod || "PENDING_VERIFICATION_ORDER",
      razorpayOrderId: null,
      razorpayPaymentId: null
    };

    await db.runTransaction(async tx => {
      // Re-verify and decrement stock atomically
      for (const item of verifiedItems) {
        const ref = db.collection("products").doc(item.productId);
        const snap = await tx.get(ref);
        if (!snap.exists || Number(snap.data().stock || 0) < item.qty) {
          throw new Error(`Stock changed for ${item.name}`);
        }
        tx.update(ref, {
          stock: admin.firestore.FieldValue.increment(-item.qty)
        });
      }
      tx.set(db.collection("orders").doc(orderId), orderDoc);
    });

    return res.status(201).json({ ok: true, order: orderDoc });
  } catch (err) {
    return res.status(400).json({ ok: false, error: err.message });
  }
});

app.post("/api/v1/payments/create-order", async (req, res) => {
  if (!RAZORPAY_ENABLED || !razorpay) {
    return res.status(503).json({
      ok: false,
      error: "Razorpay gateway is disabled until backend credentials & KYC approval are configured"
    });
  }

  try {
    const orderId = String(req.body.orderId || "").trim();
    const orderSnap = await db.collection("orders").doc(orderId).get();
    if (!orderSnap.exists) {
      return res.status(404).json({ ok: false, error: "Order not found" });
    }

    const orderData = orderSnap.data();
    const amountPaise = Math.round(Number(orderData.pricing.finalAmount) * 100);

    const rzOrder = await razorpay.orders.create({
      amount: amountPaise,
      currency: "INR",
      receipt: orderId,
      notes: { shopNestOrderId: orderId }
    });

    await orderSnap.ref.update({ razorpayOrderId: rzOrder.id });

    return res.json({
      ok: true,
      razorpayKeyId: process.env.RAZORPAY_KEY_ID,
      razorpayOrderId: rzOrder.id,
      amountPaise,
      currency: "INR"
    });
  } catch (err) {
    return res.status(500).json({ ok: false, error: err.message });
  }
});

app.post("/api/v1/payments/verify", async (req, res) => {
  if (!RAZORPAY_ENABLED || !process.env.RAZORPAY_KEY_SECRET) {
    return res.status(503).json({ ok: false, error: "Razorpay verification not enabled" });
  }

  const { orderId, razorpay_order_id, razorpay_payment_id, razorpay_signature } = req.body || {};
  if (!orderId || !razorpay_order_id || !razorpay_payment_id || !razorpay_signature) {
    return res.status(400).json({ ok: false, error: "Missing payment verification parameters" });
  }

  const expectedSignature = crypto
    .createHmac("sha256", process.env.RAZORPAY_KEY_SECRET)
    .update(`${razorpay_order_id}|${razorpay_payment_id}`)
    .digest("hex");

  const isValid = crypto.timingSafeEqual(
    Buffer.from(expectedSignature),
    Buffer.from(String(razorpay_signature))
  );

  if (!isValid) {
    return res.status(400).json({ ok: false, error: "Invalid payment signature" });
  }

  await db.collection("orders").doc(String(orderId)).update({
    paymentStatus: "Paid",
    orderStatus: "Confirmed",
    razorpayOrderId: razorpay_order_id,
    razorpayPaymentId: razorpay_payment_id,
    paidAt: new Date().toISOString()
  });

  return res.json({ ok: true, verified: true, orderId });
});

/* ============================================================================
   7. CUSTOMER & ADMIN ROUTES
   ============================================================================ */
app.get("/api/v1/orders/my", requireAuth, async (req, res) => {
  try {
    const snap = await db
      .collection("orders")
      .where("userId", "==", req.user.uid)
      .orderBy("orderDate", "desc")
      .get();
    const orders = snap.docs.map(d => d.data());
    res.json({ ok: true, orders });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

app.post("/api/v1/support", optionalAuth, async (req, res) => {
  const name = String(req.body.name || "").trim();
  const email = String(req.body.email || "").trim();
  const message = String(req.body.message || "").trim();
  const orderId = String(req.body.orderId || "").trim();

  if (!name || !/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email) || message.length < 5) {
    return res.status(400).json({ ok: false, error: "Invalid support request fields" });
  }

  const ticketRef = await db.collection("supportTickets").add({
    userId: req.user ? req.user.uid : null,
    name,
    email,
    orderId,
    message,
    status: "Open",
    createdAt: new Date().toISOString()
  });

  return res.status(201).json({ ok: true, ticketId: ticketRef.id });
});

app.patch("/api/v1/admin/orders/:orderId/status", requireAdmin, async (req, res) => {
  const allowedStatuses = ["Pending", "Confirmed", "Processing", "Shipped", "Delivered", "Cancelled", "Refunded"];
  const nextStatus = String(req.body.orderStatus || "").trim();

  if (!allowedStatuses.includes(nextStatus)) {
    return res.status(400).json({ ok: false, error: "Invalid order status" });
  }

  await db.collection("orders").doc(req.params.orderId).update({
    orderStatus: nextStatus,
    updatedAt: new Date().toISOString()
  });

  return res.json({ ok: true, orderId: req.params.orderId, orderStatus: nextStatus });
});

const PORT = Number(process.env.PORT || 8080);
app.listen(PORT, () => {
  console.log(`ShopNest backend listening on port ${PORT}`);
});
