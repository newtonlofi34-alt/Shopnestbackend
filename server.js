
"use strict";

require("dotenv").config();

const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const crypto = require("crypto");
const admin = require("firebase-admin");
const Razorpay = require("razorpay");

const app = express();
const PORT = Number(process.env.PORT || 8080);

const PROJECT_ID = process.env.FIREBASE_PROJECT_ID || "claszon-82e0a";
const DATABASE_URL =
  process.env.FIREBASE_DATABASE_URL ||
  "https://claszon-82e0a-default-rtdb.firebaseio.com";

const KEY_ID = process.env.RAZORPAY_KEY_ID;
const KEY_SECRET = process.env.RAZORPAY_KEY_SECRET;
const WEBHOOK_SECRET = process.env.RAZORPAY_WEBHOOK_SECRET;

const RAZORPAY_ENABLED = Boolean(KEY_ID && KEY_SECRET);

const ALLOWED_ORIGINS = [
  "https://claszon-82e0a.web.app",
  "https://claszon-82e0a.firebaseapp.com",
  ...(process.env.FRONTEND_ORIGINS || "")
    .split(",")
    .map(v => v.trim())
    .filter(Boolean)
];

const MIN_AMOUNT = 10;
const MAX_AMOUNT = 1000;
const QR_EXPIRY_SECONDS = 30 * 60;

let razorpay = null;

/* =====================================================
   FIREBASE INITIALIZATION
===================================================== */

if (!admin.apps.length) {
  let credential;

  if (process.env.FIREBASE_SERVICE_ACCOUNT_JSON) {
    const serviceAccount = JSON.parse(
      process.env.FIREBASE_SERVICE_ACCOUNT_JSON
    );
    credential = admin.credential.cert(serviceAccount);
  } else {
    credential = admin.credential.applicationDefault();
  }

  admin.initializeApp({
    credential,
    projectId: PROJECT_ID,
    databaseURL: DATABASE_URL
  });
}

const db = admin.database();

/* =====================================================
   RAZORPAY INITIALIZATION
===================================================== */

if (RAZORPAY_ENABLED) {
  razorpay = new Razorpay({
    key_id: KEY_ID,
    key_secret: KEY_SECRET
  });
}

/* =====================================================
   SECURITY MIDDLEWARE
===================================================== */

app.use(helmet());

app.use(cors({
  origin(origin, callback) {
    if (!origin || ALLOWED_ORIGINS.includes(origin)) {
      return callback(null, true);
    }
    return callback(new Error("CORS origin not allowed"));
  },
  methods: ["GET", "POST", "OPTIONS"],
  allowedHeaders: ["Content-Type", "Authorization"]
}));

/*
 * Webhook MUST receive the original raw body.
 * Keep this route before express.json().
 */
app.post(
  "/api/payments/razorpay-webhook",
  express.raw({ type: "application/json", limit: "1mb" }),
  async (req, res) => {
    try {
      if (!WEBHOOK_SECRET) {
        return res.status(503).send("Webhook secret not configured");
      }

      const signature = req.headers["x-razorpay-signature"];

      if (!signature || !Buffer.isBuffer(req.body)) {
        return res.status(400).send("Invalid webhook request");
      }

      const expected = crypto
        .createHmac("sha256", WEBHOOK_SECRET)
        .update(req.body)
        .digest("hex");

      const actualBuffer = Buffer.from(String(signature), "hex");
      const expectedBuffer = Buffer.from(expected, "hex");

      if (
        actualBuffer.length !== expectedBuffer.length ||
        !crypto.timingSafeEqual(expectedBuffer, actualBuffer)
      ) {
        return res.status(400).send("Invalid webhook signature");
      }

      const event = JSON.parse(req.body.toString("utf8"));

      if (event.event !== "qr_code.credited") {
        return res.status(200).json({ received: true });
      }

      const qrEntity = event.payload?.qr_code?.entity;
      const paymentEntity = event.payload?.payment?.entity;

      if (!qrEntity?.id) {
        return res.status(400).send("QR details missing");
      }

      const qrRef = db.ref(`razorpayQROrders/${qrEntity.id}`);
      const qrSnapshot = await qrRef.get();

      if (!qrSnapshot.exists()) {
        return res.status(404).send("QR order not found");
      }

      const stored = qrSnapshot.val();

      /*
       * Do not credit from webhook fields alone.
       * Re-fetch the payment directly from Razorpay.
       */
      let paymentId = paymentEntity?.id;

      if (!paymentId) {
        const payments = await fetchQRPayments(qrEntity.id);
        const matching = payments.find(p =>
          p.status === "captured" &&
          Number(p.amount) === stored.amountPaise &&
          p.currency === "INR"
        );
        paymentId = matching?.id;
      }

      if (!paymentId) {
        return res.status(202).send("Payment not ready for verification");
      }

      await verifyAndCreditQR(qrEntity.id, paymentId);

      return res.status(200).json({ received: true });

    } catch (error) {
      console.error("RAZORPAY WEBHOOK ERROR:", error.message);
      return res.status(500).send("Webhook processing failed");
    }
  }
);

app.use(express.json({ limit: "1mb" }));

/* =====================================================
   AUTHENTICATION
===================================================== */

async function requireAuth(req, res, next) {
  try {
    const header = req.headers.authorization || "";

    if (!header.startsWith("Bearer ")) {
      return res.status(401).json({
        success: false,
        message: "Login required"
      });
    }

    req.user = await admin.auth().verifyIdToken(
      header.slice(7).trim()
    );

    return next();

  } catch (_error) {
    return res.status(401).json({
      success: false,
      message: "Invalid or expired login session"
    });
  }
}

/* =====================================================
   HEALTH CHECK
===================================================== */

app.get("/", (_req, res) => {
  res.json({
    success: true,
    message: "Claszon Razorpay QR Backend Running",
    project: PROJECT_ID,
    razorpayEnabled: RAZORPAY_ENABLED
  });
});

app.get("/health", (_req, res) => {
  res.json({
    success: true,
    project: PROJECT_ID,
    database: "Realtime Database",
    razorpayEnabled: RAZORPAY_ENABLED,
    webhookConfigured: Boolean(WEBHOOK_SECRET),
    timestamp: new Date().toISOString()
  });
});

/* =====================================================
   HELPERS
===================================================== */

function validateAmount(value) {
  const amount = Number(value);

  if (
    !Number.isFinite(amount) ||
    amount < MIN_AMOUNT ||
    amount > MAX_AMOUNT ||
    Math.round(amount * 100) !== amount * 100
  ) {
    return null;
  }

  return amount;
}

function makeBasicAuth() {
  return "Basic " + Buffer.from(
    `${KEY_ID}:${KEY_SECRET}`
  ).toString("base64");
}

/*
 * Fetch payment list directly from Razorpay.
 */
async function fetchQRPayments(qrId) {
  const response = await fetch(
    `https://api.razorpay.com/v1/payments/qr_codes/${encodeURIComponent(qrId)}/payments?count=100`,
    {
      method: "GET",
      headers: {
        Authorization: makeBasicAuth(),
        "Content-Type": "application/json"
      }
    }
  );

  const data = await response.json();

  if (!response.ok) {
    throw new Error(
      data.error?.description || "Could not fetch QR payments"
    );
  }

  return data.items || [];
}

/* =====================================================
   WALLET CREDIT - IDEMPOTENT TRANSACTION
===================================================== */

async function creditWalletOnce(uid, paymentId, amount) {
  const userRef = db.ref(`users/${uid}`);

  const result = await userRef.transaction(current => {
    if (!current || typeof current !== "object") {
      return;
    }

    if (!current.creditedRazorpayPayments) {
      current.creditedRazorpayPayments = {};
    }

    if (current.creditedRazorpayPayments[paymentId] === true) {
      return current;
    }

    const oldBalance = Number(current.balance || 0);

    if (!Number.isFinite(oldBalance) || oldBalance < 0) {
      return;
    }

    current.balance = Number(
      (oldBalance + amount).toFixed(2)
    );

    current.creditedRazorpayPayments[paymentId] = true;

    return current;
  });

  if (!result.committed) {
    throw new Error("Wallet transaction could not be committed");
  }

  return {
    alreadyCredited:
      result.snapshot.val()?.creditedRazorpayPayments?.[paymentId] === true
  };
}

/* =====================================================
   VERIFY QR PAYMENT AND CREDIT WALLET
===================================================== */

async function verifyAndCreditQR(qrId, paymentId) {
  const qrRef = db.ref(`razorpayQROrders/${qrId}`);
  const snapshot = await qrRef.get();

  if (!snapshot.exists()) {
    throw new Error("QR order not found");
  }

  const stored = snapshot.val();

  if (!stored.uid || !stored.amountPaise) {
    throw new Error("Invalid stored QR order");
  }

  /*
   * Verify payment from Razorpay API, not browser data.
   */
  const payments = await fetchQRPayments(qrId);

  const payment = payments.find(p => p.id === paymentId);

  if (!payment) {
    throw new Error("Payment not found against this QR");
  }

  if (
    payment.status !== "captured" ||
    payment.currency !== "INR" ||
    Number(payment.amount) !== Number(stored.amountPaise)
  ) {
    throw new Error("Payment amount or status mismatch");
  }

  /*
   * QR is single-use and fixed amount.
   * First captured payment is the only valid wallet credit.
   */
  const existingPayment = stored.paymentId;

  if (existingPayment && existingPayment !== paymentId) {
    throw new Error("Another payment is already linked to this QR");
  }

  const lockRef = db.ref(`razorpayQROrders/${qrId}`);

  const lockResult = await lockRef.transaction(current => {
    if (!current) return;

    if (current.paymentId && current.paymentId !== paymentId) {
      return;
    }

    current.paymentId = paymentId;
    current.paymentStatus = "captured";
    current.updatedAt = Date.now();

    return current;
  });

  if (!lockResult.committed) {
    throw new Error("Payment record could not be locked");
  }

  /*
   * Atomic per-user transaction:
   * balance + payment marker change together.
   */
  const creditResult = await creditWalletOnce(
    stored.uid,
    paymentId,
    Number(stored.amount)
  );

  await lockRef.update({
    paymentStatus: "success",
    credited: true,
    creditedAt: Date.now()
  });

  return {
    success: true,
    payment_status: "success",
    amount: stored.amount,
    alreadyCredited: creditResult.alreadyCredited
  };
}

/* =====================================================
   CREATE DYNAMIC UPI QR
===================================================== */

app.post(
  "/api/payments/create-order",
  requireAuth,
  async (req, res) => {
    try {
      if (!RAZORPAY_ENABLED || !razorpay) {
        return res.status(503).json({
          success: false,
          message: "Razorpay credentials are not configured"
        });
      }

      const amount = validateAmount(req.body?.amount);

      if (amount === null) {
        return res.status(400).json({
          success: false,
          message: "Recharge amount must be between ₹10 and ₹1000"
        });
      }

      const uid = req.user.uid;

      const userSnapshot = await db.ref(`users/${uid}`).get();

      if (!userSnapshot.exists()) {
        return res.status(404).json({
          success: false,
          message: "User profile not found"
        });
      }

      const localId =
        "CLZ" + Date.now() + crypto.randomBytes(5).toString("hex");

      const amountPaise = Math.round(amount * 100);

      const closeBy =
        Math.floor(Date.now() / 1000) + QR_EXPIRY_SECONDS;

      /*
       * Razorpay Dynamic QR Code API.
       * This requires QR Codes feature activation.
       */
      const qr = await razorpay.qrCode.create({
        type: "upi_qr",
        name: "Claszon Wallet",
        usage: "single_use",
        fixed_amount: true,
        payment_amount: amountPaise,
        description: `Claszon Wallet Recharge ${localId}`,
        close_by: closeBy,
        notes: {
          app: "Claszon",
          local_reference: localId,
          firebase_uid: uid
        }
      });

      await db.ref(`razorpayQROrders/${qr.id}`).set({
        uid,
        localId,
        qrId: qr.id,
        amount,
        amountPaise,
        currency: "INR",
        paymentStatus: "pending",
        credited: false,
        createdAt: Date.now(),
        closeBy: qr.close_by || closeBy
      });

      return res.status(201).json({
        success: true,

        // Compatibility identifier for old status URL.
        order_id: qr.id,

        qr_code_id: qr.id,
        qr_image_url: qr.image_url,
        image_url: qr.image_url,

        amount: amountPaise,
        amount_rupees: amount,
        currency: "INR",
        payment_status: "pending",
        name: "Claszon",
        description: "Wallet Recharge",
        close_by: qr.close_by || closeBy
      });

    } catch (error) {
      console.error("CREATE QR ERROR:", error.message);

      return res.status(500).json({
        success: false,
        message: error.error?.description ||
          error.message ||
          "Could not create Razorpay QR"
      });
    }
  }
);

/* =====================================================
   VERIFY / CHECK QR PAYMENT
===================================================== */

app.post(
  "/api/payments/verify",
  requireAuth,
  async (req, res) => {
    try {
      const qrId = String(
        req.body?.qr_code_id ||
        req.body?.razorpay_order_id ||
        req.body?.order_id ||
        ""
      ).trim();

      const paymentId = String(
        req.body?.razorpay_payment_id ||
        req.body?.payment_id ||
        ""
      ).trim();

      if (!qrId || !paymentId) {
        return res.status(400).json({
          success: false,
          message: "QR ID and payment ID are required"
        });
      }

      const snapshot = await db.ref(`razorpayQROrders/${qrId}`).get();

      if (
        !snapshot.exists() ||
        snapshot.val().uid !== req.user.uid
      ) {
        return res.status(403).json({
          success: false,
          message: "QR does not belong to this user"
        });
      }

      const result = await verifyAndCreditQR(qrId, paymentId);

      return res.status(200).json(result);

    } catch (error) {
      console.error("QR VERIFY ERROR:", error.message);

      return res.status(202).json({
        success: false,
        payment_status: "pending",
        message: error.message || "Payment is not verified yet"
      });
    }
  }
);

/* =====================================================
   CHECK PAYMENT STATUS
===================================================== */

app.get(
  "/api/payments/:orderId/status",
  requireAuth,
  async (req, res) => {
    try {
      if (!RAZORPAY_ENABLED) {
        return res.status(503).json({
          success: false,
          message: "Razorpay is not configured"
        });
      }

      const qrId = String(req.params.orderId || "");

      const qrRef = db.ref(`razorpayQROrders/${qrId}`);
      const snapshot = await qrRef.get();

      if (!snapshot.exists()) {
        return res.status(404).json({
          success: false,
          message: "QR payment not found"
        });
      }

      const stored = snapshot.val();

      if (stored.uid !== req.user.uid) {
        return res.status(403).json({
          success: false,
          message: "You cannot access this payment"
        });
      }

      if (stored.paymentStatus === "success" && stored.credited === true) {
        return res.json({
          success: true,
          payment_status: "success",
          amount: stored.amount
        });
      }

      const payments = await fetchQRPayments(qrId);

      const captured = payments.find(p =>
        p.status === "captured" &&
        p.currency === "INR" &&
        Number(p.amount) === Number(stored.amountPaise)
      );

      if (captured) {
        const result = await verifyAndCreditQR(qrId, captured.id);
        return res.status(200).json(result);
      }

      return res.status(202).json({
        success: true,
        payment_status: "pending",
        message: "Payment has not been captured yet"
      });

    } catch (error) {
      console.error("STATUS CHECK ERROR:", error.message);

      return res.status(500).json({
        success: false,
        message: "Could not check payment status"
      });
    }
  }
);

/* =====================================================
   ERROR HANDLER
===================================================== */

app.use((err, _req, res, _next) => {
  console.error("SERVER ERROR:", err.message);

  res.status(500).json({
    success: false,
    message: "Internal server error"
  });
});

/* =====================================================
   START SERVER
===================================================== */

app.listen(PORT, () => {
  console.log("-----------------------------------");
  console.log("CLASZON PAYMENT BACKEND RUNNING");
  console.log("Port:", PORT);
  console.log("Firebase Project:", PROJECT_ID);
  console.log("Database: Realtime Database");
  console.log("Razorpay Enabled:", RAZORPAY_ENABLED);
  console.log("Webhook Configured:", Boolean(WEBHOOK_SECRET));
  console.log("-----------------------------------");
});
