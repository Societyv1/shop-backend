const express = require('express');
const cors = require('cors');
const mongoose = require('mongoose');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const multer = require('multer');
const sharp = require('sharp');
const jsQR = require('jsqr');
const Tesseract = require('tesseract.js');
const generatePayload = require('promptpay-qr');
const qrcode = require('qrcode');
const dotenv = require('dotenv');
const nodemailer = require('nodemailer');

const crypto = require('crypto');
const http = require('http');
const { Server } = require('socket.io');

dotenv.config();

const app = express();
const server = http.createServer(app);
const io = new Server(server, { 
  cors: {
    origin: '*',
    methods: ['GET', 'POST']
  }
});

const DISCORD_WEBHOOK_URL = (process.env.DISCORD_WEBHOOK_URL || '').trim();
const JWT_SECRET = (process.env.JWT_SECRET || '').trim();
const EMAIL_USER = (process.env.EMAIL_USER || '').trim();
const EMAIL_PASS = (process.env.EMAIL_PASS || '').replace(/\s+/g, '');

if (!JWT_SECRET) {
  console.warn('⚠️ [SECURITY WARNING] ยังไม่ได้ตั้งค่า JWT_SECRET ใน Environment Variables!');
}
if (!DISCORD_WEBHOOK_URL) {
  console.warn('ℹ️ ยังไม่ได้ตั้งค่า DISCORD_WEBHOOK_URL (การแจ้งเตือน Discord จะถูกปิดชั่วคราว)');
}
if (!EMAIL_USER || !EMAIL_PASS) {
  console.warn('ℹ️ ยังไม่ได้ตั้งค่า EMAIL_USER / EMAIL_PASS (ระบบส่ง OTP อีเมลจะถูกปิดชั่วคราว)');
}

async function sendDiscordAlert(title, description, color) {
  if (!DISCORD_WEBHOOK_URL || !DISCORD_WEBHOOK_URL.startsWith('http')) return;
  try {
    const res = await fetch(DISCORD_WEBHOOK_URL, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        embeds: [{ title: title, description: description, color: color, timestamp: new Date().toISOString() }]
      })
    });
    if (!res.ok) {
      const errText = await res.text().catch(() => '');
      console.error(`❌ Discord Webhook Error (${res.status}):`, errText);
    }
  } catch (err) { 
    console.log("ส่ง Discord ไม่สำเร็จ:", err.message); 
  }
}

app.set('trust proxy', 1);

app.use(cors({
  origin: '*', 
  methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'],
  allowedHeaders: ['Content-Type', 'Authorization']
}));
app.use(express.json({ limit: '8mb' }));

// 🛡️ ระบบ Rate Limit ฝั่ง Backend (กันบอทยิงล็อกอิน/สมัครสมาชิก/เดาโค้ด/ยิงสลิปรัวๆ โดยลูกค้าไม่ต้องติ๊ก Captcha)
function createRateLimiter({ windowMs, max, message, keyPrefix }) {
  const store = new Map();

  // ล้างข้อมูลหมดอายุอัตโนมัติทุก 5 นาที กันหน่วยความจำเต็ม
  setInterval(() => {
    const now = Date.now();
    for (const [k, entry] of store.entries()) {
      if (now > entry.resetAt) store.delete(k);
    }
  }, 5 * 60 * 1000).unref();

  return (req, res, next) => {
    const ip = String(req.headers['x-forwarded-for'] || req.ip || 'unknown').split(',')[0].trim();
    const key = `${keyPrefix}:${ip}`;
    const now = Date.now();
    let entry = store.get(key);

    if (!entry || now > entry.resetAt) {
      entry = { count: 1, resetAt: now + windowMs };
      store.set(key, entry);
      return next();
    }

    entry.count += 1;
    if (entry.count > max) {
      const retrySec = Math.max(1, Math.ceil((entry.resetAt - now) / 1000));
      res.setHeader('Retry-After', String(retrySec));
      return res.status(429).json({
        success: false,
        message: message || `คุณส่งคำขอถี่เกินไป กรุณารอสักครู่ (${retrySec} วินาที) แล้วลองใหม่อีกครั้ง`
      });
    }
    return next();
  };
}

const authLimiter = createRateLimiter({
  windowMs: 15 * 60 * 1000,
  max: 15,
  keyPrefix: 'auth',
  message: '⚠️ พยายามเข้าสู่ระบบ/สมัครสมาชิกถี่เกินไป กรุณารอสักครู่แล้วลองใหม่'
});

const redeemSlipLimiter = createRateLimiter({
  windowMs: 10 * 60 * 1000,
  max: 20,
  keyPrefix: 'redeem_slip',
  message: '⚠️ ส่งคำขอตรวจโค้ด/สลิปถี่เกินไป กรุณารอสักครู่แล้วลองใหม่'
});

const orderLimiter = createRateLimiter({
  windowMs: 5 * 60 * 1000,
  max: 15,
  keyPrefix: 'order',
  message: '⚠️ กดสั่งซื้อถี่เกินไป กรุณารอสักครู่แล้วลองใหม่'
});

const apiGeneralLimiter = createRateLimiter({
  windowMs: 60 * 1000,
  max: 200,
  keyPrefix: 'api',
  message: '⚠️ มีการเชื่อมต่อถี่เกินไป กรุณารอสักครู่'
});

app.use('/api/', apiGeneralLimiter);
app.use('/api/auth/login', authLimiter);
app.use('/api/auth/signup', authLimiter);
app.use('/api/auth/forgot-password', authLimiter);
app.use('/api/auth/discord', authLimiter);
app.use('/api/refill/redeem-code', redeemSlipLimiter);
app.use('/api/coupons/validate', redeemSlipLimiter);
app.use('/api/refill/verify-slip', redeemSlipLimiter);
app.use('/api/orders', (req, res, next) => req.method === 'POST' ? orderLimiter(req, res, next) : next());

const upload = multer({ 
  storage: multer.memoryStorage(),
  limits: { fileSize: 5 * 1024 * 1024 }
});

mongoose.connect(process.env.MONGODB_URI || 'mongodb://localhost:27017/societyxshop', {
  useNewUrlParser: true,
  useUnifiedTopology: true
});

const userSchema = new mongoose.Schema({
  username: { type: String, unique: true, required: true },
  tag: { type: String, default: null },
  email: { type: String, unique: true, required: true },
  password: { type: String, required: true },
  discordId: { type: String, default: null, index: true },
  avatar: { type: String, default: null },
  balance: { type: Number, default: 0 },
  isAdmin: { type: Boolean, default: false }, 
  checkInDays: { type: Number, default: 0 },
  checkInCycle: { type: Number, default: 1 },
  totalCheckIns: { type: Number, default: 0 },
  lastCheckInDate: { type: String, default: null },
  resetCode: { type: String, default: null },
  resetCodeExpires: { type: Date, default: null },
  createdAt: { type: Date, default: Date.now }
});

// 🔥 Product Schema รองรับการปักหมุด และล็อคราคาที่แอดมินกำหนดเอง
const productSchema = new mongoose.Schema({
  name: String, 
  description: String, 
  category: String, 
  price: Number, 
  badge: String, 
  image: String,
  imagePosX: { type: Number, default: 50 },
  imagePosY: { type: Number, default: 50 },
  imageZoom: { type: Number, default: 1 },
  videoUrl: { type: String, default: '' },
  downloadUrl: { type: String, default: '' },
  soldCount: { type: Number, default: 0 },
  is499k: { type: Boolean, default: false }, 
  apiProductId: { type: String, default: null }, 
  apiStock: { type: Number, default: 0 },
  isXtraxia: { type: Boolean, default: false },
  xtraxiaProductId: { type: String, default: null },
  xtraxiaAvailable: { type: Boolean, default: true },
  xtraxiaVariants: [{
    id: { type: String, required: true },
    label: { type: String, default: '' },
    durationMinutes: { type: Number, default: null },
    costPrice: { type: Number, default: 0 },
    price: { type: Number, default: 0 },
    stock: { type: Number, default: null },
    available: { type: Boolean, default: true }
  }],
  costPrice: { type: Number, default: null },
  denuvo: { type: Boolean, default: false },
  isPinned: { type: Boolean, default: false }, // สำหรับปักหมุดเกมฮิต
  isCustomPrice: { type: Boolean, default: false } // ป้องกัน sync เขียนทับราคาที่แอดมินปรับเอง
});

const refillSchema = new mongoose.Schema({
  userId: mongoose.Schema.Types.ObjectId,
  amount: Number,
  status: { type: String, enum: ['pending', 'verified', 'failed'], default: 'pending' },
  slipImage: String,
  qrPayload: { type: String, default: null }, 
  date: { type: Date, default: Date.now }
});

const promoCodeSchema = new mongoose.Schema({
  code: { type: String, unique: true, required: true },
  bonusAmount: { type: Number, required: true },
  maxUses: { type: Number, default: 100 },
  usedCount: { type: Number, default: 0 },
  usedByUsers: [{ type: mongoose.Schema.Types.ObjectId, ref: 'User' }],
  expiresAt: { type: Date, default: null },
  isActive: { type: Boolean, default: true }
});

// 🎟️ โค้ดส่วนลดสินค้า (ใช้ได้กับสินค้าของร้านเท่านั้น ห้ามใช้กับ Steam Offline / Steam ไอดีเช่า)
const discountCouponSchema = new mongoose.Schema({
  code: { type: String, unique: true, required: true, uppercase: true, trim: true },
  discountType: { type: String, enum: ['percent', 'fixed'], default: 'percent' },
  discountValue: { type: Number, required: true },
  minPurchase: { type: Number, default: 0 },
  maxUses: { type: Number, default: 100 },
  usedCount: { type: Number, default: 0 },
  usedBy: [{ type: mongoose.Schema.Types.ObjectId, ref: 'User' }],
  expiresAt: { type: Date, required: true },
  isActive: { type: Boolean, default: true },
  createdAt: { type: Date, default: Date.now }
});

const announcementSchema = new mongoose.Schema({
  message: { type: String, required: true },
  type: { type: String, default: 'info' },
  isActive: { type: Boolean, default: true },
  createdAt: { type: Date, default: Date.now }
});

// 📣 Popup โปสเตอร์ต้อนรับหน้าแรก (รองรับหลายสไลด์ เปิด/ปิดและจัดการได้จากหน้าหลังบ้าน)
const sitePopupSlideSchema = new mongoose.Schema({
  title: { type: String, default: '' },
  message: { type: String, default: '' },
  imageUrl: { type: String, default: '' },
  imagePosX: { type: Number, default: 50 },
  imagePosY: { type: Number, default: 50 },
  imageZoom: { type: Number, default: 1 },
  couponCode: { type: String, default: '' },
  ctaText: { type: String, default: 'ดูหมวดหมู่' },
  ctaTarget: { type: String, default: 'shop' }
}, { _id: false });

const sitePopupSchema = new mongoose.Schema({
  key: { type: String, unique: true, default: 'main_popup' },
  enabled: { type: Boolean, default: false },
  slides: { type: [sitePopupSlideSchema], default: [] },
  title: { type: String, default: '' },
  message: { type: String, default: '' },
  imageUrl: { type: String, default: '' },
  imagePosX: { type: Number, default: 50 },
  imagePosY: { type: Number, default: 50 },
  imageZoom: { type: Number, default: 1 },
  couponCode: { type: String, default: '' },
  ctaText: { type: String, default: 'ดูหมวดหมู่' },
  ctaPage: { type: String, default: 'shop' },
  featuredProductIds: { type: [String], default: [] },
  updatedAt: { type: Date, default: Date.now }
});

const orderSchema = new mongoose.Schema({
  userId: mongoose.Schema.Types.ObjectId,
  orderCode: { type: String, unique: true, sparse: true, index: true },
  productId: { type: mongoose.Schema.Types.ObjectId, default: null },
  apiProductId: { type: String, default: null },
  is499k: { type: Boolean, default: false },
  isXtraxia: { type: Boolean, default: false },
  xtraxiaVariantId: { type: String, default: null },
  xtraxiaVariantLabel: { type: String, default: null },
  xtraxiaRef: { type: String, default: null },
  xtraxiaOrderStatus: { type: String, default: null },
  downloadUrl: { type: String, default: '' },
  costPrice: { type: Number, default: null },
  durationDays: { type: Number, default: null },
  requestedStartAt: { type: Date, default: null },
  requestedAccountId: { type: String, default: null },
  productName: String, price: Number, licenseKey: { type: String, default: null },
  apiOrderNo: { type: String, default: null },
  status: { type: String, enum: ['pending', 'pending_499k', 'pending_xtraxia', 'completed', 'refunded'], default: 'pending' },
  ticketClaimed: { type: Boolean, default: false },
  claimedAt: { type: Date, default: null },
  claimedByDiscordId: { type: String, default: null },
  claimedTicketId: { type: String, default: null },
  startAt: { type: Date, default: null },   // 🔥 เพิ่มเวลาเริ่มเช่า
  expiresAt: { type: Date, default: null }, // 🔥 เพิ่มเวลาหมดอายุ
  createdAt: { type: Date, default: Date.now }
});

const keySchema = new mongoose.Schema({
  productName: { type: String, default: 'CMD SOCIETY' },
  keyText: { type: String, required: true, unique: true },
  isUsed: { type: Boolean, default: false },
  usedBy: { type: String, default: null }
});

const User = mongoose.model('User', userSchema);
const Product = mongoose.model('Product', productSchema);
const Refill = mongoose.model('Refill', refillSchema);
const PromoCode = mongoose.model('PromoCode', promoCodeSchema);
const DiscountCoupon = mongoose.model('DiscountCoupon', discountCouponSchema);
const Announcement = mongoose.model('Announcement', announcementSchema);
const SitePopup = mongoose.model('SitePopup', sitePopupSchema);
const Order = mongoose.model('Order', orderSchema);
const Key = mongoose.model('Key', keySchema);

const verifyToken = (req, res, next) => {
  const token = req.headers.authorization?.split(' ')[1];
  if (!token) return res.status(401).json({ message: 'ไม่พบ token' });
  try {
    if (!JWT_SECRET) return res.status(500).json({ message: 'ระบบยังไม่ได้ตั้งค่า JWT_SECRET' });
    const decoded = jwt.verify(token, JWT_SECRET);
    req.userId = decoded.id;
    next();
  } catch (err) { res.status(401).json({ message: 'Token ไม่ถูกต้อง' }); }
};

const verifyAdmin = async (req, res, next) => {
  try {
    const user = await User.findById(req.userId);
    if (user && user.isAdmin) {
      return next();
    }
    res.status(403).json({ message: 'สิทธิ์ไม่เพียงพอ สำหรับแอดมินเท่านั้น' });
  } catch (err) {
    res.status(500).json({ message: 'Error checking admin status' });
  }
};

app.post('/api/admin/products/:id/pin', verifyToken, verifyAdmin, async (req, res) => {
  try {
    const product = await Product.findById(req.params.id);
    if (!product) return res.status(404).json({ message: 'ไม่พบสินค้า' });
    
    product.isPinned = !product.isPinned; // สลับสถานะ true/false
    await product.save();
    
    res.json({ success: true, message: `อัปเดตสถานะปักหมุดของเกม ${product.name} สำเร็จ!`, isPinned: product.isPinned });
  } catch (err) {
    res.status(500).json({ message: 'เกิดข้อผิดพลาดในการปักหมุด' });
  }
});

const transporter = nodemailer.createTransport({
  service: 'gmail',
  auth: {
    user: EMAIL_USER,
    pass: EMAIL_PASS
  }
});

const initialKeys = [
  "Societyx-y5qwbL", "Societyx-mynlCs", "Societyx-LX7FQd", "Societyx-IUMSgm", "Societyx-L7iN1O",
  "Societyx-PcZ0EN", "Societyx-Cy61xR", "Societyx-88dICw", "Societyx-JH50EE", "Societyx-gMkmn0",
  "Societyx-m8FuLf", "Societyx-bZ5Tox", "Societyx-c1MdYO", "Societyx-ExhhuK", "Societyx-7CMC17",
  "Societyx-xqesNN", "Societyx-Au15EP", "Societyx-DZofUT", "Societyx-mci1Bz", "Societyx-86KjT0",
  "Societyx-JMKZUH", "Societyx-x5tXSa", "Societyx-FdssEx", "Societyx-edfA2P", "Societyx-tjIIRK",
  "Societyx-XZBIkK", "Societyx-1qmqfH", "Societyx-B6Nv77", "Societyx-sDimT2", "Societyx-SodEaz",
  "Societyx-rkkrID", "Societyx-vxLb4Y", "Societyx-PQks30", "Societyx-cK2Jqm", "Societyx-x5sBVR",
  "Societyx-756VXk", "Societyx-c30lGU", "Societyx-D8jXDC", "Societyx-kZdPwM", "Societyx-nuWJ6W",
  "Societyx-JHf7HD", "Societyx-x1nKW8", "Societyx-mnX1Ui", "Societyx-APOrSF", "Societyx-u1tkyL",
  "Societyx-82ygPU", "Societyx-UElYS2", "Societyx-K20ORz", "Societyx-48zFSg", "Societyx-8FQvRs",
  "Societyx-yoeJ68", "Societyx-a7GmFW", "Societyx-26kb61", "Societyx-g9sBSG", "Societyx-rJ9Eq9",
  "Societyx-YVwcUD", "Societyx-mYmxsi", "Societyx-gHT9Bd", "Societyx-TGyHFZ", "Societyx-6iEEMS",
  "Societyx-YWXgbU", "Societyx-t2dgFv", "Societyx-uHmm6m", "Societyx-qLeNKT", "Societyx-lubbBe",
  "Societyx-0Nr4wp", "Societyx-KHwbcL", "Societyx-wM4OgX", "Societyx-h7On2b", "Societyx-E2iCc2",
  "Societyx-BVMQ4G", "Societyx-1F1d8h", "Societyx-fPKZJu", "Societyx-eT9GKR", "Societyx-cl3zrk",
  "Societyx-Inh0kX", "Societyx-vcr3sD", "Societyx-tXBZUr", "Societyx-VtmL45", "Societyx-pGZpid",
  "Societyx-ztInds", "Societyx-JLynYC", "Societyx-Rr3iLN", "Societyx-DBDWZt", "Societyx-evCe2S",
  "Societyx-OUoRvh", "Societyx-kdG5Fb", "Societyx-uSu4WO", "Societyx-AaJC7N", "Societyx-XLI2Gh",
  "Societyx-92An7i", "Societyx-HjevJ0", "Societyx-QqcYVC", "Societyx-dnECbZ", "Societyx-55Ur5m",
  "Societyx-cBu94w", "Societyx-uHZTew"
];

async function seedDatabaseKeys() {
  const count = await Key.countDocuments();
  if (count === 0) {
    await Key.insertMany(initialKeys.map(k => ({ productName: 'CMD SOCIETY', keyText: k })));
    console.log(`✅ เสกคีย์ CMD จำนวน ${initialKeys.length} อัน เรียบร้อย!`);
  }
}
seedDatabaseKeys();

function normalizeAmountText(line) {
  return String(line || '')
    .replace(/[Oo]/g, '0')
    .replace(/[Il|]/g, '1')
    .replace(/,/g, '')
    .trim();
}

function extractSlipAmountCandidates(text) {
  const lines = String(text || '').split(/\r?\n/);
  const candidates = [];
  for (const rawLine of lines) {
    const line = normalizeAmountText(rawLine);
    const matches = line.match(/\b(\d{1,6}\.\d{2})\b/g);
    if (matches) {
      for (const m of matches) {
        const num = parseFloat(m);
        if (Number.isFinite(num) && num > 0 && num <= 500000) {
          candidates.push(num);
        }
      }
    }
  }
  return candidates;
}

// 🛡️ ตรวจสอบสลิปฝั่ง Backend: เช็ก QR + ชื่อบัญชีร้าน + ยอดเงินตรงกัน (Multi-region OCR)
async function verifySlip(imageBuffer, expectedAmount) {
  try {
    const targetAmount = parseFloat(expectedAmount);
    if (!Number.isFinite(targetAmount) || targetAmount <= 0) {
      return { success: false, message: '❌ ยอดเงินที่ระบุไม่ถูกต้อง' };
    }

    const { data, info } = await sharp(imageBuffer).ensureAlpha().raw().toBuffer({ resolveWithObject: true });
    const qrCode = jsQR(new Uint8ClampedArray(data), info.width, info.height);
    if (!qrCode) return { success: false, message: '❌ ไม่พบ QR Code บนสลิป' };

    const meta = await sharp(imageBuffer).metadata();
    const width = meta.width || 1000;
    const height = meta.height || 1400;

    // 1. อ่านภาพเต็มเพื่อเช็กชื่อบัญชีร้าน + เก็บตัวเลขยอดเงิน
    const fullBuffer = await sharp(imageBuffer)
      .resize({ width: 1000 })
      .grayscale()
      .normalize()
      .toBuffer();

    const fullResult = await Tesseract.recognize(fullBuffer, 'tha+eng');
    const rawFullText = fullResult.data.text || '';
    const compactText = rawFullText.replace(/\s+/g, '').toLowerCase();

    const isMySlip = compactText.includes('8515') || compactText.includes('อภิวรรธน์') || compactText.includes('ภู่ถาวร');
    if (!isMySlip) {
      return { success: false, message: '❌ สลิปนี้ไม่ได้โอนเข้าบัญชีของร้านค้า' };
    }

    // 2. เช็กยอดเงินจากภาพเต็มก่อน + ครอปโซนกลาง (25%-70%) และโซนบน (0%-40%) แบบเว็บ Ticket
    let allCandidates = extractSlipAmountCandidates(rawFullText);
    let matchedAmount = allCandidates.find(c => Math.abs(c - targetAmount) <= 0.01);

    if (matchedAmount === undefined && height >= 200) {
      try {
        const midTop = Math.floor(height * 0.22);
        const midHeight = Math.max(100, Math.floor(height * 0.48));
        const midBuffer = await sharp(imageBuffer)
          .extract({ left: 0, top: midTop, width, height: Math.min(midHeight, height - midTop) })
          .resize({ width: 900 })
          .grayscale()
          .normalize()
          .toBuffer();
        const midRes = await Tesseract.recognize(midBuffer, 'eng');
        const midCands = extractSlipAmountCandidates(midRes.data.text);
        allCandidates = [...midCands, ...allCandidates];
        matchedAmount = midCands.find(c => Math.abs(c - targetAmount) <= 0.01);
      } catch (e) {}
    }

    if (matchedAmount === undefined && height >= 200) {
      try {
        const topHeight = Math.max(100, Math.floor(height * 0.40));
        const topBuffer = await sharp(imageBuffer)
          .extract({ left: 0, top: 0, width, height: Math.min(topHeight, height) })
          .resize({ width: 900 })
          .grayscale()
          .normalize()
          .toBuffer();
        const topRes = await Tesseract.recognize(topBuffer, 'eng');
        const topCands = extractSlipAmountCandidates(topRes.data.text);
        allCandidates = [...topCands, ...allCandidates];
        matchedAmount = topCands.find(c => Math.abs(c - targetAmount) <= 0.01);
      } catch (e) {}
    }

    if (matchedAmount === undefined) {
      if (allCandidates.length > 0) {
        return {
          success: false,
          message: `❌ ยอดเงินในสลิป (฿${allCandidates[0].toFixed(2)}) ไม่ตรงกับยอดที่ระบุ (฿${targetAmount.toFixed(2)})`
        };
      }
      return {
        success: false,
        message: '❌ ไม่สามารถอ่านยอดเงินจากสลิปได้ กรุณาอัปโหลดรูปสลิปที่คมชัดเต็มใบ'
      };
    }

    return { success: true, payload: qrCode.data, amount: targetAmount };
  } catch (err) {
    return { success: false, message: 'ระบบอ่านสลิปขัดข้อง โปรดลองรูปสลิปที่ชัดเจนขึ้น' };
  }
}
app.post('/api/auth/signup', async (req, res) => {
  try {
    const { username, email, password } = req.body;
    const hashedPassword = await bcrypt.hash(password, 10);
    const tag = Math.floor(1000 + Math.random() * 9000).toString();
    const newUser = new User({ username, tag, email, password: hashedPassword });
    await newUser.save();

    sendDiscordAlert("✨ สมาชิกใหม่เข้าร่วมร้าน!", `**Username:** ${username}#${tag}\n**Email:** ${email}`, 3066993);

    const token = jwt.sign({ id: newUser._id }, JWT_SECRET);
    res.json({ token, user: newUser });
  } catch (err) { res.status(500).json({ message: 'เกิดข้อผิดพลาดในการสมัครสมาชิก (อาจมีชื่อซ้ำ)' }); }
});

app.post('/api/auth/login', async (req, res) => {
  try {
    const { username, password } = req.body;
    const user = await User.findOne({ username });
    if (!user || !(await bcrypt.compare(password, user.password))) return res.status(400).json({ message: 'ข้อมูลไม่ถูกต้อง' });
    const token = jwt.sign({ id: user._id }, JWT_SECRET);
    res.json({ token, user });
  } catch (err) { res.status(500).json({ message: 'เกิดข้อผิดพลาดในการเข้าสู่ระบบ' }); }
});

// 🔐 เข้าสู่ระบบ / สมัครสมาชิกผ่าน Discord OAuth2 (ตรวจสอบ accessToken ฝั่ง Server ผ่าน Vercel Relay)
app.post('/api/auth/discord', async (req, res) => {
  try {
    const accessToken = (req.body && typeof req.body.accessToken === 'string') ? req.body.accessToken.trim() : '';
    if (!accessToken || accessToken.length < 10) {
      return res.status(400).json({ message: 'ไม่พบ Discord Access Token' });
    }

    let discordUser = null;
    try {
      const relayRes = await fetch('https://www.societyxshop.in.th/api/discord-me', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ accessToken })
      });
      if (relayRes.ok) {
        discordUser = await relayRes.json();
      }
    } catch (relayErr) {
      console.log('Discord relay fallback:', relayErr.message);
    }

    if (!discordUser || !discordUser.id) {
      const directRes = await fetch('https://discord.com/api/users/@me', {
        headers: { Authorization: `Bearer ${accessToken}` }
      });
      if (directRes.ok) {
        discordUser = await directRes.json();
      }
    }

    if (!discordUser || !discordUser.id) {
      return res.status(401).json({ message: 'ยืนยันตัวตน Discord ไม่สำเร็จ กรุณาลองใหม่อีกครั้ง' });
    }

    const avatarUrl = discordUser.avatar
      ? `https://cdn.discordapp.com/avatars/${discordUser.id}/${discordUser.avatar}.png`
      : null;

    let user = await User.findOne({ discordId: String(discordUser.id) });

    if (!user && discordUser.email) {
      const existingByEmail = await User.findOne({ email: String(discordUser.email).trim() });
      if (existingByEmail) {
        existingByEmail.discordId = String(discordUser.id);
        if (avatarUrl) existingByEmail.avatar = avatarUrl;
        await existingByEmail.save();
        user = existingByEmail;
      }
    }

    if (!user) {
      const baseName = String(discordUser.username || discordUser.global_name || `user_${discordUser.id.slice(-5)}`)
        .replace(/[^a-zA-Z0-9._-]/g, '')
        .slice(0, 20) || `discord_${discordUser.id.slice(-5)}`;

      let finalUsername = baseName;
      let attempts = 0;
      while (await User.findOne({ username: finalUsername }) && attempts < 10) {
        finalUsername = `${baseName}_${Math.floor(100 + Math.random() * 900)}`;
        attempts++;
      }

      const finalEmail = discordUser.email
        ? String(discordUser.email).trim()
        : `discord_${discordUser.id}@discord.societyxshop.in.th`;

      const randomPass = crypto.randomBytes(24).toString('hex');
      const hashedPassword = await bcrypt.hash(randomPass, 10);
      const randomTag = Math.floor(1000 + Math.random() * 9000).toString();

      user = new User({
        username: finalUsername,
        tag: randomTag,
        email: finalEmail,
        password: hashedPassword,
        discordId: String(discordUser.id),
        avatar: avatarUrl
      });
      await user.save();

      sendDiscordAlert(
        "🎉 สมาชิกใหม่เข้าสู่ระบบด้วย Discord!",
        `**ชื่อผู้ใช้:** ${user.username}#${user.tag}\n**Discord ID:** ${discordUser.id}\n**อีเมล:** ${user.email}`,
        5793266
      );
    } else if (avatarUrl && user.avatar !== avatarUrl) {
      user.avatar = avatarUrl;
      await user.save();
    }

    const token = jwt.sign({ id: user._id }, JWT_SECRET);
    const safeUser = user.toObject();
    delete safeUser.password;

    res.json({ token, user: safeUser });
  } catch (err) {
    console.error('❌ Discord auth error:', err.message);
    res.status(500).json({ message: 'เกิดข้อผิดพลาดในการเข้าสู่ระบบด้วย Discord' });
  }
});

app.post('/api/auth/forgot-password', async (req, res) => {
  try {
    const { email } = req.body;
    const cleanEmail = (email || '').trim();
    if (!cleanEmail) return res.status(400).json({ message: 'กรุณากรอกอีเมล' });

    const user = await User.findOne({ email: cleanEmail });
    if (!user) return res.status(400).json({ message: 'ไม่พบอีเมลนี้ในระบบ' });

    sendDiscordAlert(
      "🔐 มีคำขอรีเซ็ตรหัสผ่าน!",
      `**ผู้ใช้:** ${user.username}#${user.tag || '0000'}\n**อีเมล:** ${user.email}\n👉 เข้าไปกดปุ่ม **🔑 รีเซ็ตรหัสผ่าน** ให้ลูกค้าในหน้า **จัดการหลังบ้าน** ได้เลยครับ`,
      16766720
    );

    res.json({
      success: true,
      message: 'ส่งคำขอถึงแอดมินแล้ว! กรุณาทัก Discord เพื่อรับรหัสผ่านใหม่จากแอดมิน'
    });
  } catch (err) {
    res.status(500).json({ message: 'เกิดข้อผิดพลาดในการส่งคำขอ' });
  }
});

app.post('/api/auth/reset-password', async (req, res) => {
  try {
    const { email, otp, newPassword } = req.body;
    const user = await User.findOne({ email, resetCode: otp, resetCodeExpires: { $gt: Date.now() } });
    if (!user) return res.status(400).json({ message: 'รหัส OTP ไม่ถูกต้อง หรือหมดอายุแล้ว' });

    user.password = await bcrypt.hash(newPassword, 10);
    user.resetCode = null; 
    user.resetCodeExpires = null;
    await user.save();

    res.json({ success: true, message: 'เปลี่ยนรหัสผ่านสำเร็จ! กรุณาเข้าสู่ระบบใหม่' });
  } catch (err) { res.status(500).json({ message: 'เกิดข้อผิดพลาดในการเปลี่ยนรหัสผ่าน' }); }
});

app.get('/api/auth/profile', verifyToken, async (req, res) => {
  const user = await User.findById(req.userId).select('-password');
  res.json(user);
});

// ==========================================
// 📅 ระบบเช็กอินรายวัน 7 วัน (Daily Login Rewards — เวลาไทย UTC+7 + กันปั๊ม IP)
// ==========================================
const CHECKIN_REWARDS = [
  { day: 1, reward: 2, label: '2 เครดิต' },
  { day: 2, reward: 0, label: 'สะสมวัน' },
  { day: 3, reward: 0, label: 'สะสมวัน' },
  { day: 4, reward: 3, label: '3 เครดิต' },
  { day: 5, reward: 0, label: 'สะสมวัน' },
  { day: 6, reward: 0, label: 'สะสมวัน' },
  { day: 7, reward: 5, label: '5 เครดิต' }
];

const dailyCheckInIpMap = new Map(); // key: ip -> YYYY-MM-DD (Thai)

function getThailandDateString() {
  const now = new Date();
  const thaiMs = now.getTime() + (7 * 60 * 60 * 1000);
  const d = new Date(thaiMs);
  const yyyy = d.getUTCFullYear();
  const mm = String(d.getUTCMonth() + 1).padStart(2, '0');
  const dd = String(d.getUTCDate()).padStart(2, '0');
  return `${yyyy}-${mm}-${dd}`;
}

app.get('/api/checkin/status', verifyToken, async (req, res) => {
  try {
    const user = await User.findById(req.userId).select('checkInDays checkInCycle totalCheckIns lastCheckInDate balance').lean();
    if (!user) return res.status(404).json({ message: 'ไม่พบผู้ใช้งาน' });

    const todayThai = getThailandDateString();
    const checkedInToday = user.lastCheckInDate === todayThai;
    const rawDays = Number(user.checkInDays || 0);
    const displayDays = (!checkedInToday && rawDays >= 7) ? 0 : rawDays;
    const nextDay = displayDays >= 7 ? 1 : displayDays + 1;

    res.json({
      todayThai,
      checkInDays: displayDays,
      checkInCycle: Number(user.checkInCycle || 1),
      totalCheckIns: Number(user.totalCheckIns || 0),
      checkedInToday,
      nextDay,
      rewards: CHECKIN_REWARDS
    });
  } catch (err) {
    res.status(500).json({ message: 'ดึงข้อมูลเช็กอินไม่สำเร็จ' });
  }
});

app.post('/api/checkin/claim', verifyToken, async (req, res) => {
  try {
    const user = await User.findById(req.userId);
    if (!user) return res.status(404).json({ message: 'ไม่พบผู้ใช้งาน' });

    const todayThai = getThailandDateString();
    if (user.lastCheckInDate === todayThai) {
      return res.status(400).json({ message: 'วันนี้คุณเช็กอินไปแล้ว กลับมาเช็กอินใหม่พรุ่งนี้นะครับ!' });
    }

    const clientIp = String(req.headers['x-forwarded-for'] || req.ip || 'unknown').split(',')[0].trim();
    if (!user.isAdmin && clientIp !== 'unknown' && dailyCheckInIpMap.get(clientIp) === todayThai) {
      return res.status(429).json({ message: '⚠️ เครื่อง/อินเทอร์เน็ตนี้เช็กอินรับสิทธิ์ไปแล้ววันนี้ (จำกัด 1 บัญชี/วัน)' });
    }

    let currentDays = Number(user.checkInDays || 0);
    let currentCycle = Number(user.checkInCycle || 1);
    if (currentDays >= 7) {
      currentDays = 0;
      currentCycle += 1;
    }

    const claimedDay = currentDays + 1;
    const rewardObj = CHECKIN_REWARDS[claimedDay - 1] || { day: claimedDay, reward: 0, label: 'สะสมวัน' };
    const rewardAmount = Number(rewardObj.reward || 0);

    user.checkInDays = claimedDay;
    user.checkInCycle = currentCycle;
    user.totalCheckIns = Number(user.totalCheckIns || 0) + 1;
    user.lastCheckInDate = todayThai;
    if (rewardAmount > 0) {
      user.balance = Number(user.balance || 0) + rewardAmount;
    }
    await user.save();

    if (!user.isAdmin && clientIp !== 'unknown') {
      dailyCheckInIpMap.set(clientIp, todayThai);
    }

    if (rewardAmount > 0) {
      sendDiscordAlert(
        "📅 เช็กอินรายวันรับเครดิตฟรี!",
        `**ผู้ใช้:** ${user.username}#${user.tag || '0000'}\n**เช็กอิน:** วันที่ ${claimedDay}/7 (รอบที่ ${currentCycle})\n**ได้รับเครดิต:** +฿${rewardAmount}\n**ยอดเงินปัจจุบัน:** ฿${user.balance.toFixed(2)}`,
        16766720
      );
    }

    res.json({
      success: true,
      day: claimedDay,
      reward: rewardAmount,
      newBalance: user.balance,
      checkInDays: claimedDay,
      checkInCycle: currentCycle,
      totalCheckIns: user.totalCheckIns,
      checkedInToday: true,
      nextDay: claimedDay >= 7 ? 1 : claimedDay + 1,
      rewards: CHECKIN_REWARDS,
      message: rewardAmount > 0
        ? `🎉 เช็กอินวันที่ ${claimedDay}/7 สำเร็จ! รับเครดิตฟรี +฿${rewardAmount} เข้ากระเป๋าแล้ว`
        : `✓ เช็กอินสะสมวันที่ ${claimedDay}/7 สำเร็จ! กลับมาสะสมต่อพรุ่งนี้นะครับ`
    });
  } catch (err) {
    res.status(500).json({ message: 'เช็กอินไม่สำเร็จ กรุณาลองใหม่' });
  }
});

// ✅ เปิดขายสินค้า XTRAXIA ตามปกติ (ตั้งเป็น true หากต้องการพักขายชั่วคราว)
const XTRAXIA_TEMP_OUT_OF_STOCK = false;
const XTRAXIA_DEFAULT_LOADER_URL = 'https://loader-xtraxia1.vercel.app/';
// 📌 รายการสินค้า XTRAXIA ที่ร้านเลือกเก็บไว้เท่านั้น (บันทึก ณ 2026-12-27 — ห้ามดึงตัวอื่นที่ลบไปแล้วกลับมา)
const XTRAXIA_ALLOWED_IDS = new Set([
  'cmxvlmol202ohu8gcrxb44ac5', // Valorant | ONE CLICK ปลดแบน
  'cmxvl5i3h02nqu8gc5ghwlsc3', // ROBLOX | Roblox External
  'cmxvj6xvy0203u8gce8pllvuf'  // เกมอื่นๆ | PUBG (ฟังก์ชั่นเต็มระบบ)
]);
const XTRAXIA_ONECLICK_URL = 'https://www.mediafire.com/file/2u46xkcxz8p817v/ONECLICK.licensed_%25284%2529.rar/file';
const XTRAXIA_ROBLOX_EXT_URL = 'https://www.mediafire.com/file/0q1w8ckoydyu6u5/Roblox+external.rar/file';

function getXtraxiaDownloadOverride(name) {
  const n = String(name || '').toLowerCase();
  if (/one\s*click|ปลดแบน/.test(n)) return XTRAXIA_ONECLICK_URL;
  if (/roblox\s*external/.test(n)) return XTRAXIA_ROBLOX_EXT_URL;
  return '';
}

// ⏸️ สินค้า XTRAXIA ที่พักขายชั่วคราว (ลบ ID ออกเพื่อเปิดขายคืนพร้อมสต็อกจริงทันที)
const XTRAXIA_PAUSED_PRODUCT_IDS = new Set([
  'cmxvj6xvy0203u8gce8pllvuf'  // เกมอื่นๆ | PUBG (ฟังก์ชั่นเต็มระบบ)
]);

// 🔥 อัปเดตให้รองรับสต็อกของ 499K และ XTRAXIA ด้วย
function computeXtraxiaProductStock(p) {
  if (XTRAXIA_TEMP_OUT_OF_STOCK) return 0;
  if (!p || p.xtraxiaAvailable === false) return 0;
  if (p.xtraxiaProductId && XTRAXIA_PAUSED_PRODUCT_IDS.has(String(p.xtraxiaProductId))) return 0;
  const variants = Array.isArray(p.xtraxiaVariants) ? p.xtraxiaVariants : [];
  const activeVariants = variants.filter(v => v && v.available !== false);
  if (activeVariants.length === 0) return 0;
  if (activeVariants.some(v => v.stock === null || v.stock === undefined)) return 'unlimited';
  return activeVariants.reduce((sum, v) => sum + Math.max(0, parseInt(v.stock, 10) || 0), 0);
}

app.get('/api/products', async (req, res) => {
  try {
    const products = await Product.find().lean(); 
    const availableKeys = await Key.find({ isUsed: false });

    const productsWithStock = products.map(p => {
      if (p.is499k) {
        return { ...p, stock: p.apiStock }; // แสดงสต็อกตรงๆ จาก 499K
      }
      if (p.isXtraxia) {
        return { ...p, stock: computeXtraxiaProductStock(p) }; // แสดงสต็อกรวมจาก XTRAXIA
      }
      if (p.name && p.name.toUpperCase().includes('CMD')) {
        const stockCount = availableKeys.filter(k => k.productName === p.name).length;
        return { ...p, stock: stockCount }; 
      }
      return { ...p, stock: 'unlimited' };
    });

    res.json(productsWithStock);
  } catch (err) { res.status(500).json({ message: 'Error loading products' }); }
});

// ==========================================
// 📦 จัดการสินค้า (Product Management - ปรับราคา / แก้ไข / ลบสินค้า)
// ==========================================

// 📌 ดึงข้อมูลสินค้ารายชิ้น (พร้อมคำนวณ Stock)
app.get('/api/products/:id', async (req, res) => {
  try {
    const product = await Product.findById(req.params.id).lean();
    if (!product) return res.status(404).json({ message: 'ไม่พบสินค้า' });

    if (product.is499k) {
      product.stock = product.apiStock;
    } else if (product.isXtraxia) {
      product.stock = computeXtraxiaProductStock(product);
    } else if (product.name && product.name.toUpperCase().includes('CMD')) {
      const stockCount = await Key.countDocuments({ productName: product.name, isUsed: false });
      product.stock = stockCount;
    } else {
      product.stock = 'unlimited';
    }

    res.json(product);
  } catch (err) {
    if (err.name === 'CastError') return res.status(400).json({ message: 'รหัสสินค้า (Product ID) ไม่ถูกต้อง' });
    res.status(500).json({ message: 'เกิดข้อผิดพลาดในการดึงข้อมูลสินค้า' });
  }
});

// 📌 ปรับเปลี่ยนราคาสินค้าโดยเฉพาะ (Admin)
const handleUpdateProductPrice = async (req, res) => {
  try {
    const rawPrice = req.body.price !== undefined ? req.body.price : req.body.newPrice;
    if (rawPrice === undefined || isNaN(parseFloat(rawPrice)) || parseFloat(rawPrice) < 0) {
      return res.status(400).json({ message: 'กรุณาระบุราคาที่ถูกต้อง (ต้องเป็นตัวเลขและไม่ต่ำกว่า 0)' });
    }

    const product = await Product.findById(req.params.id);
    if (!product) return res.status(404).json({ message: 'ไม่พบสินค้า' });

    const oldPrice = product.price;
    const newNumPrice = parseFloat(rawPrice);
    product.price = newNumPrice;
    product.isCustomPrice = true; // ล็อคราคาไว้ ไม่ให้ sync เขียนทับอัตโนมัติ

    if (product.isXtraxia && Array.isArray(product.xtraxiaVariants) && product.xtraxiaVariants.length > 0) {
      const targetVarId = req.body.variantId ? String(req.body.variantId) : null;
      const targetVar = targetVarId
        ? product.xtraxiaVariants.find(v => String(v.id) === targetVarId)
        : (product.xtraxiaVariants.find(v => v.available !== false) || product.xtraxiaVariants[0]);
      if (targetVar) {
        targetVar.price = newNumPrice;
      }
      const activeVars = product.xtraxiaVariants.filter(v => v.available !== false);
      const pool = activeVars.length > 0 ? activeVars : product.xtraxiaVariants;
      if (pool.length > 0) {
        product.price = Math.min(...pool.map(v => Number(v.price) || 0));
      }
    }

    await product.save();

    sendDiscordAlert("🏷️ มีการเปลี่ยนราคาสินค้า!", `**สินค้า:** ${product.name}\n**ราคาเดิม:** ฿${oldPrice}\n**ราคาใหม่:** ฿${product.price}`, 3447003);
    io.emit('productPriceUpdated', { productId: product._id, name: product.name, oldPrice, newPrice: product.price });
    io.emit('productUpdated', product);

    res.json({
      success: true,
      message: `ปรับราคา ${product.name} จาก ฿${oldPrice} เป็น ฿${product.price} สำเร็จ!`,
      oldPrice,
      newPrice: product.price,
      product
    });
  } catch (err) {
    if (err.name === 'CastError') return res.status(400).json({ message: 'รหัสสินค้า (Product ID) ไม่ถูกต้อง' });
    res.status(500).json({ message: 'เกิดข้อผิดพลาดในการปรับเปลี่ยนราคา: ' + err.message });
  }
};
app.put('/api/admin/products/:id/price', verifyToken, verifyAdmin, handleUpdateProductPrice);
app.patch('/api/admin/products/:id/price', verifyToken, verifyAdmin, handleUpdateProductPrice);
app.post('/api/admin/products/:id/price', verifyToken, verifyAdmin, handleUpdateProductPrice);

// 📌 อัปเดตข้อมูลสินค้าทั้งหมด / รายฟิลด์ รวมถึงราคา (Admin)
const handleUpdateProduct = async (req, res) => {
  try {
    const product = await Product.findById(req.params.id);
    if (!product) return res.status(404).json({ message: 'ไม่พบสินค้า' });

    const { name, description, category, price, newPrice, badge, image, imagePosX, imagePosY, imageZoom, videoUrl, downloadUrl, apiStock, isPinned, denuvo, is499k, xtraxiaVariants } = req.body;

    const targetPrice = price !== undefined ? price : newPrice;
    let priceChanged = false;
    let oldPrice = product.price;

    if (product.isXtraxia && Array.isArray(xtraxiaVariants) && xtraxiaVariants.length > 0 && Array.isArray(product.xtraxiaVariants)) {
      const priceMap = new Map(xtraxiaVariants.map(v => [String(v.id), parseFloat(v.price)]));
      for (const v of product.xtraxiaVariants) {
        const updatedP = priceMap.get(String(v.id));
        if (updatedP !== undefined && !isNaN(updatedP) && updatedP >= 0) {
          if (Number(v.price) !== updatedP) priceChanged = true;
          v.price = updatedP;
        }
      }
      const activeVars = product.xtraxiaVariants.filter(v => v.available !== false);
      const pool = activeVars.length > 0 ? activeVars : product.xtraxiaVariants;
      if (pool.length > 0) {
        product.price = Math.min(...pool.map(v => Number(v.price) || 0));
      }
      product.isCustomPrice = true;
    } else if (targetPrice !== undefined) {
      if (isNaN(parseFloat(targetPrice)) || parseFloat(targetPrice) < 0) {
        return res.status(400).json({ message: 'กรุณากรอกราคาที่ถูกต้อง (ต้องเป็นตัวเลขและไม่ต่ำกว่า 0)' });
      }
      const parsedTarget = parseFloat(targetPrice);
      product.price = parsedTarget;
      product.isCustomPrice = true;
      priceChanged = true;
      if (product.isXtraxia && Array.isArray(product.xtraxiaVariants) && product.xtraxiaVariants.length > 0) {
        const firstActive = product.xtraxiaVariants.find(v => v.available !== false) || product.xtraxiaVariants[0];
        if (firstActive) firstActive.price = parsedTarget;
      }
    }

    if (name !== undefined) product.name = name.trim();
    if (description !== undefined) product.description = description;
    if (category !== undefined) product.category = category;
    if (badge !== undefined) product.badge = badge;
    if (image !== undefined) product.image = image;
    if (imagePosX !== undefined && !isNaN(parseFloat(imagePosX))) product.imagePosX = Math.max(0, Math.min(100, parseFloat(imagePosX)));
    if (imagePosY !== undefined && !isNaN(parseFloat(imagePosY))) product.imagePosY = Math.max(0, Math.min(100, parseFloat(imagePosY)));
    if (imageZoom !== undefined && !isNaN(parseFloat(imageZoom))) product.imageZoom = Math.max(1, Math.min(2.5, parseFloat(imageZoom)));
    if (videoUrl !== undefined) product.videoUrl = String(videoUrl || '').trim();
    if (downloadUrl !== undefined) product.downloadUrl = String(downloadUrl || '').trim();
    if (apiStock !== undefined) product.apiStock = parseInt(apiStock) || 0;
    if (isPinned !== undefined) product.isPinned = Boolean(isPinned);
    if (denuvo !== undefined) product.denuvo = Boolean(denuvo);
    if (is499k !== undefined) product.is499k = Boolean(is499k);

    await product.save();

    let alertDesc = `**สินค้า:** ${product.name}\n**ราคา:** ฿${product.price}`;
    if (priceChanged) alertDesc += ` *(เดิม ฿${oldPrice})*`;
    sendDiscordAlert("✏️ มีการแก้ไขข้อมูลสินค้า!", alertDesc, 3447003);

    io.emit('productUpdated', product);
    if (priceChanged) {
      io.emit('productPriceUpdated', { productId: product._id, name: product.name, oldPrice, newPrice: product.price });
    }

    res.json({
      success: true,
      message: `อัปเดตข้อมูลสินค้า ${product.name} สำเร็จ!`,
      product
    });
  } catch (err) {
    if (err.name === 'CastError') return res.status(400).json({ message: 'รหัสสินค้า (Product ID) ไม่ถูกต้อง' });
    res.status(500).json({ message: 'เกิดข้อผิดพลาดในการอัปเดตสินค้า: ' + err.message });
  }
};
app.put('/api/admin/products/:id', verifyToken, verifyAdmin, handleUpdateProduct);
app.patch('/api/admin/products/:id', verifyToken, verifyAdmin, handleUpdateProduct);
app.put('/api/products/:id', verifyToken, verifyAdmin, handleUpdateProduct);
app.patch('/api/products/:id', verifyToken, verifyAdmin, handleUpdateProduct);

// 📌 ลบสินค้าออกจากระบบ (Admin)
const handleDeleteProduct = async (req, res) => {
  try {
    const product = await Product.findById(req.params.id);
    if (!product) return res.status(404).json({ message: 'ไม่พบสินค้าที่ต้องการลบ' });

    await Product.findByIdAndDelete(req.params.id);

    // 🔥 จำรหัสสินค้า XTRAXIA ที่แอดมินลบออก เพื่อไม่ให้ระบบซิงค์ดึงกลับมาอีก
    if (product.isXtraxia && product.xtraxiaProductId) {
      try {
        await SitePopup.findOneAndUpdate(
          { key: 'deleted_xtraxia_ids' },
          {
            $addToSet: { featuredProductIds: String(product.xtraxiaProductId) },
            $set: { updatedAt: new Date() }
          },
          { upsert: true }
        );
      } catch (e) {
        console.warn('⚠️ Save deleted_xtraxia_ids warning:', e.message);
      }
    }

    sendDiscordAlert("🗑️ ลบสินค้าออกจากระบบ!", `**สินค้า:** ${product.name}\n**หมวดหมู่:** ${product.category || '-'}\n**ราคาเดิม:** ฿${product.price}`, 15158332);
    io.emit('productDeleted', { productId: product._id, name: product.name });

    res.json({
      success: true,
      message: `ลบสินค้า ${product.name} ออกจากระบบเรียบร้อยแล้ว!`,
      deletedId: req.params.id,
      deletedProduct: {
        _id: product._id,
        name: product.name
      }
    });
  } catch (err) {
    if (err.name === 'CastError') return res.status(400).json({ message: 'รหัสสินค้า (Product ID) ไม่ถูกต้อง' });
    res.status(500).json({ message: 'เกิดข้อผิดพลาดในการลบสินค้า: ' + err.message });
  }
};
app.delete('/api/admin/products/:id', verifyToken, verifyAdmin, handleDeleteProduct);
app.delete('/api/products/:id', verifyToken, verifyAdmin, handleDeleteProduct);
app.post('/api/admin/products/:id/delete', verifyToken, verifyAdmin, handleDeleteProduct);

// 📌 เพิ่มสินค้าใหม่เข้าระบบ (Admin)
const handleCreateProduct = async (req, res) => {
  try {
    const { name, description, category, price, badge, image, imagePosX, imagePosY, imageZoom, videoUrl, downloadUrl, isPinned, is499k, apiProductId, apiStock, denuvo } = req.body;
    if (!name || price === undefined || isNaN(parseFloat(price)) || parseFloat(price) < 0) {
      return res.status(400).json({ message: 'กรุณากรอกชื่อสินค้าและราคาที่ถูกต้อง (ต้องเป็นตัวเลขและไม่ต่ำกว่า 0)' });
    }

    const newProduct = new Product({
      name: name.trim(),
      description: description || '',
      category: category || 'ทั่วไป',
      price: parseFloat(price),
      badge: badge || '',
      image: image || '/images/5.jpg',
      imagePosX: imagePosX !== undefined && !isNaN(parseFloat(imagePosX)) ? Math.max(0, Math.min(100, parseFloat(imagePosX))) : 50,
      imagePosY: imagePosY !== undefined && !isNaN(parseFloat(imagePosY)) ? Math.max(0, Math.min(100, parseFloat(imagePosY))) : 50,
      imageZoom: imageZoom !== undefined && !isNaN(parseFloat(imageZoom)) ? Math.max(1, Math.min(2.5, parseFloat(imageZoom))) : 1,
      videoUrl: String(videoUrl || '').trim(),
      downloadUrl: String(downloadUrl || '').trim(),
      isPinned: Boolean(isPinned),
      is499k: Boolean(is499k),
      apiProductId: apiProductId || null,
      apiStock: parseInt(apiStock) || 0,
      denuvo: Boolean(denuvo),
      isCustomPrice: true
    });

    await newProduct.save();

    sendDiscordAlert("✨ เพิ่มสินค้าใหม่เข้าร้าน!", `**สินค้า:** ${newProduct.name}\n**หมวดหมู่:** ${newProduct.category}\n**ราคา:** ฿${newProduct.price}`, 65280);
    io.emit('productCreated', newProduct);

    res.status(201).json({
      success: true,
      message: `เพิ่มสินค้า ${newProduct.name} เรียบร้อยแล้ว!`,
      product: newProduct
    });
  } catch (err) {
    res.status(500).json({ message: 'เกิดข้อผิดพลาดในการเพิ่มสินค้า: ' + err.message });
  }
};
app.post('/api/admin/products', verifyToken, verifyAdmin, handleCreateProduct);
app.post('/api/products', verifyToken, verifyAdmin, handleCreateProduct);

app.post('/api/refill/generate-qr', verifyToken, async (req, res) => {
  try {
    const { amount } = req.body;
    if (!amount || amount <= 0) return res.status(400).json({ message: 'ยอดเงินไม่ถูกต้อง' });
    const promptPayID = "0930078515"; 
    const payload = generatePayload(promptPayID, { amount: parseFloat(amount) });
    const qrImage = await qrcode.toDataURL(payload);
    res.json({ success: true, qrImage: qrImage, amount: amount });
  } catch (err) { res.status(500).json({ message: 'สร้าง QR Code ไม่สำเร็จ' }); }
});

app.post('/api/refill/verify', verifyToken, upload.single('slip'), async (req, res) => {
  try {
    if (!req.file) return res.status(400).json({ message: 'ไม่พบไฟล์รูปภาพ' });
    const expectedAmount = req.body.amount; 
    
    const slipResult = await verifySlip(req.file.buffer, expectedAmount);
    if (!slipResult.success) return res.status(400).json({ message: slipResult.message });

    const existingSlip = await Refill.findOne({ qrPayload: slipResult.payload, status: 'verified' });
    if (existingSlip) return res.status(400).json({ message: '❌ สลิปนี้ถูกใช้งานไปแล้ว!' });

    const amount = slipResult.amount; 
    const user = await User.findById(req.userId);
    user.balance += amount;
    await user.save();

    const refill = new Refill({ userId: req.userId, amount: amount, status: 'verified', qrPayload: slipResult.payload, slipImage: 'uploaded' });
    await refill.save();

    sendDiscordAlert("💰 มีการโอนเงินเข้าสู่ระบบ!", `**ผู้ใช้:** ${user.username}#${user.tag || '0000'}\n**ยอดเงิน:** ฿${amount.toFixed(2)}\n**ยอดเงินคงเหลือปัจจุบัน:** ฿${user.balance.toFixed(2)}`, 3447003);

    res.json({ success: true, newBalance: user.balance, message: `เติมเงินสำเร็จ! ยอด ${amount} บาท` });
  } catch (err) { res.status(500).json({ message: 'เกิดข้อผิดพลาดในการเติมเงิน' }); }
});

// ==========================================
// 📱 ระบบส่งสลิปผ่านมือถือด้วย QR Code (Mobile Slip Upload Session)
// ==========================================
const mobileRefillSessions = new Map();

function cleanupMobileSessions() {
  const now = Date.now();
  for (const [id, s] of mobileRefillSessions.entries()) {
    if (s.expiresAt < now) mobileRefillSessions.delete(id);
  }
}

app.post('/api/refill/mobile-session', verifyToken, async (req, res) => {
  try {
    cleanupMobileSessions();
    const crypto = require('crypto');
    const amount = parseFloat(req.body.amount);
    if (!Number.isFinite(amount) || amount <= 0) {
      return res.status(400).json({ message: 'กรุณาระบุยอดเงินที่ถูกต้อง' });
    }
    const user = await User.findById(req.userId).select('username tag');
    if (!user) return res.status(404).json({ message: 'ไม่พบผู้ใช้งาน' });

    const sessionId = crypto.randomBytes(12).toString('hex');
    const expiresAt = Date.now() + 15 * 60 * 1000; // 15 นาที
    const uploadUrl = `https://www.societyxshop.in.th/mobile-slip.html?session=${sessionId}`;
    const qrImage = await qrcode.toDataURL(uploadUrl, { width: 320, margin: 2 });

    mobileRefillSessions.set(sessionId, {
      sessionId,
      userId: String(user._id),
      username: user.username,
      tag: user.tag || '0000',
      amount,
      status: 'waiting',
      message: '',
      newBalance: null,
      expiresAt
    });

    res.json({ success: true, sessionId, uploadUrl, qrImage, amount, expiresAt });
  } catch (err) {
    res.status(500).json({ message: 'ไม่สามารถสร้างลิงก์ส่งสลิปผ่านมือถือได้' });
  }
});

app.get('/api/refill/mobile-session/:sessionId', (req, res) => {
  cleanupMobileSessions();
  const s = mobileRefillSessions.get(req.params.sessionId);
  if (!s) {
    return res.status(404).json({ ok: false, expired: true, message: 'ลิงก์ส่งสลิปหมดอายุหรือไม่ถูกต้อง กรุณาสร้าง QR ใหม่บนหน้าเว็บหลัก' });
  }
  res.json({
    ok: true,
    sessionId: s.sessionId,
    username: s.username,
    amount: s.amount,
    status: s.status,
    message: s.message,
    newBalance: s.newBalance,
    expiresAt: s.expiresAt
  });
});

app.post('/api/refill/mobile-session/:sessionId/upload', upload.single('slip'), async (req, res) => {
  try {
    cleanupMobileSessions();
    const s = mobileRefillSessions.get(req.params.sessionId);
    if (!s) {
      return res.status(404).json({ success: false, message: '❌ ลิงก์ส่งสลิปหมดอายุแล้ว กรุณาสแกน QR ใหม่' });
    }
    if (s.status === 'verified') {
      return res.status(400).json({ success: false, message: '✓ รายการนี้เติมเงินสำเร็จไปแล้ว' });
    }
    if (!req.file) {
      return res.status(400).json({ success: false, message: 'กรุณาเลือกรูปสลิป' });
    }

    const slipResult = await verifySlip(req.file.buffer, s.amount);
    if (!slipResult.success) {
      return res.status(400).json({ success: false, message: slipResult.message });
    }

    const existingSlip = await Refill.findOne({ qrPayload: slipResult.payload, status: 'verified' });
    if (existingSlip) {
      return res.status(400).json({ success: false, message: '❌ สลิปนี้ถูกใช้งานไปแล้ว!' });
    }

    const user = await User.findById(s.userId);
    if (!user) return res.status(404).json({ success: false, message: 'ไม่พบบัญชีผู้ใช้' });

    user.balance += slipResult.amount;
    await user.save();

    const refill = new Refill({
      userId: user._id,
      amount: slipResult.amount,
      status: 'verified',
      qrPayload: slipResult.payload,
      slipImage: 'mobile-uploaded'
    });
    await refill.save();

    s.status = 'verified';
    s.newBalance = user.balance;
    s.message = `เติมเงินสำเร็จ! ยอด ฿${slipResult.amount.toFixed(2)}`;

    io.emit('mobileRefillCompleted', {
      sessionId: s.sessionId,
      userId: String(user._id),
      amount: slipResult.amount,
      newBalance: user.balance
    });

    sendDiscordAlert(
      "💰 มีการเติมเงินผ่านมือถือ!",
      `**ผู้ใช้:** ${user.username}#${user.tag || '0000'}\n**ยอดเงิน:** ฿${slipResult.amount.toFixed(2)}\n**ยอดเงินคงเหลือปัจจุบัน:** ฿${user.balance.toFixed(2)}`,
      3447003
    );

    res.json({
      success: true,
      newBalance: user.balance,
      message: `เติมเงินสำเร็จ! ยอด ฿${slipResult.amount.toFixed(2)} เข้าบัญชีเรียบร้อย`
    });
  } catch (err) {
    res.status(500).json({ success: false, message: 'เกิดข้อผิดพลาดในการตรวจสอบสลิป' });
  }
});

app.get('/api/refill/history', verifyToken, async (req, res) => {
  res.json(await Refill.find({ userId: req.userId }).sort({ date: -1 }));
});

app.post('/api/refill/redeem-code', verifyToken, async (req, res) => {
  try {
    const { code } = req.body;
    if (!code) return res.status(400).json({ message: 'กรุณากรอกโค้ดส่วนลด' });

    const cleanCode = code.trim().toUpperCase();
    const promo = await PromoCode.findOne({ code: cleanCode, isActive: true });
    if (!promo) {
      // 🎟️ ถ้าไม่เจอในโค้ดโบนัสเติมเงิน ให้เช็กต่อในโค้ดส่วนลดสินค้า (% / ฿) ด้วยเลย!
      const coupon = await DiscountCoupon.findOne({ code: cleanCode, isActive: true });
      if (!coupon) {
        return res.status(400).json({ message: '❌ โค้ดนี้ไม่ถูกต้อง หรือหมดอายุแล้ว' });
      }
      if (coupon.expiresAt && new Date() > new Date(coupon.expiresAt)) {
        return res.status(400).json({ message: '❌ โค้ดส่วนลดนี้หมดเขตใช้งานแล้ว' });
      }
      if (Array.isArray(coupon.usedBy) && coupon.usedBy.some(id => String(id) === String(req.userId))) {
        return res.status(400).json({ message: '❌ คุณได้ใช้โค้ดส่วนลดนี้ไปแล้ว ไม่สามารถใช้ซ้ำได้อีก' });
      }
      if (coupon.usedCount >= coupon.maxUses) {
        return res.status(400).json({ message: '❌ โค้ดส่วนลดนี้ถูกใช้งานครบจำนวนสิทธิ์แล้ว' });
      }
      const label = coupon.discountType === 'percent' ? `ลด ${coupon.discountValue}%` : `ลด ฿${coupon.discountValue}`;
      const redeemer = await User.findById(req.userId).select('username tag').lean();
      sendDiscordAlert(
        "🎟️ ลูกค้ากรอกเก็บโค้ดส่วนลด!",
        `**ผู้ใช้:** ${redeemer ? `${redeemer.username}#${redeemer.tag || '0000'}` : req.userId}\n**โค้ด:** \`${coupon.code}\` (${label})\n**สิทธิ์ที่ใช้ไปแล้ว:** ${coupon.usedCount}/${coupon.maxUses}`,
        16753920
      );
      return res.json({
        success: true,
        type: 'discount_coupon',
        coupon: {
          code: coupon.code,
          discountType: coupon.discountType,
          discountValue: coupon.discountValue,
          minPurchase: coupon.minPurchase || 0,
          expiresAt: coupon.expiresAt
        },
        message: `✓ เก็บโค้ดส่วนลด ${coupon.code} (${label}) แล้ว! ตอนกดซื้อสินค้าร้านจะหักส่วนลดให้อัตโนมัติ`
      });
    }

    if (promo.expiresAt && new Date() > new Date(promo.expiresAt)) {
      return res.status(400).json({ message: '❌ โค้ดนี้หมดเขตใช้งานแล้ว' });
    }

    if (promo.usedByUsers.includes(req.userId)) {
      return res.status(400).json({ message: '❌ คุณได้ใช้โค้ดนี้ไปแล้ว ไม่สามารถใช้ซ้ำได้อีก' });
    }

    if (promo.usedCount >= promo.maxUses) {
      return res.status(400).json({ message: '❌ โค้ดนี้ถูกใช้งานครบจำนวนจำกัดแล้ว' });
    }

    const user = await User.findById(req.userId);
    user.balance += promo.bonusAmount;
    
    promo.usedByUsers.push(user._id);
    promo.usedCount += 1;

    await promo.save();
    await user.save();

    sendDiscordAlert("🎟️ มีการใช้โค้ดเติมเงิน!", `**ผู้ใช้:** ${user.username}#${user.tag || '0000'}\n**โค้ด:** \`${promo.code}\`\n**ได้รับโบนัสเพิ่ม:** ฿${promo.bonusAmount}\n**ยอดเงินปัจจุบัน:** ฿${user.balance.toFixed(2)}`, 65280);

    res.json({ success: true, newBalance: user.balance, bonus: promo.bonusAmount, message: `✓ ใช้โค้ดสำเร็จ! รับเงินโบนัสเพิ่ม ฿${promo.bonusAmount}` });
  } catch (err) {
    res.status(500).json({ message: 'เกิดข้อผิดพลาดในการใช้โค้ด' });
  }
});

app.post('/api/admin/promo-codes', verifyToken, verifyAdmin, async (req, res) => {
  try {
    const { code, bonusAmount, maxUses, expiresAt } = req.body;
    const newPromo = new PromoCode({
      code: code.trim().toUpperCase(),
      bonusAmount: parseFloat(bonusAmount),
      maxUses: maxUses ? parseInt(maxUses) : 100,
      expiresAt: expiresAt ? new Date(expiresAt) : null
    });
    await newPromo.save();
    res.json({ success: true, message: `สร้างโค้ด ${newPromo.code} (โบนัส ฿${newPromo.bonusAmount}) สำเร็จ!` });
  } catch (err) {
    res.status(500).json({ message: 'โค้ดนี้มีอยู่ในระบบแล้ว หรือเกิดข้อผิดพลาด' });
  }
});

app.get('/api/announcements', async (req, res) => {
  try {
    const activeAnnouncements = await Announcement.find({ isActive: true }).sort({ createdAt: -1 });
    res.json(activeAnnouncements);
  } catch (err) {
    res.status(500).json({ message: 'Error loading announcements' });
  }
});

app.post('/api/admin/announcements', verifyToken, verifyAdmin, async (req, res) => {
  try {
    const { message, type } = req.body;
    const newAnnounce = new Announcement({ message, type });
    await newAnnounce.save();
    res.json({ success: true, message: 'สร้างประกาศสำเร็จ!' });
  } catch (err) {
    res.status(500).json({ message: 'Error creating announcement' });
  }
});

app.delete('/api/admin/announcements/:id', verifyToken, verifyAdmin, async (req, res) => {
  try {
    await Announcement.findByIdAndDelete(req.params.id);
    res.json({ success: true, message: 'ลบประกาศสำเร็จ!' });
  } catch (err) {
    res.status(500).json({ message: 'เกิดข้อผิดพลาดในการลบประกาศ' });
  }
});

app.get('/api/user/promo-history', verifyToken, async (req, res) => {
  try {
    const usedPromos = await PromoCode.find({ usedByUsers: req.userId }).select('code bonusAmount expiresAt');
    res.json(usedPromos);
  } catch (err) {
    res.status(500).json({ message: 'Error loading promo history' });
  }
});

function calcRentalRatesWithProfit(ratesObj) {
  if (!ratesObj || typeof ratesObj !== 'object') return [];
  const list = [];
  for (const [days, rateData] of Object.entries(ratesObj)) {
    const rawPrice = Number(rateData?.web_price ?? rateData?.price);
    if (!Number.isFinite(rawPrice) || rawPrice <= 0) continue;
    let profit = 15;
    if (rawPrice >= 150) profit = 50;
    else if (rawPrice >= 80) profit = 30;
    else if (rawPrice >= 40) profit = 20;
    const myPrice = Math.ceil((rawPrice + profit) / 10) * 10;
    list.push({ days: parseInt(days, 10), price: myPrice });
  }
  list.sort((a, b) => a.days - b.days);
  return list;
}

function normalizeBusySlots(acc, now) {
  const rawBusy = Array.isArray(acc.busy)
    ? acc.busy
    : Array.isArray(acc.bookings)
      ? acc.bookings
      : Array.isArray(acc.rentals)
        ? acc.rentals
        : [];
  const slots = [];
  for (const b of rawBusy) {
    const s = b.start || b.start_at || b.from;
    const e = b.end || b.end_at || b.to;
    if (!s || !e) continue;
    const sDate = new Date(s);
    const eDate = new Date(e);
    if (!isNaN(sDate.getTime()) && !isNaN(eDate.getTime()) && eDate > sDate) {
      slots.push({ start: sDate.toISOString(), end: eDate.toISOString() });
    }
  }
  if (acc.available_at) {
    const availDate = new Date(acc.available_at);
    if (!isNaN(availDate.getTime()) && availDate > now) {
      const covered = slots.some(sl => new Date(sl.start) <= now && new Date(sl.end) >= availDate);
      if (!covered) {
        slots.push({ start: now.toISOString(), end: availDate.toISOString() });
      }
    }
  }
  slots.sort((a, b) => new Date(a.start) - new Date(b.start));
  return slots;
}

app.get('/api/products/:id/rental-rates', async (req, res) => {
  try {
    const product = await Product.findById(req.params.id);
    if (!product || !product.apiProductId) return res.status(404).json({ message: 'ไม่พบสินค้า' });

    const response = await fetch(`https://store.499k-network.com/api/v1/products/${product.apiProductId}/availability`, {
      headers: { 'Authorization': `Bearer ${process.env.API_499K_KEY}` }
    });
    const data = await response.json();

    if (!data.success || !data.data || !Array.isArray(data.data.accounts) || data.data.accounts.length === 0) {
      return res.status(400).json({ message: 'ไม่มีบัญชีเช่าในระบบขณะนี้' });
    }

    const now = new Date();
    const mappedAccounts = data.data.accounts.map((acc, idx) => {
      const accountId = acc.account_id ?? acc.id ?? (idx + 1);
      const busy = normalizeBusySlots(acc, now);
      const activeSlot = busy.find(sl => new Date(sl.start) <= now && new Date(sl.end) > now);
      const flagUnavailable = acc.available === false || acc.available === 'false' || acc.status === 'rented';
      const isRentedNow = Boolean(activeSlot || flagUnavailable || (acc.available_at && new Date(acc.available_at) > now));
      const currentRentalEndsAt = activeSlot
        ? activeSlot.end
        : (acc.available_at && new Date(acc.available_at) > now ? new Date(acc.available_at).toISOString() : null);

      return {
        accountId,
        label: `บัญชี #${accountId}`,
        isRentedNow,
        currentRentalEndsAt,
        busy,
        rates: calcRentalRatesWithProfit(acc.rates)
      };
    });

    // เรียงเอาบัญชีที่ว่างอยู่ตอนนี้ขึ้นก่อน
    mappedAccounts.sort((a, b) => Number(a.isRentedNow) - Number(b.isRentedNow));

    const availableNowCount = mappedAccounts.filter(a => !a.isRentedNow).length;
    const defaultAccount = mappedAccounts.find(a => a.rates.length > 0) || mappedAccounts[0];
    if (!defaultAccount || defaultAccount.rates.length === 0) {
      return res.status(400).json({ message: 'ไม่พบข้อมูลราคาเช่า' });
    }

    res.json({
      success: true,
      bookableFrom: data.data.bookable_from || null,
      bookableUntil: data.data.bookable_until || null,
      summary: {
        totalAccounts: mappedAccounts.length,
        availableNowCount,
        rentedNowCount: mappedAccounts.length - availableNowCount
      },
      accounts: mappedAccounts,
      rates: defaultAccount.rates
    });
  } catch (err) {
    res.status(500).json({ message: 'ดึงข้อมูลตารางเช่าขัดข้อง' });
  }
});

// 🟢🔴 ดึงสถานะว่าง/ไม่ว่างของสินค้าไอดีเช่าทุกชิ้นบนหน้าร้าน (Cache 45 วินาที)
let rentalStatusCache = { fetchedAt: 0, statuses: {} };

app.get('/api/rental-statuses', async (req, res) => {
  try {
    const nowMs = Date.now();
    if (nowMs - rentalStatusCache.fetchedAt < 45000 && Object.keys(rentalStatusCache.statuses).length > 0) {
      return res.json({ success: true, statuses: rentalStatusCache.statuses });
    }

    const rentalProducts = await Product.find({ badge: 'ไอดีเช่า', apiProductId: { $ne: null } }).lean();
    const statuses = {};
    const now = new Date();

    await Promise.allSettled(
      rentalProducts.map(async (p) => {
        try {
          const r = await fetch(`https://store.499k-network.com/api/v1/products/${p.apiProductId}/availability`, {
            headers: { 'Authorization': `Bearer ${process.env.API_499K_KEY}` }
          });
          const d = await r.json();
          if (!d.success || !d.data || !Array.isArray(d.data.accounts)) return;
          const totalAccounts = d.data.accounts.length;
          let availableNowCount = 0;
          for (const acc of d.data.accounts) {
            const busy = normalizeBusySlots(acc, now);
            const activeSlot = busy.find(sl => new Date(sl.start) <= now && new Date(sl.end) > now);
            const flagUnavailable = acc.available === false || acc.available === 'false' || acc.status === 'rented';
            const isRentedNow = Boolean(activeSlot || flagUnavailable || (acc.available_at && new Date(acc.available_at) > now));
            if (!isRentedNow) availableNowCount++;
          }
          statuses[String(p._id)] = {
            totalAccounts,
            availableNowCount,
            rentedNowCount: totalAccounts - availableNowCount,
            isRentedNow: availableNowCount === 0
          };
        } catch (e) {}
      })
    );

    rentalStatusCache = { fetchedAt: nowMs, statuses };
    res.json({ success: true, statuses });
  } catch (err) {
    res.json({ success: true, statuses: rentalStatusCache.statuses || {} });
  }
});

// ⭐ ดึงรีวิวลูกค้าจริงจากเว็บ Ticket (Firestore collection: reviews) พร้อม Cache 60 วินาที
let reviewsCache = { fetchedAt: 0, reviews: [], averageRating: 5, totalCount: 0 };

app.get('/api/reviews', async (req, res) => {
  try {
    const nowMs = Date.now();
    if (nowMs - reviewsCache.fetchedAt < 60000 && reviewsCache.reviews.length > 0) {
      return res.json({ success: true, ...reviewsCache });
    }

    const url = 'https://firestore.googleapis.com/v1/projects/ticket-6e0da/databases/(default)/documents/reviews?pageSize=50';
    const r = await fetch(url);
    if (!r.ok) {
      return res.json({ success: true, reviews: reviewsCache.reviews, averageRating: reviewsCache.averageRating, totalCount: reviewsCache.totalCount });
    }
    const json = await r.json();
    const docs = Array.isArray(json.documents) ? json.documents : [];

    const parsed = docs.map((doc) => {
      const f = doc.fields || {};
      const rating = Number(f.rating?.integerValue || f.rating?.doubleValue || 5);
      const comment = f.comment?.stringValue || 'บริการรวดเร็ว ได้รับสินค้าทันที ประทับใจมากครับ';
      const customerName = f.customerName?.stringValue || 'ลูกค้า';
      const customerAvatar = f.customerAvatar?.stringValue || null;
      const productName = f.productName?.stringValue || 'สินค้าดิจิทัล';
      const createdAt = f.createdAt?.timestampValue || f.createdAt?.stringValue || doc.createTime || new Date().toISOString();
      return {
        id: doc.name ? doc.name.split('/').pop() : Math.random().toString(36).slice(2),
        rating: Math.max(1, Math.min(5, rating)),
        comment,
        customerName,
        customerAvatar,
        productName,
        createdAt
      };
    })
      .filter((item) => {
        const lower = String(item.customerName || '').trim().toLowerCase();
        return !/^bye+x$/.test(lower) && !lower.includes('byeeeex') && lower !== 'byex';
      })
      .sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt));

    const totalCount = parsed.length;
    const averageRating = totalCount > 0
      ? Number((parsed.reduce((sum, item) => sum + item.rating, 0) / totalCount).toFixed(1))
      : 5.0;

    reviewsCache = {
      fetchedAt: nowMs,
      reviews: parsed.slice(0, 12),
      averageRating,
      totalCount
    };

    res.json({ success: true, ...reviewsCache });
  } catch (err) {
    res.json({ success: true, reviews: reviewsCache.reviews, averageRating: reviewsCache.averageRating, totalCount: reviewsCache.totalCount });
  }
});

// 🎟️ ตรวจสอบสิทธิ์การใช้โค้ดส่วนลด (ห้ามใช้กับ Steam Offline / Steam ไอดีเช่า / สินค้า API)
function isDiscountExcludedProduct(product) {
  if (!product) return true;
  if (product.is499k || product.isXtraxia) return true;
  const badge = String(product.badge || '').toUpperCase();
  const cat = String(product.category || '').toUpperCase();
  if (badge === 'ไอดีเช่า' || badge.includes('STEAM') || cat.includes('STEAM')) return true;
  return false;
}

async function evaluateDiscountCoupon(rawCode, product, userId) {
  const cleanCode = String(rawCode || '').trim().toUpperCase();
  if (!cleanCode) return { valid: false, message: 'กรุณากรอกโค้ดส่วนลด' };
  if (isDiscountExcludedProduct(product)) {
    return { valid: false, message: 'โค้ดส่วนลดไม่สามารถใช้กับสินค้า Steam Offline หรือ ไอดีเช่า ได้' };
  }

  const coupon = await DiscountCoupon.findOne({ code: cleanCode, isActive: true });
  if (!coupon) return { valid: false, message: 'ไม่พบโค้ดส่วนลดนี้ หรือโค้ดถูกปิดใช้งานแล้ว' };

  const now = new Date();
  if (coupon.expiresAt && new Date(coupon.expiresAt) <= now) {
    return { valid: false, message: 'โค้ดส่วนลดนี้หมดอายุแล้ว' };
  }
  if (coupon.usedCount >= coupon.maxUses) {
    return { valid: false, message: 'โค้ดส่วนลดนี้ถูกใช้ครบจำนวนสิทธิ์แล้ว' };
  }
  if (userId && Array.isArray(coupon.usedBy) && coupon.usedBy.some(id => String(id) === String(userId))) {
    return { valid: false, message: 'คุณเคยใช้โค้ดส่วนลดนี้ไปแล้ว' };
  }

  const originalPrice = Number(product.price) || 0;
  if (coupon.minPurchase && originalPrice < coupon.minPurchase) {
    return { valid: false, message: `โค้ดนี้ใช้ได้เมื่อซื้อขั้นต่ำ ฿${coupon.minPurchase}` };
  }

  let discountAmount = 0;
  if (coupon.discountType === 'percent') {
    discountAmount = Math.round((originalPrice * Number(coupon.discountValue)) / 100);
  } else {
    discountAmount = Math.round(Number(coupon.discountValue));
  }
  discountAmount = Math.max(0, Math.min(discountAmount, originalPrice));
  const finalPrice = Math.max(0, originalPrice - discountAmount);
  const discountPercent = originalPrice > 0 ? Math.round((discountAmount / originalPrice) * 100) : 0;

  return {
    valid: true,
    coupon,
    code: coupon.code,
    discountType: coupon.discountType,
    discountValue: coupon.discountValue,
    discountPercent,
    originalPrice,
    discountAmount,
    finalPrice,
    expiresAt: coupon.expiresAt
  };
}

app.post('/api/coupons/validate', verifyToken, async (req, res) => {
  try {
    const { code, productId } = req.body || {};
    const product = await Product.findById(productId);
    if (!product) return res.status(404).json({ valid: false, message: 'ไม่พบสินค้า' });

    const result = await evaluateDiscountCoupon(code, product, req.userId);
    if (!result.valid) return res.status(400).json({ valid: false, message: result.message });

    res.json({
      valid: true,
      code: result.code,
      discountType: result.discountType,
      discountValue: result.discountValue,
      discountPercent: result.discountPercent,
      originalPrice: result.originalPrice,
      discountAmount: result.discountAmount,
      finalPrice: result.finalPrice,
      expiresAt: result.expiresAt
    });
  } catch (err) {
    res.status(500).json({ valid: false, message: 'ตรวจสอบโค้ดส่วนลดไม่สำเร็จ' });
  }
});

app.get('/api/admin/coupons', verifyToken, verifyAdmin, async (req, res) => {
  try {
    const coupons = await DiscountCoupon.find().sort({ createdAt: -1 }).lean();
    res.json(coupons);
  } catch (err) {
    res.status(500).json({ message: 'ดึงรายการโค้ดส่วนลดไม่สำเร็จ' });
  }
});

app.post('/api/admin/coupons', verifyToken, verifyAdmin, async (req, res) => {
  try {
    const { code, discountType, discountValue, minPurchase, maxUses, expiresAt } = req.body || {};
    const cleanCode = String(code || '').trim().toUpperCase();
    const numVal = Number(discountValue);
    if (!cleanCode) return res.status(400).json({ message: 'กรุณากรอกรหัสโค้ด' });
    if (!Number.isFinite(numVal) || numVal <= 0) return res.status(400).json({ message: 'มูลค่าส่วนลดไม่ถูกต้อง' });
    if (discountType === 'percent' && numVal > 90) return res.status(400).json({ message: 'ส่วนลดเปอร์เซ็นต์ต้องไม่เกิน 90%' });

    const expDate = expiresAt ? new Date(expiresAt) : new Date(Date.now() + 7 * 24 * 60 * 60 * 1000);
    if (isNaN(expDate.getTime()) || expDate <= new Date()) {
      return res.status(400).json({ message: 'กรุณากำหนดวันหมดอายุในอนาคต' });
    }

    const created = new DiscountCoupon({
      code: cleanCode,
      discountType: discountType === 'fixed' ? 'fixed' : 'percent',
      discountValue: numVal,
      minPurchase: Math.max(0, Number(minPurchase) || 0),
      maxUses: Math.max(1, parseInt(maxUses, 10) || 100),
      expiresAt: expDate
    });
    await created.save();
    res.json({ success: true, coupon: created, message: `สร้างโค้ดส่วนลด ${cleanCode} สำเร็จ!` });
  } catch (err) {
    if (err.code === 11000) return res.status(400).json({ message: 'มีโค้ดส่วนลดนี้อยู่แล้ว' });
    res.status(500).json({ message: 'สร้างโค้ดส่วนลดไม่สำเร็จ' });
  }
});

app.delete('/api/admin/coupons/:id', verifyToken, verifyAdmin, async (req, res) => {
  try {
    await DiscountCoupon.findByIdAndDelete(req.params.id);
    res.json({ success: true, message: 'ลบโค้ดส่วนลดเรียบร้อยแล้ว' });
  } catch (err) {
    res.status(500).json({ message: 'ลบโค้ดส่วนลดไม่สำเร็จ' });
  }
});

// 🔥 ดึงรายการซื้อสำเร็จจาก Web Ticket (Firestore) พร้อม Cache 60 วินาที เพื่อรวมยอดขายและแถบซื้อล่าสุด
let ticketSalesCache = { fetchedAt: 0, items: [], count: 0 };

function guessProductImage(name) {
  const n = String(name || '').toUpperCase();
  if (n.includes('APEX')) return '/images/apex.jpg';
  if (n.includes('OW2') || n.includes('OVERWATCH')) return '/images/ow2.jpg';
  if (n.includes('CS2') || n.includes('CSGO') || n.includes('COUNTER')) return '/images/cs2.jpg';
  if (n.includes('SPECIAL')) return '/images/3.jpg';
  if (n.includes('FAST LOOT') || n.includes('เก็บของไว')) return '/images/1.gif';
  if (n.includes('ALLMOUSE') || n.includes('ALL MOUSE') || n.includes('RECOIL') || n.includes('คุมดีด')) return '/images/2.gif';
  if (n.includes('EXTERNAL')) return '/images/4.jpg';
  if (n.includes('RESHADE')) return '/images/6.jpg';
  if (n.includes('SYSTEM') || n.includes('TUNING')) return '/images/7.jpg';
  if (n.includes('FREEFIRE')) return '/images/10.jpg';
  return '/images/5.jpg';
}

function maskBuyerName(raw) {
  const s = String(raw || 'Member').trim();
  if (s.length > 4) return s.substring(0, 2) + '****' + s.slice(-2);
  return s.substring(0, 1) + '***';
}

async function fetchTicketSales() {
  if (Date.now() - ticketSalesCache.fetchedAt < 60 * 1000 && ticketSalesCache.fetchedAt > 0) {
    return ticketSalesCache;
  }
  try {
    const res = await fetch('https://firestore.googleapis.com/v1/projects/ticket-6e0da/databases/(default)/documents:runQuery', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        structuredQuery: {
          from: [{ collectionId: 'tickets' }],
          where: {
            fieldFilter: {
              field: { fieldPath: 'type' },
              op: 'EQUAL',
              value: { stringValue: 'purchase' }
            }
          },
          limit: 300
        }
      })
    });
    if (!res.ok) return ticketSalesCache;
    const rows = await res.json();
    const items = [];
    for (const row of Array.isArray(rows) ? rows : []) {
      const fields = row?.document?.fields;
      if (!fields) continue;
      // ข้ามรายการที่เคลมมาจาก Webshop แล้วเพื่อไม่ให้นับซ้ำ
      if (fields.webshopOrderCode?.stringValue) continue;

      // นับเฉพาะออเดอร์ที่สำเร็จ/ส่งของแล้วจริง (รองรับทั้ง ticket รุ่นเก่าและรุ่นใหม่)
      const status = fields.status?.stringValue || '';
      const isPaidOrDone =
        status === 'completed' ||
        fields.autoDelivered?.booleanValue === true ||
        fields.paymentVerified?.booleanValue === true;
      if (!isPaidOrDone) continue;

      const spFields = fields.selectedProduct?.mapValue?.fields;
      const prodName = spFields?.name?.stringValue || spFields?.categoryName?.stringValue || '';
      const catName = spFields?.categoryName?.stringValue || '';
      if (!prodName) continue;

      const rawBuyer = fields.createdByName?.stringValue || 'Member';
      if (rawBuyer.toUpperCase() === 'ADMIN') continue;

      const fullProdName = (catName && !prodName.toUpperCase().includes(catName.split(' ')[0].toUpperCase()))
        ? `${catName.split(' ')[0]} ${prodName}`
        : prodName;

      const ts = fields.deliveredAt?.timestampValue || fields.updatedAt?.timestampValue || fields.createdAt?.timestampValue || row.document.updateTime || new Date().toISOString();
      items.push({
        _id: 'ticket_' + (row.document.name || '').split('/').pop(),
        productName: fullProdName,
        buyerName: maskBuyerName(rawBuyer),
        image: guessProductImage(fullProdName),
        createdAt: ts,
        tag: 'ซื้อผ่าน Ticket'
      });
    }
    items.sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt));
    ticketSalesCache = { fetchedAt: Date.now(), items, count: items.length };
  } catch (err) {
    console.warn('Ticket sales fetch warning:', err.message);
  }
  return ticketSalesCache;
}

// 🔥 สถิติยอดขายรวม (Webshop + Web Ticket) สำหรับการ์ดหน้าแรก
app.get('/api/public-stats', async (req, res) => {
  try {
    const adminUsers = await User.find({ isAdmin: true }).select('_id').lean();
    const adminIds = adminUsers.map(u => u._id);
    const [webshopSold, ticketData] = await Promise.all([
      Order.countDocuments({ status: 'completed', userId: { $nin: adminIds } }),
      fetchTicketSales()
    ]);
    res.json({
      webshopSold,
      ticketSold: ticketData.count || 0,
      totalSold: webshopSold + (ticketData.count || 0)
    });
  } catch (err) {
    res.status(500).json({ message: 'Error loading public stats' });
  }
});

// 🔥 ดึงรายการสั่งซื้อล่าสุดแบบ Real-time สำหรับหน้าแรก (รวม Webshop + Web Ticket และไม่รวมไอดีแอดมิน)
app.get('/api/recent-orders', async (req, res) => {
  try {
    const adminUsers = await User.find({ isAdmin: true }).select('_id').lean();
    const adminIds = adminUsers.map(u => u._id);

    const [recentOrders, ticketData] = await Promise.all([
      Order.find({ status: 'completed', userId: { $nin: adminIds } })
        .sort({ createdAt: -1 })
        .limit(12)
        .lean(),
      fetchTicketSales()
    ]);

    const userIds = [...new Set(recentOrders.map(o => o.userId).filter(Boolean))];
    const users = await User.find({ _id: { $in: userIds } }).select('username').lean();
    const userMap = {};
    users.forEach(u => { userMap[String(u._id)] = u.username; });

    const productIds = [...new Set(recentOrders.map(o => o.productId).filter(Boolean).map(String))];
    const productNames = [...new Set(recentOrders.map(o => o.productName).filter(Boolean))];
    const baseNames = [...new Set(productNames.map(n => String(n).replace(/\s*\([^)]*\)\s*$/, '').trim()).filter(Boolean))];
    const prods = await Product.find({
      $or: [
        ...(productIds.length > 0 ? [{ _id: { $in: productIds } }] : []),
        { name: { $in: [...new Set([...productNames, ...baseNames])] } }
      ]
    }).select('name image').lean();
    const prodImgById = {};
    const prodImgByName = {};
    prods.forEach(p => {
      if (p._id) prodImgById[String(p._id)] = p.image;
      if (p.name) prodImgByName[p.name] = p.image;
    });

    const webshopItems = recentOrders.map(o => {
      const strippedName = String(o.productName || '').replace(/\s*\([^)]*\)\s*$/, '').trim();
      const matchedImage =
        (o.productId && prodImgById[String(o.productId)]) ||
        prodImgByName[o.productName] ||
        (strippedName && prodImgByName[strippedName]) ||
        guessProductImage(o.productName);
      return {
        _id: o._id,
        productName: o.productName,
        buyerName: maskBuyerName(userMap[String(o.userId)] || 'Member'),
        image: matchedImage,
        createdAt: o.createdAt,
        tag: 'ซื้อแล้ว'
      };
    });

    const merged = [...webshopItems, ...(ticketData.items || []).slice(0, 12)]
      .sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt))
      .slice(0, 16);

    res.json(merged);
  } catch (err) {
    res.status(500).json({ message: 'Error loading recent orders' });
  }
});

function extractXtraxiaDownloadUrl(obj) {
  if (!obj || typeof obj !== 'object') return '';
  const candidates = [
    obj.download_url, obj.downloadUrl, obj.loader_url, obj.loaderUrl,
    obj.file_url, obj.fileUrl, obj.guide_url, obj.guideUrl,
    obj.setup_url, obj.setupUrl, obj.download_link, obj.downloadLink,
    obj.download, obj.link, obj.url
  ];
  for (const c of candidates) {
    if (typeof c === 'string' && /^https?:\/\//i.test(c.trim())) {
      return c.trim();
    }
  }
  const textFields = [obj.message, obj.note, obj.instructions, obj.instruction, obj.description];
  for (const t of textFields) {
    if (typeof t === 'string') {
      const m = t.match(/https?:\/\/[^\s"'<>]+/i);
      if (m && m[0]) return m[0];
    }
  }
  return '';
}

app.get('/api/orders', verifyToken, async (req, res) => {
  try {
    const orders = await Order.find({ userId: req.userId }).sort({ createdAt: -1 }).lean();
    const productIds = [...new Set(orders.filter(o => o.productId).map(o => String(o.productId)))];
    const products = productIds.length > 0
      ? await Product.find({ _id: { $in: productIds } }).select('downloadUrl videoUrl').lean()
      : [];
    const prodMap = new Map(products.map(p => [String(p._id), p]));

    const enriched = orders.map(o => {
      const p = o.productId ? prodMap.get(String(o.productId)) : null;
      const overrideUrl = getXtraxiaDownloadOverride(o.productName);
      const isPausedPubg = /pubg.*เต็มระบบ/i.test(o.productName || '') || (o.apiProductId && XTRAXIA_PAUSED_PRODUCT_IDS.has(String(o.apiProductId)));
      let resolvedDownload = '';
      if (!isPausedPubg) {
        if (overrideUrl) {
          resolvedDownload = overrideUrl;
        } else {
          const savedDl = (o.downloadUrl && String(o.downloadUrl).trim()) || (p && p.downloadUrl ? String(p.downloadUrl).trim() : '');
          // ไม่แสดงลิงก์โหลดกลาง loader-xtraxia1.vercel.app สำหรับสินค้าที่ลบไปแล้วหรือไม่ได้กำหนดลิงก์เอง
          if (savedDl && !savedDl.includes('loader-xtraxia1.vercel.app')) {
            resolvedDownload = savedDl;
          }
        }
      }
      return {
        ...o,
        downloadUrl: resolvedDownload,
        videoUrl: p && p.videoUrl ? String(p.videoUrl).trim() : ''
      };
    });
    res.json(enriched);
  } catch (err) {
    console.error('GET /api/orders error:', err);
    res.status(500).json({ message: 'โหลดประวัติคำสั่งซื้อไม่สำเร็จ' });
  }
});

app.post('/api/orders', verifyToken, async (req, res) => {
  try {
    const crypto = require('crypto');
    const user = await User.findById(req.userId);
    if (!user) return res.status(404).json({ message: 'ไม่พบผู้ใช้งาน' });

    const { productId, productName, durationDays, startAt, accountId, couponCode, variantId } = req.body;

    let product = null;
    if (productId) product = await Product.findById(productId);
    else if (productName) product = await Product.findOne({ name: productName });

    if (!product) return res.status(404).json({ message: 'ไม่พบสินค้าในระบบ' });

    // 🛡️ คำนวณราคาจริงที่ฝั่ง Backend เสมอ (ห้ามเชื่อค่า price จากหน้าบ้าน)
    let finalPrice = Number(product.price);
    let orderCostPrice = product.is499k ? (Number.isFinite(Number(product.costPrice)) && product.costPrice !== null ? Number(product.costPrice) : Math.max(0, finalPrice - 15)) : null;
    const parsedDurationDays = durationDays ? parseInt(durationDays, 10) : null;
    let chosenRentalStart = null;
    let chosenAccountId = accountId !== undefined && accountId !== null && accountId !== '' ? accountId : null;
    let chosenXtraxiaVariant = null;

    if (product.isXtraxia) {
      if (XTRAXIA_TEMP_OUT_OF_STOCK || (product.xtraxiaProductId && XTRAXIA_PAUSED_PRODUCT_IDS.has(String(product.xtraxiaProductId)))) {
        return res.status(400).json({ message: 'สินค้านี้ปิดขายชั่วคราว (รออัปเดตไฟล์ดาวน์โหลดจากระบบต้นทาง)' });
      }
      if (product.xtraxiaAvailable === false) {
        return res.status(400).json({ message: 'สินค้านี้ปิดขายชั่วคราว' });
      }
      const variants = Array.isArray(product.xtraxiaVariants) ? product.xtraxiaVariants : [];
      if (variantId) {
        chosenXtraxiaVariant = variants.find(v => String(v.id) === String(variantId));
      } else {
        const availVariants = variants.filter(v => v.available !== false && (v.stock === null || v.stock === undefined || v.stock > 0));
        if (availVariants.length === 1) {
          chosenXtraxiaVariant = availVariants[0];
        } else if (variants.length === 1) {
          chosenXtraxiaVariant = variants[0];
        }
      }
      if (!chosenXtraxiaVariant) {
        return res.status(400).json({ message: 'กรุณาเลือกแพ็กเกจสินค้าก่อนสั่งซื้อ' });
      }
      if (chosenXtraxiaVariant.available === false) {
        return res.status(400).json({ message: 'แพ็กเกจที่เลือกปิดขายชั่วคราว' });
      }
      if (chosenXtraxiaVariant.stock !== null && chosenXtraxiaVariant.stock !== undefined && chosenXtraxiaVariant.stock <= 0) {
        return res.status(400).json({ message: 'แพ็กเกจที่เลือกหมดสต็อกชั่วคราว' });
      }
      finalPrice = Number(chosenXtraxiaVariant.price);
      orderCostPrice = Number(chosenXtraxiaVariant.costPrice);
    }

    if (product.is499k && parsedDurationDays) {
      if (!Number.isFinite(parsedDurationDays) || parsedDurationDays <= 0) {
        return res.status(400).json({ message: 'จำนวนวันเช่าไม่ถูกต้อง' });
      }
      const now = new Date();
      if (startAt) {
        const parsedStart = new Date(startAt);
        if (isNaN(parsedStart.getTime())) {
          return res.status(400).json({ message: 'วันและเวลาเริ่มเช่าไม่ถูกต้อง' });
        }
        parsedStart.setMinutes(parsedStart.getMinutes() >= 30 ? 30 : 0, 0, 0);
        chosenRentalStart = parsedStart;
      } else {
        const nowSlot = new Date(now);
        nowSlot.setMinutes(nowSlot.getMinutes() >= 30 ? 30 : 0, 0, 0);
        chosenRentalStart = nowSlot;
      }
      const chosenRentalEnd = new Date(chosenRentalStart.getTime() + parsedDurationDays * 24 * 60 * 60 * 1000);

      const rateRes = await fetch(`https://store.499k-network.com/api/v1/products/${product.apiProductId}/availability`, {
        headers: { 'Authorization': `Bearer ${process.env.API_499K_KEY}` }
      });
      const rateJson = await rateRes.json();
      if (!rateJson.success || !rateJson.data || !Array.isArray(rateJson.data.accounts) || rateJson.data.accounts.length === 0) {
        return res.status(400).json({ message: 'ไม่มีบัญชีเช่าว่างในขณะนี้' });
      }

      const isAccountFreeForRange = (acc) => {
        const busy = normalizeBusySlots(acc, now);
        return !busy.some(sl => new Date(sl.start) < chosenRentalEnd && new Date(sl.end) > chosenRentalStart);
      };

      let targetAccount = null;
      if (chosenAccountId !== null) {
        targetAccount = rateJson.data.accounts.find(acc => String(acc.account_id ?? acc.id) === String(chosenAccountId));
        if (!targetAccount) {
          return res.status(400).json({ message: 'ไม่พบบัญชีที่เลือก กรุณารีเฟรชหน้าเว็บ' });
        }
        if (!isAccountFreeForRange(targetAccount)) {
          return res.status(400).json({ message: 'ช่วงเวลาที่เลือกมีคนเช่าแล้ว กรุณาเลือกเวลาอื่นหรือเปลี่ยนบัญชี' });
        }
      } else {
        targetAccount = rateJson.data.accounts.find(acc => isAccountFreeForRange(acc));
      }

      if (!targetAccount || !targetAccount.rates || !targetAccount.rates[String(parsedDurationDays)]) {
        return res.status(400).json({ message: 'ไม่พบเรทราคาเช่าสำหรับจำนวนวันที่เลือก หรือช่วงเวลานี้คิวเต็มแล้ว' });
      }
      const rateData = targetAccount.rates[String(parsedDurationDays)];
      const rawPrice = Number(rateData.web_price || rateData.price);
      orderCostPrice = rawPrice;
      let profit = 15;
      if (rawPrice >= 150) profit = 50;
      else if (rawPrice >= 80) profit = 30;
      else if (rawPrice >= 40) profit = 20;
      finalPrice = Math.ceil((rawPrice + profit) / 10) * 10;
    }

    let appliedCoupon = null;
    if (couponCode && !product.is499k && !product.isXtraxia && !parsedDurationDays) {
      const couponEval = await evaluateDiscountCoupon(couponCode, product, req.userId);
      if (!couponEval.valid) {
        return res.status(400).json({ message: couponEval.message });
      }
      finalPrice = couponEval.finalPrice;
      appliedCoupon = couponEval;
    }

    if (!Number.isFinite(finalPrice) || finalPrice < 0) {
      return res.status(400).json({ message: 'ราคาสินค้าในระบบไม่ถูกต้อง กรุณาติดต่อแอดมิน' });
    }

    if (user.balance < finalPrice) {
      return res.status(400).json({ message: 'ยอดเงินไม่พอ กรุณาเติมเงิน' });
    }

    const safeProductName = (product.isXtraxia && chosenXtraxiaVariant && chosenXtraxiaVariant.label)
      ? `${product.name} (${chosenXtraxiaVariant.label})`
      : product.name;
    let assignedKey = null;
    let orderDownloadUrl = (product.downloadUrl && String(product.downloadUrl).trim()) || '';
    let apiOrderNo = null; 
    let orderStartAt = null;
    let orderExpiresAt = null;
    let xtraxiaRefUsed = null;
    let xtraxiaStatusUsed = null;

   if (product.is499k) {
      const refUUID = crypto.randomUUID();
      let payload499k = { product_id: product.apiProductId, ref: refUUID };
      
      if (parsedDurationDays) {
        payload499k.type = 'rental';
        payload499k.duration_days = parsedDurationDays;
        payload499k.start_at = (chosenRentalStart || new Date()).toISOString();
        if (chosenAccountId !== null) {
          payload499k.account_id = Number.isFinite(Number(chosenAccountId)) ? Number(chosenAccountId) : chosenAccountId;
        }
      }

      // 🔥 ยิงไปที่ 499K ก่อนเลยอันดับแรก!
      const response = await fetch('https://store.499k-network.com/api/v1/orders', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${process.env.API_499K_KEY}` },
        body: JSON.stringify(payload499k)
      });

      const apiData = await response.json();

      // 🔥 ถ้า 499K ตีกลับว่าเงินไม่พอ (INSUFFICIENT_BALANCE) -> รับออเดอร์เข้าคิวรอจัดส่งให้ลูกค้าทันที ไม่ต้องเสียลูกค้า!
      if (!apiData.success) {
        if (apiData.error?.code === 'INSUFFICIENT_BALANCE') {
          const updatedUserPending = await User.findOneAndUpdate(
            { _id: req.userId, balance: { $gte: finalPrice } },
            { $inc: { balance: -finalPrice } },
            { new: true }
          );
          if (!updatedUserPending) {
            return res.status(400).json({ message: 'ยอดเงินไม่พอ กรุณาเติมเงิน' });
          }

          const pendingCode = 'SOC-' + crypto.randomBytes(4).toString('hex').toUpperCase();
          const topupNeeded = Number.isFinite(orderCostPrice) ? orderCostPrice : Math.max(0, finalPrice - 15);
          const expectedProfit = Math.max(0, finalPrice - topupNeeded);

          const pendingOrder = new Order({
            userId: updatedUserPending._id,
            orderCode: pendingCode,
            productId: product._id,
            apiProductId: product.apiProductId,
            is499k: true,
            costPrice: topupNeeded,
            durationDays: parsedDurationDays,
            requestedStartAt: chosenRentalStart,
            requestedAccountId: chosenAccountId !== null ? String(chosenAccountId) : null,
            productName: safeProductName,
            price: finalPrice,
            licenseKey: null,
            apiOrderNo: null,
            status: 'pending_499k'
          });
          await pendingOrder.save();

          sendDiscordAlert(
            "🔔 มีออเดอร์ 499K รอเติมเงินจัดส่ง!",
            `**รหัสคำสั่งซื้อ:** \`#${pendingCode}\`\n**ลูกค้า:** ${updatedUserPending.username}#${updatedUserPending.tag || '0000'}\n**สินค้า:** ${safeProductName}\n` +
            `────────────────────\n` +
            `💵 **ลูกค้าจ่ายแล้ว:** \`฿${finalPrice.toFixed(2)}\`\n` +
            `🏦 **ยอดที่ต้องเติมเข้า 499K:** **\`฿${topupNeeded.toFixed(2)}\`**\n` +
            `💰 **กำไรสุทธิของคุณ:** \`+฿${expectedProfit.toFixed(2)}\`\n` +
            `────────────────────\n` +
            `📌 **ขั้นตอนทำรายการ:**\n1. เติมเงินเข้าเว็บ 499K จำนวน **฿${topupNeeded.toFixed(2)}**\n2. เข้าหน้า **👑 จัดการหลังบ้าน → ⏳ คิวรอส่ง 499K**\n3. กดปุ่ม **🚀 ส่งของ 499K อัตโนมัติ** ระบบจะส่งไอดีให้ลูกค้าทันที!`,
            16753920
          );

          return res.json({
            message: 'ชำระเงินสำเร็จ! แอดมินกำลังจัดเตรียมบัญชี Steam ให้คุณ (ตรวจสอบได้ที่หน้าประวัติคำสั่งซื้อ)',
            orderId: pendingOrder._id,
            orderCode: pendingOrder.orderCode,
            pending499k: true,
            newBalance: updatedUserPending.balance
          });
        }
        return res.status(400).json({ message: `❌ 499K: ${apiData.error?.message || 'สั่งซื้อล้มเหลว'}` });
      }

      const account = apiData.data.account;
      apiOrderNo = apiData.data.order_no; 
      
      if (apiData.data && apiData.data.start_at && apiData.data.end_at) {
        orderStartAt = new Date(apiData.data.start_at);
        orderExpiresAt = new Date(apiData.data.end_at);
      }
      
      if (account) {
        assignedKey = `ID: ${account.username} | Pass: ${account.password}`;
      } else {
        assignedKey = `ID: รอระบบ 499K จัดสรร (กำลังเตรียมไอดีเช่า ทักดิสคอร์ดแอดมินหากไม่ขึ้น)`;
      }
      
      product.apiStock = Math.max(0, product.apiStock - 1);
    }

    else if (product.isXtraxia && chosenXtraxiaVariant) {
      const xRef = `socx-${Date.now()}-${crypto.randomBytes(4).toString('hex')}`;
      const apiRes = await callXtraxiaApi('/orders', {
        variant_id: chosenXtraxiaVariant.id,
        quantity: 1,
        ref: xRef
      });

      if (!apiRes.ok) {
        if (apiRes.error?.code === 'INSUFFICIENT_BALANCE') {
          const updatedUserPending = await User.findOneAndUpdate(
            { _id: req.userId, balance: { $gte: finalPrice } },
            { $inc: { balance: -finalPrice } },
            { new: true }
          );
          if (!updatedUserPending) {
            return res.status(400).json({ message: 'ยอดเงินไม่พอ กรุณาเติมเงิน' });
          }

          const pendingCode = 'SOC-' + crypto.randomBytes(4).toString('hex').toUpperCase();
          const baseCost = Number.isFinite(orderCostPrice) ? orderCostPrice : Math.max(0, finalPrice - 15);
          const topupGross = calcXtraxiaTopupGross(baseCost);
          const topupFee = Math.max(0, topupGross - baseCost);
          const expectedProfit = Math.max(0, finalPrice - topupGross);

          const pendingOrder = new Order({
            userId: updatedUserPending._id,
            orderCode: pendingCode,
            productId: product._id,
            apiProductId: product.xtraxiaProductId,
            isXtraxia: true,
            xtraxiaVariantId: chosenXtraxiaVariant.id,
            xtraxiaVariantLabel: chosenXtraxiaVariant.label,
            xtraxiaRef: null,
            xtraxiaOrderStatus: 'insufficient_balance',
            costPrice: baseCost,
            productName: safeProductName,
            price: finalPrice,
            licenseKey: null,
            apiOrderNo: null,
            status: 'pending_xtraxia'
          });
          await pendingOrder.save();

          sendDiscordAlert(
            "🔔 มีออเดอร์ XTRAXIA รอเติมเงินจัดส่ง!",
            `**รหัสคำสั่งซื้อ:** \`#${pendingCode}\`\n**ลูกค้า:** ${updatedUserPending.username}#${updatedUserPending.tag || '0000'}\n**สินค้า:** ${safeProductName}\n` +
            `────────────────────\n` +
            `💵 **ลูกค้าจ่ายแล้ว:** \`฿${finalPrice.toFixed(2)}\`\n` +
            `🏦 **ยอดซองที่ต้องเติมเข้า XTRAXIA:** **\`฿${topupGross.toFixed(2)}\`** *(รวมค่าธรรมเนียมซอง 2.9% ~฿${topupFee.toFixed(2)} • ต้นทุน ฿${baseCost.toFixed(2)})*\n` +
            `💰 **กำไรสุทธิของคุณ:** \`+฿${expectedProfit.toFixed(2)}\`\n` +
            `────────────────────\n` +
            `📌 **ขั้นตอนทำรายการ:**\n1. สร้างซอง TrueMoney เข้าเว็บ XTRAXIA จำนวน **฿${topupGross.toFixed(2)}** (ขั้นต่ำ 10 บาท)\n2. เข้าหน้า **👑 จัดการหลังบ้าน → ⏳ คิวรอส่ง API**\n3. กดปุ่ม **🚀 ส่งของ XTRAXIA อัตโนมัติ** ระบบจะส่งคีย์ให้ลูกค้าทันที!`,
            16753920
          );

          return res.json({
            message: 'ชำระเงินสำเร็จ! แอดมินกำลังจัดเตรียมคีย์ให้คุณ (ตรวจสอบได้ที่หน้าประวัติคำสั่งซื้อ)',
            orderId: pendingOrder._id,
            orderCode: pendingOrder.orderCode,
            pendingXtraxia: true,
            pending499k: true,
            newBalance: updatedUserPending.balance
          });
        }
        return res.status(400).json({ message: `❌ XTRAXIA: ${apiRes.error?.message || 'สั่งซื้อล้มเหลว'}` });
      }

      const xOrder = apiRes.data?.order;
      if (!xOrder) {
        return res.status(500).json({ message: '❌ XTRAXIA: รูปแบบข้อมูลคำสั่งซื้อไม่ถูกต้อง' });
      }
      if (xOrder.status === 'failed') {
        return res.status(400).json({ message: `❌ XTRAXIA: ${xOrder.message || 'สั่งซื้อไม่สำเร็จ'}` });
      }

      apiOrderNo = xOrder.id || null;
      xtraxiaRefUsed = xOrder.ref || xRef;
      xtraxiaStatusUsed = xOrder.status || 'completed';

      if (xOrder.status === 'pending' || xOrder.status === 'review') {
        const updatedUserPending = await User.findOneAndUpdate(
          { _id: req.userId, balance: { $gte: finalPrice } },
          { $inc: { balance: -finalPrice } },
          { new: true }
        );
        if (!updatedUserPending) {
          return res.status(400).json({ message: 'ยอดเงินไม่พอ กรุณาเติมเงิน' });
        }

        const pendingCode = 'SOC-' + crypto.randomBytes(4).toString('hex').toUpperCase();
        const pendingOrder = new Order({
          userId: updatedUserPending._id,
          orderCode: pendingCode,
          productId: product._id,
          apiProductId: product.xtraxiaProductId,
          isXtraxia: true,
          xtraxiaVariantId: chosenXtraxiaVariant.id,
          xtraxiaVariantLabel: chosenXtraxiaVariant.label,
          xtraxiaRef: xtraxiaRefUsed,
          xtraxiaOrderStatus: xOrder.status,
          costPrice: orderCostPrice,
          productName: safeProductName,
          price: finalPrice,
          licenseKey: null,
          apiOrderNo: apiOrderNo,
          status: 'pending_xtraxia'
        });
        await pendingOrder.save();

        sendDiscordAlert(
          "⏳ ออเดอร์ XTRAXIA กำลังเตรียมของ (pending/review)",
          `**รหัสคำสั่งซื้อ:** \`#${pendingCode}\`\n**Ref:** \`${xtraxiaRefUsed}\`\n**สถานะ XTRAXIA:** \`${xOrder.status}\`\n**ลูกค้า:** ${updatedUserPending.username}#${updatedUserPending.tag || '0000'}\n**สินค้า:** ${safeProductName}\n**ราคา:** ฿${finalPrice.toFixed(2)}`,
          16753920
        );

        return res.json({
          message: 'ชำระเงินสำเร็จ! ผู้ขายกำลังจัดเตรียมคีย์ให้คุณ (สามารถกดเช็กสถานะได้ที่หน้าประวัติคำสั่งซื้อ)',
          orderId: pendingOrder._id,
          orderCode: pendingOrder.orderCode,
          pendingXtraxia: true,
          pending499k: true,
          newBalance: updatedUserPending.balance
        });
      }

      if (Array.isArray(xOrder.keys) && xOrder.keys.length > 0) {
        assignedKey = xOrder.keys.join('\n');
      } else {
        assignedKey = xOrder.message || 'กำลังจัดเตรียมคีย์ (ติดต่อแอดมินหากไม่ขึ้น)';
      }
      const xOrderDl = extractXtraxiaDownloadUrl(xOrder);
      if (xOrderDl) orderDownloadUrl = xOrderDl;

      if (chosenXtraxiaVariant.stock !== null && chosenXtraxiaVariant.stock !== undefined) {
        chosenXtraxiaVariant.stock = Math.max(0, chosenXtraxiaVariant.stock - 1);
      }
      const nextStock = computeXtraxiaProductStock(product);
      product.apiStock = nextStock === 'unlimited' ? 999 : nextStock;
    }
    
    else if (safeProductName.toUpperCase().includes('CMD')) {
      const keyRecord = await Key.findOneAndUpdate({ productName: safeProductName, isUsed: false }, { isUsed: true, usedBy: user.username }, { new: true });
      if (!keyRecord) return res.status(400).json({ message: '❌ คีย์หมดสต๊อก!' });
      assignedKey = keyRecord.keyText;
    }

    // 🔥 หักเงินแบบ Atomic กันยิงสั่งซื้อพร้อมกัน (Race Condition)
    const updatedUser = await User.findOneAndUpdate(
      { _id: req.userId, balance: { $gte: finalPrice } },
      { $inc: { balance: -finalPrice } },
      { new: true }
    );
    if (!updatedUser) {
      return res.status(400).json({ message: 'ยอดเงินไม่พอ กรุณาเติมเงิน' });
    }

    const newOrderCode = 'SOC-' + crypto.randomBytes(4).toString('hex').toUpperCase();

    const order = new Order({ 
      userId: updatedUser._id, 
      orderCode: newOrderCode,
      productId: product._id,
      apiProductId: product.isXtraxia ? product.xtraxiaProductId : (product.apiProductId || null),
      is499k: Boolean(product.is499k),
      isXtraxia: Boolean(product.isXtraxia),
      xtraxiaVariantId: chosenXtraxiaVariant ? chosenXtraxiaVariant.id : null,
      xtraxiaVariantLabel: chosenXtraxiaVariant ? chosenXtraxiaVariant.label : null,
      xtraxiaRef: xtraxiaRefUsed,
      xtraxiaOrderStatus: xtraxiaStatusUsed,
      costPrice: orderCostPrice,
      productName: safeProductName, 
      price: finalPrice, 
      licenseKey: assignedKey, 
      downloadUrl: orderDownloadUrl,
      apiOrderNo: apiOrderNo, 
      status: 'completed',
      startAt: orderStartAt,
      expiresAt: orderExpiresAt
    });
    await order.save();

    product.soldCount += 1;
    await product.save();

    if (appliedCoupon && appliedCoupon.coupon) {
      await DiscountCoupon.findByIdAndUpdate(appliedCoupon.coupon._id, {
        $inc: { usedCount: 1 },
        $addToSet: { usedBy: req.userId }
      });
    }

    if (!updatedUser.isAdmin) {
      const buyerName = updatedUser.username.length > 4 ? updatedUser.username.substring(0, 2) + '****' + updatedUser.username.slice(-2) : updatedUser.username.substring(0, 1) + '***';
      io.emit('productSold', { productId: product._id, productName: product.name, newSoldCount: product.soldCount, productImage: product.image, buyerName: buyerName, time: new Date().toLocaleString('th-TH') });
    }

    let discordMsg = `**รหัสคำสั่งซื้อ:** \`#${order.orderCode}\`\n**ผู้ซื้อ:** ${updatedUser.username}#${updatedUser.tag || '0000'}\n**สินค้า:** ${safeProductName}\n**ราคา:** ฿${finalPrice.toFixed(2)}`;
    if (appliedCoupon) {
      discordMsg += `\n**🎟️ ใช้โค้ดส่วนลด:** \`${appliedCoupon.code}\` (ลด -${appliedCoupon.discountPercent}% / ประหยัด ฿${appliedCoupon.discountAmount} จากปกติ ฿${appliedCoupon.originalPrice})`;
    }
    if (assignedKey) discordMsg += `\n**ข้อมูลจัดส่ง:** \`${assignedKey}\``;
    sendDiscordAlert("🛒 ออเดอร์ใหม่เข้าแล้ว!", discordMsg, 16766720);

    if (appliedCoupon && appliedCoupon.coupon) {
      sendDiscordAlert(
        "🎟️ มีการใช้โค้ดส่วนลดสั่งซื้อสินค้า!",
        `**ผู้ใช้:** ${updatedUser.username}#${updatedUser.tag || '0000'}\n**โค้ด:** \`${appliedCoupon.code}\`\n**สินค้า:** ${safeProductName}\n**ราคาเดิม:** ฿${appliedCoupon.originalPrice} → **จ่ายจริง:** ฿${finalPrice.toFixed(2)} (ลด -${appliedCoupon.discountPercent}% / -฿${appliedCoupon.discountAmount})\n**สิทธิ์คงเหลือ:** ${Math.max(0, appliedCoupon.coupon.maxUses - (appliedCoupon.coupon.usedCount + 1))}/${appliedCoupon.coupon.maxUses}`,
        16753920
      );
    }

    res.json({ message: 'สั่งซื้อสำเร็จ', orderId: order._id, orderCode: order.orderCode, licenseKey: assignedKey, newBalance: updatedUser.balance });
  } catch (err) {
    res.status(500).json({ message: 'เกิดข้อผิดพลาดในการสั่งซื้อ' });
  }
});

// ==========================================
// ⏳ ระบบคิวออเดอร์รอส่ง API (499K + XTRAXIA กรณีเงินทุนยังไม่พอ หรือรอผู้ขายเตรียมของ -> กดส่ง 1 คลิก)
// ==========================================
app.get('/api/admin/pending-499k', verifyToken, verifyAdmin, async (req, res) => {
  try {
    const pendingOrders = await Order.find({ status: { $in: ['pending_499k', 'pending_xtraxia'] } }).sort({ createdAt: -1 }).lean();
    const userIds = [...new Set(pendingOrders.map(o => String(o.userId)))];
    const users = await User.find({ _id: { $in: userIds } }).select('username tag email').lean();
    const userMap = new Map(users.map(u => [String(u._id), u]));

    const enriched = pendingOrders.map(o => {
      const u = userMap.get(String(o.userId));
      const paid = Number(o.price) || 0;
      const isX = Boolean(o.isXtraxia || o.status === 'pending_xtraxia');
      const cost = Number.isFinite(Number(o.costPrice)) && o.costPrice !== null ? Number(o.costPrice) : Math.max(0, paid - 15);
      const topupNeeded = isX ? calcXtraxiaTopupGross(cost) : cost;
      const topupFee = isX ? Math.max(0, topupNeeded - cost) : 0;
      return {
        ...o,
        provider: isX ? 'XTRAXIA' : '499K',
        buyerUsername: u ? u.username : 'Unknown',
        buyerTag: u ? u.tag : '',
        buyerEmail: u ? u.email : '',
        baseCost: cost,
        topupFee,
        topupNeeded,
        expectedProfit: Math.max(0, paid - topupNeeded)
      };
    });

    res.json(enriched);
  } catch (err) {
    res.status(500).json({ message: 'ดึงรายการคิวรอส่ง API ไม่สำเร็จ' });
  }
});

app.post('/api/admin/orders/:id/fulfill-499k', verifyToken, verifyAdmin, async (req, res) => {
  try {
    const order = await Order.findById(req.params.id);
    if (!order) return res.status(404).json({ message: 'ไม่พบคำสั่งซื้อนี้' });
    if (order.status !== 'pending_499k') {
      return res.status(400).json({ message: 'คำสั่งซื้อนี้ถูกดำเนินการไปแล้ว' });
    }

    let apiProdId = order.apiProductId;
    let product = order.productId ? await Product.findById(order.productId) : null;
    if (!apiProdId && product) apiProdId = product.apiProductId;
    if (!apiProdId) return res.status(400).json({ message: 'ไม่พบรหัสสินค้า 499K ของออเดอร์นี้' });

    const payload499k = {
      product_id: apiProdId,
      ref: crypto.randomUUID()
    };

    if (order.durationDays) {
      payload499k.type = 'rental';
      payload499k.duration_days = order.durationDays;
      const now = new Date();
      let startObj = order.requestedStartAt ? new Date(order.requestedStartAt) : new Date(now);
      if (isNaN(startObj.getTime()) || startObj < now) {
        startObj = new Date(now);
      }
      startObj.setMinutes(startObj.getMinutes() >= 30 ? 30 : 0, 0, 0);
      payload499k.start_at = startObj.toISOString();
      if (order.requestedAccountId) {
        payload499k.account_id = Number.isFinite(Number(order.requestedAccountId))
          ? Number(order.requestedAccountId)
          : order.requestedAccountId;
      }
    }

    const response = await fetch('https://store.499k-network.com/api/v1/orders', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${process.env.API_499K_KEY}` },
      body: JSON.stringify(payload499k)
    });
    const apiData = await response.json();

    if (!apiData.success) {
      if (apiData.error?.code === 'INSUFFICIENT_BALANCE') {
        const need = order.costPrice ? `฿${Number(order.costPrice).toFixed(2)}` : 'ตามต้นทุน';
        return res.status(400).json({ message: `❌ เงินในเว็บ 499K ยังไม่พอ (กรุณาเติมเข้า 499K อย่างน้อย ${need} แล้วกดส่งอีกครั้ง)` });
      }
      return res.status(400).json({ message: `❌ 499K: ${apiData.error?.message || 'ส่งของไม่สำเร็จ'}` });
    }

    const account = apiData.data?.account;
    order.apiOrderNo = apiData.data?.order_no || null;
    if (apiData.data && apiData.data.start_at && apiData.data.end_at) {
      order.startAt = new Date(apiData.data.start_at);
      order.expiresAt = new Date(apiData.data.end_at);
    }
    order.licenseKey = account
      ? `ID: ${account.username} | Pass: ${account.password}`
      : 'ID: รอระบบ 499K จัดสรร (ทักดิสคอร์ดแอดมินหากไม่ขึ้น)';
    order.status = 'completed';
    await order.save();

    if (product) {
      product.soldCount += 1;
      product.apiStock = Math.max(0, (product.apiStock || 0) - 1);
      await product.save();
    }

    const buyer = await User.findById(order.userId).select('username tag').lean();
    io.emit('orderFulfilled', {
      userId: String(order.userId),
      orderId: String(order._id),
      orderCode: order.orderCode,
      productName: order.productName
    });

    sendDiscordAlert(
      "✅ ส่งของ 499K ให้ลูกค้าสำเร็จแล้ว!",
      `**รหัสคำสั่งซื้อ:** \`#${order.orderCode}\`\n**ลูกค้า:** ${buyer ? `${buyer.username}#${buyer.tag || '0000'}` : order.userId}\n**สินค้า:** ${order.productName}\n**ข้อมูลจัดส่ง:** \`${order.licenseKey}\``,
      65280
    );

    res.json({ success: true, message: `✓ ส่งบัญชี Steam ให้ออเดอร์ #${order.orderCode} สำเร็จแล้ว!`, order });
  } catch (err) {
    res.status(500).json({ message: 'เกิดข้อผิดพลาดในการส่งของ 499K: ' + err.message });
  }
});

app.post('/api/admin/orders/:id/refund-499k', verifyToken, verifyAdmin, async (req, res) => {
  try {
    const order = await Order.findById(req.params.id);
    if (!order) return res.status(404).json({ message: 'ไม่พบคำสั่งซื้อนี้' });
    if (order.status !== 'pending_499k') {
      return res.status(400).json({ message: 'คำสั่งซื้อนี้ไม่ได้อยู่ในสถานะรอส่ง 499K' });
    }

    order.status = 'refunded';
    await order.save();

    const refundedUser = await User.findByIdAndUpdate(
      order.userId,
      { $inc: { balance: Number(order.price) || 0 } },
      { new: true }
    );

    io.emit('orderFulfilled', {
      userId: String(order.userId),
      orderId: String(order._id),
      orderCode: order.orderCode,
      productName: order.productName,
      refunded: true
    });

    sendDiscordAlert(
      "↩️ ยกเลิกและคืนเงินออเดอร์ 499K แล้ว",
      `**รหัสคำสั่งซื้อ:** \`#${order.orderCode}\`\n**ลูกค้า:** ${refundedUser ? `${refundedUser.username}#${refundedUser.tag || '0000'}` : order.userId}\n**สินค้า:** ${order.productName}\n**คืนเงินเข้ากระเป๋า:** ฿${Number(order.price || 0).toFixed(2)}`,
      15158332
    );

    res.json({ success: true, message: `✓ ยกเลิกและคืนเงิน ฿${Number(order.price || 0).toFixed(2)} เข้ากระเป๋าลูกค้าเรียบร้อยแล้ว` });
  } catch (err) {
    res.status(500).json({ message: 'เกิดข้อผิดพลาดในการคืนเงิน' });
  }
});

// ==========================================
// 🔑 ระบบจัดการออเดอร์ XTRAXIA (Fulfill / Refund / เช็กสถานะ / รีเซ็ต HWID)
// ==========================================
app.post('/api/admin/orders/:id/fulfill-xtraxia', verifyToken, verifyAdmin, async (req, res) => {
  try {
    const crypto = require('crypto');
    const order = await Order.findById(req.params.id);
    if (!order) return res.status(404).json({ message: 'ไม่พบคำสั่งซื้อนี้' });
    if (order.status !== 'pending_xtraxia') {
      return res.status(400).json({ message: 'คำสั่งซื้อนี้ถูกดำเนินการไปแล้ว' });
    }

    let apiRes;
    let xRef = order.xtraxiaRef;

    // ถ้ามี xtraxiaRef อยู่แล้ว (กรณี pending/review จากผู้ขาย) ให้เช็กสถานะ ห้ามสั่งซ้ำ!
    if (xRef) {
      apiRes = await callXtraxiaApi('/orders/' + encodeURIComponent(xRef));
    } else {
      if (!order.xtraxiaVariantId) {
        return res.status(400).json({ message: 'ไม่พบรหัสแพ็กเกจ XTRAXIA ของออเดอร์นี้' });
      }
      xRef = `socx-fulfill-${Date.now()}-${crypto.randomBytes(4).toString('hex')}`;
      apiRes = await callXtraxiaApi('/orders', {
        variant_id: order.xtraxiaVariantId,
        quantity: 1,
        ref: xRef
      });
    }

    if (!apiRes.ok) {
      if (apiRes.error?.code === 'INSUFFICIENT_BALANCE') {
        const need = order.costPrice ? `฿${Number(order.costPrice).toFixed(2)}` : 'ตามต้นทุน';
        return res.status(400).json({ message: `❌ เงินในเว็บ XTRAXIA ยังไม่พอ (กรุณาเติมเข้า XTRAXIA อย่างน้อย ${need} แล้วกดส่งอีกครั้ง)` });
      }
      return res.status(400).json({ message: `❌ XTRAXIA: ${apiRes.error?.message || 'ส่งของไม่สำเร็จ'}` });
    }

    const xOrder = apiRes.data?.order;
    if (!xOrder) {
      return res.status(500).json({ message: '❌ XTRAXIA: รูปแบบข้อมูลคำสั่งซื้อไม่ถูกต้อง' });
    }

    order.xtraxiaRef = xOrder.ref || xRef;
    order.apiOrderNo = xOrder.id || order.apiOrderNo;
    order.xtraxiaOrderStatus = xOrder.status || order.xtraxiaOrderStatus;

    if (xOrder.status === 'pending' || xOrder.status === 'review') {
      await order.save();
      return res.json({
        success: true,
        pending: true,
        message: `⏳ XTRAXIA กำลังเตรียมของ (สถานะ: ${xOrder.status}) กดเช็กอีกครั้งในอีก 30-60 วินาที`,
        order
      });
    }

    if (xOrder.status === 'failed') {
      await order.save();
      return res.status(400).json({ message: `❌ XTRAXIA แจ้งว่าคำสั่งซื้อล้มเหลว: ${xOrder.message || 'กรุณากดคืนเงินลูกค้า'}` });
    }

    order.licenseKey = Array.isArray(xOrder.keys) && xOrder.keys.length > 0
      ? xOrder.keys.join('\n')
      : (xOrder.message || 'ส่งสำเร็จ (ติดต่อแอดมินหากคีย์ไม่ขึ้น)');
    const xFulfillDl = extractXtraxiaDownloadUrl(xOrder);
    if (xFulfillDl) order.downloadUrl = xFulfillDl;
    order.status = 'completed';
    order.xtraxiaOrderStatus = 'completed';
    await order.save();

    const product = order.productId ? await Product.findById(order.productId) : null;
    if (product) {
      product.soldCount += 1;
      const v = (product.xtraxiaVariants || []).find(item => String(item.id) === String(order.xtraxiaVariantId));
      if (v && v.stock !== null && v.stock !== undefined) {
        v.stock = Math.max(0, v.stock - 1);
      }
      const nextStock = computeXtraxiaProductStock(product);
      product.apiStock = nextStock === 'unlimited' ? 999 : nextStock;
      await product.save();
    }

    const buyer = await User.findById(order.userId).select('username tag').lean();
    io.emit('orderFulfilled', {
      userId: String(order.userId),
      orderId: String(order._id),
      orderCode: order.orderCode,
      productName: order.productName
    });

    sendDiscordAlert(
      "✅ ส่งคีย์ XTRAXIA ให้ลูกค้าสำเร็จแล้ว!",
      `**รหัสคำสั่งซื้อ:** \`#${order.orderCode}\`\n**ลูกค้า:** ${buyer ? `${buyer.username}#${buyer.tag || '0000'}` : order.userId}\n**สินค้า:** ${order.productName}\n**คีย์ที่จัดส่ง:** \`${order.licenseKey}\``,
      65280
    );

    res.json({ success: true, message: `✓ ส่งคีย์ XTRAXIA ให้ออเดอร์ #${order.orderCode} สำเร็จแล้ว!`, order });
  } catch (err) {
    res.status(500).json({ message: 'เกิดข้อผิดพลาดในการส่งของ XTRAXIA: ' + err.message });
  }
});

app.post('/api/admin/orders/:id/refund-xtraxia', verifyToken, verifyAdmin, async (req, res) => {
  try {
    const order = await Order.findById(req.params.id);
    if (!order) return res.status(404).json({ message: 'ไม่พบคำสั่งซื้อนี้' });
    if (order.status !== 'pending_xtraxia') {
      return res.status(400).json({ message: 'คำสั่งซื้อนี้ไม่ได้อยู่ในสถานะรอส่ง XTRAXIA' });
    }

    order.status = 'refunded';
    await order.save();

    const refundedUser = await User.findByIdAndUpdate(
      order.userId,
      { $inc: { balance: Number(order.price) || 0 } },
      { new: true }
    );

    io.emit('orderFulfilled', {
      userId: String(order.userId),
      orderId: String(order._id),
      orderCode: order.orderCode,
      productName: order.productName,
      refunded: true
    });

    sendDiscordAlert(
      "↩️ ยกเลิกและคืนเงินออเดอร์ XTRAXIA แล้ว",
      `**รหัสคำสั่งซื้อ:** \`#${order.orderCode}\`\n**ลูกค้า:** ${refundedUser ? `${refundedUser.username}#${refundedUser.tag || '0000'}` : order.userId}\n**สินค้า:** ${order.productName}\n**คืนเงินเข้ากระเป๋า:** ฿${Number(order.price || 0).toFixed(2)}`,
      15158332
    );

    res.json({ success: true, message: `✓ ยกเลิกและคืนเงิน ฿${Number(order.price || 0).toFixed(2)} เข้ากระเป๋าลูกค้าเรียบร้อยแล้ว` });
  } catch (err) {
    res.status(500).json({ message: 'เกิดข้อผิดพลาดในการคืนเงิน' });
  }
});

// 🔄 ลูกค้าหรือแอดมินเช็กสถานะออเดอร์ XTRAXIA ที่ค้าง pending / review
app.post('/api/orders/:id/check-xtraxia', verifyToken, async (req, res) => {
  try {
    const order = await Order.findById(req.params.id);
    if (!order) return res.status(404).json({ message: 'ไม่พบคำสั่งซื้อนี้' });
    const reqUser = await User.findById(req.userId).select('isAdmin').lean();
    if (String(order.userId) !== String(req.userId) && !reqUser?.isAdmin) {
      return res.status(403).json({ message: 'ไม่มีสิทธิ์เข้าถึงคำสั่งซื้อนี้' });
    }
    if (order.status !== 'pending_xtraxia') {
      return res.json({ success: true, status: order.status, order, message: 'คำสั่งซื้อนี้ดำเนินการเสร็จสิ้นแล้ว' });
    }
    if (!order.xtraxiaRef) {
      return res.json({ success: true, status: order.status, order, message: 'แอดมินกำลังจัดเตรียมคีย์ให้คุณ กรุณารอสักครู่' });
    }

    const apiRes = await callXtraxiaApi('/orders/' + encodeURIComponent(order.xtraxiaRef));
    if (!apiRes.ok) {
      return res.status(400).json({ message: `❌ XTRAXIA: ${apiRes.error?.message || 'เช็กสถานะไม่สำเร็จ'}` });
    }

    const xOrder = apiRes.data?.order;
    if (!xOrder) return res.status(500).json({ message: 'รูปแบบข้อมูลไม่ถูกต้อง' });

    order.xtraxiaOrderStatus = xOrder.status;
    if (xOrder.status === 'completed') {
      order.licenseKey = Array.isArray(xOrder.keys) && xOrder.keys.length > 0 ? xOrder.keys.join('\n') : (xOrder.message || '');
      const xCheckDl = extractXtraxiaDownloadUrl(xOrder);
      if (xCheckDl) order.downloadUrl = xCheckDl;
      order.status = 'completed';
      await order.save();
      io.emit('orderFulfilled', { userId: String(order.userId), orderId: String(order._id), orderCode: order.orderCode, productName: order.productName });
      return res.json({ success: true, status: 'completed', order, message: '✓ ได้รับคีย์เรียบร้อยแล้ว!' });
    }
    if (xOrder.status === 'failed') {
      order.status = 'refunded';
      await order.save();
      await User.findByIdAndUpdate(order.userId, { $inc: { balance: Number(order.price) || 0 } });
      return res.json({ success: true, status: 'refunded', order, message: 'คำสั่งซื้อไม่สำเร็จ ระบบคืนเงินเข้ากระเป๋าคุณเรียบร้อยแล้ว' });
    }

    await order.save();
    return res.json({ success: true, status: 'pending_xtraxia', xtraxiaStatus: xOrder.status, order, message: `ผู้ขายกำลังเตรียมของ (${xOrder.status}) กรุณาลองเช็กใหม่อีก 30-60 วินาที` });
  } catch (err) {
    res.status(500).json({ message: 'เช็กสถานะไม่สำเร็จ: ' + err.message });
  }
});

// 🔧 รีเซ็ตเครื่อง (HWID) สำหรับคีย์ที่ซื้อจาก XTRAXIA
app.post('/api/orders/:id/reset-hwid', verifyToken, async (req, res) => {
  try {
    const order = await Order.findById(req.params.id);
    if (!order) return res.status(404).json({ message: 'ไม่พบคำสั่งซื้อนี้' });
    const reqUser = await User.findById(req.userId).select('isAdmin').lean();
    if (String(order.userId) !== String(req.userId) && !reqUser?.isAdmin) {
      return res.status(403).json({ message: 'ไม่มีสิทธิ์ใช้งานคำสั่งซื้อนี้' });
    }
    if (!order.isXtraxia || order.status !== 'completed' || !order.licenseKey) {
      return res.status(400).json({ message: 'คำสั่งซื้อนี้ไม่รองรับการรีเซ็ต HWID' });
    }

    const firstKey = String(order.licenseKey).split(/\r?\n/).map(s => s.trim()).filter(Boolean)[0];
    if (!firstKey) return res.status(400).json({ message: 'ไม่พบคีย์สำหรับรีเซ็ตเครื่อง' });

    const payload = { key: firstKey };
    if (order.apiOrderNo) payload.order_id = order.apiOrderNo;

    const apiRes = await callXtraxiaApi('/keys/reset', payload);
    if (!apiRes.ok) {
      return res.status(400).json({ message: `❌ รีเซ็ตเครื่องไม่สำเร็จ: ${apiRes.error?.message || 'สินค้านี้ไม่รองรับหรือครบสิทธิ์รายวันแล้ว'}` });
    }

    res.json({ success: true, message: '✓ รีเซ็ตเครื่อง (HWID) สำเร็จแล้ว!', data: apiRes.data });
  } catch (err) {
    res.status(500).json({ message: 'เกิดข้อผิดพลาดในการรีเซ็ตเครื่อง: ' + err.message });
  }
});

// ==========================================
// 📣 Popup โปรโมชันหน้าแรก & 📊 ประวัติออเดอร์/เติมเงินทั้งร้าน (Admin)
// ==========================================
app.get('/api/popup', async (req, res) => {
  try {
    const doc = await SitePopup.findOne({ key: 'main_popup' }).lean();
    if (!doc) {
      return res.json({ enabled: false, slides: [] });
    }
    let slides = Array.isArray(doc.slides) ? doc.slides : [];
    if (slides.length === 0 && (doc.title || doc.message || doc.imageUrl)) {
      slides = [{
        title: doc.title || '',
        message: doc.message || '',
        imageUrl: doc.imageUrl || '',
        couponCode: doc.couponCode || '',
        ctaText: doc.ctaText || 'ดูหมวดหมู่',
        ctaTarget: doc.ctaPage || 'shop'
      }];
    }
    res.json({ ...doc, slides });
  } catch (err) {
    res.json({ enabled: false, slides: [] });
  }
});

app.post('/api/admin/popup', verifyToken, verifyAdmin, async (req, res) => {
  try {
    const { enabled, slides, title, message, imageUrl, couponCode, ctaText, ctaPage } = req.body || {};
    let cleanSlides = [];
    if (Array.isArray(slides)) {
      cleanSlides = slides
        .slice(0, 10)
        .map((s) => ({
          title: String(s?.title || '').trim(),
          message: String(s?.message || '').trim(),
          imageUrl: String(s?.imageUrl || '').trim(),
          imagePosX: s?.imagePosX !== undefined && !isNaN(parseFloat(s.imagePosX)) ? Math.max(0, Math.min(100, parseFloat(s.imagePosX))) : 50,
          imagePosY: s?.imagePosY !== undefined && !isNaN(parseFloat(s.imagePosY)) ? Math.max(0, Math.min(100, parseFloat(s.imagePosY))) : 50,
          imageZoom: s?.imageZoom !== undefined && !isNaN(parseFloat(s.imageZoom)) ? Math.max(1, Math.min(2.5, parseFloat(s.imageZoom))) : 1,
          couponCode: String(s?.couponCode || '').trim().toUpperCase(),
          ctaText: String(s?.ctaText || 'ดูหมวดหมู่').trim(),
          ctaTarget: String(s?.ctaTarget || 'shop').trim()
        }))
        .filter((s) => s.title || s.message || s.imageUrl);
    } else if (title || message || imageUrl) {
      cleanSlides = [{
        title: String(title || '').trim(),
        message: String(message || '').trim(),
        imageUrl: String(imageUrl || '').trim(),
        couponCode: String(couponCode || '').trim().toUpperCase(),
        ctaText: String(ctaText || 'ดูหมวดหมู่').trim(),
        ctaTarget: String(ctaPage || 'shop').trim()
      }];
    }
    const first = cleanSlides[0] || {};
    const updated = await SitePopup.findOneAndUpdate(
      { key: 'main_popup' },
      {
        key: 'main_popup',
        enabled: Boolean(enabled),
        slides: cleanSlides,
        title: first.title || '',
        message: first.message || '',
        imageUrl: first.imageUrl || '',
        couponCode: first.couponCode || '',
        ctaText: first.ctaText || 'ดูหมวดหมู่',
        ctaPage: first.ctaTarget || 'shop',
        updatedAt: new Date()
      },
      { upsert: true, new: true }
    );
    res.json({
      success: true,
      popup: updated,
      message: updated.enabled
        ? `บันทึกและเปิดใช้งานโปสเตอร์ (${cleanSlides.length} สไลด์) แล้ว!`
        : 'ปิดการแสดงโปสเตอร์ต้อนรับเรียบร้อยแล้ว'
    });
  } catch (err) {
    console.error('Admin popup save error:', err);
    res.status(500).json({ message: 'บันทึกการตั้งค่าโปสเตอร์ไม่สำเร็จ' });
  }
});

app.get('/api/home-featured', async (req, res) => {
  try {
    const doc = await SitePopup.findOne({ key: 'home_featured' }).lean();
    const ids = Array.isArray(doc?.featuredProductIds) ? doc.featuredProductIds.map(String).filter(Boolean) : [];
    res.json({ productIds: ids });
  } catch (err) {
    res.json({ productIds: [] });
  }
});

app.post('/api/admin/home-featured', verifyToken, verifyAdmin, async (req, res) => {
  try {
    const raw = req.body?.productIds;
    const cleanIds = Array.isArray(raw)
      ? [...new Set(raw.map(x => String(x || '').trim()).filter(Boolean))].slice(0, 8)
      : [];
    const updated = await SitePopup.findOneAndUpdate(
      { key: 'home_featured' },
      { key: 'home_featured', featuredProductIds: cleanIds, updatedAt: new Date() },
      { upsert: true, new: true }
    );
    io.emit('homeFeaturedUpdated', { productIds: updated.featuredProductIds || [] });
    res.json({
      success: true,
      productIds: updated.featuredProductIds || [],
      message: cleanIds.length > 0
        ? `บันทึกสินค้ายอดฮิตหน้า Home (${cleanIds.length} รายการ) เรียบร้อยแล้ว!`
        : 'รีเซ็ตเป็นแสดงสินค้าปักหมุดอัตโนมัติเรียบร้อยแล้ว'
    });
  } catch (err) {
    res.status(500).json({ message: 'บันทึกสินค้ายอดฮิตหน้า Home ไม่สำเร็จ' });
  }
});

app.get('/api/admin/all-orders', verifyToken, verifyAdmin, async (req, res) => {
  try {
    const orders = await Order.find().sort({ createdAt: -1 }).limit(150).lean();
    const userIds = [...new Set(orders.map(o => String(o.userId)))];
    const users = await User.find({ _id: { $in: userIds } }).select('username tag email').lean();
    const userMap = new Map(users.map(u => [String(u._id), u]));

    const enriched = orders.map(o => {
      const u = userMap.get(String(o.userId));
      return {
        ...o,
        buyerUsername: u ? u.username : 'Unknown',
        buyerTag: u ? u.tag : '',
        buyerEmail: u ? u.email : ''
      };
    });
    res.json(enriched);
  } catch (err) {
    res.status(500).json({ message: 'ดึงประวัติออเดอร์ทั้งร้านไม่สำเร็จ' });
  }
});

app.get('/api/admin/all-refills', verifyToken, verifyAdmin, async (req, res) => {
  try {
    const refills = await Refill.find().sort({ date: -1 }).limit(150).lean();
    const userIds = [...new Set(refills.map(r => String(r.userId)))];
    const users = await User.find({ _id: { $in: userIds } }).select('username tag email').lean();
    const userMap = new Map(users.map(u => [String(u._id), u]));

    const enriched = refills.map(r => {
      const u = userMap.get(String(r.userId));
      return {
        ...r,
        username: u ? u.username : 'Unknown',
        tag: u ? u.tag : '',
        email: u ? u.email : ''
      };
    });
    res.json(enriched);
  } catch (err) {
    res.status(500).json({ message: 'ดึงประวัติการเติมเงินทั้งร้านไม่สำเร็จ' });
  }
});

// ==========================================
// 🎫 API ตรวจสอบและเคลมรหัสคำสั่งซื้อใหม่เข้าเว็บ Ticket (กันลูกค้าเก่าใช้ซ้ำ)
// ==========================================
const ORDER_CODE_REGEX = /^SOC-[A-F0-9]{8}$/;

app.get('/api/orders/check-claim', async (req, res) => {
  try {
    const code = String(req.query.code || '').trim().toUpperCase();
    if (!ORDER_CODE_REGEX.test(code)) {
      return res.status(400).json({ ok: false, message: 'รหัสคำสั่งซื้อไม่ถูกต้อง หรือเป็นคำสั่งซื้อเก่าก่อนเปลี่ยนระบบ' });
    }
    const order = await Order.findOne({ orderCode: code, status: 'completed' }).lean();
    if (!order) {
      return res.status(404).json({ ok: false, message: 'ไม่พบรหัสคำสั่งซื้อนี้ในระบบ' });
    }
    if (order.ticketClaimed) {
      return res.status(409).json({ ok: false, message: 'รหัสคำสั่งซื้อนี้ถูกใช้รับสินค้าและรับยศไปแล้ว' });
    }
    return res.json({
      ok: true,
      order: {
        orderCode: order.orderCode,
        productName: order.productName,
        price: order.price,
        createdAt: order.createdAt
      }
    });
  } catch (err) {
    return res.status(500).json({ ok: false, message: 'เกิดข้อผิดพลาดในการตรวจสอบคำสั่งซื้อ' });
  }
});

app.post('/api/orders/claim-ticket', async (req, res) => {
  try {
    const code = String(req.body?.orderCode || '').trim().toUpperCase();
    const discordId = String(req.body?.discordId || '').trim();
    const ticketId = String(req.body?.ticketId || '').trim();

    if (!ORDER_CODE_REGEX.test(code)) {
      return res.status(400).json({ ok: false, message: 'รหัสคำสั่งซื้อไม่ถูกต้อง หรือเป็นคำสั่งซื้อเก่าก่อนเปลี่ยนระบบ' });
    }
    if (!discordId) {
      return res.status(400).json({ ok: false, message: 'ไม่พบข้อมูล Discord ID ผู้รับสินค้า' });
    }

    const claimed = await Order.findOneAndUpdate(
      {
        orderCode: code,
        status: 'completed',
        ticketClaimed: { $ne: true }
      },
      {
        $set: {
          ticketClaimed: true,
          claimedAt: new Date(),
          claimedByDiscordId: discordId,
          claimedTicketId: ticketId || null
        }
      },
      { new: true }
    );

    if (!claimed) {
      const existing = await Order.findOne({ orderCode: code }).lean();
      if (existing && existing.ticketClaimed) {
        return res.status(409).json({ ok: false, message: 'รหัสคำสั่งซื้อนี้ถูกใช้รับสินค้าและรับยศไปแล้ว' });
      }
      return res.status(404).json({ ok: false, message: 'ไม่พบรหัสคำสั่งซื้อนี้ในระบบ' });
    }

    return res.json({
      ok: true,
      order: {
        orderCode: claimed.orderCode,
        productName: claimed.productName,
        price: claimed.price,
        createdAt: claimed.createdAt
      }
    });
  } catch (err) {
    return res.status(500).json({ ok: false, message: 'เกิดข้อผิดพลาดในการยืนยันรับสินค้า' });
  }
});

// ==========================================
// 🛡️ API ขอโค้ด Steam Guard จาก 499K แบบไม่ต้องกรอกเหตุผล
// ==========================================
app.post('/api/orders/:id/steam-guard', verifyToken, async (req, res) => {
  try {
    const order = await Order.findOne({ _id: req.params.id, userId: req.userId });
    if (!order || !order.apiOrderNo) {
      return res.status(404).json({ message: 'ไม่พบรหัสอ้างอิงสำหรับขอโค้ด (ออเดอร์เก่าจะขอไม่ได้)' });
    }

    const response = await fetch(`https://store.499k-network.com/api/v1/orders/${order.apiOrderNo}/code`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${process.env.API_499K_KEY}` },
      body: JSON.stringify({ reason: 'ลูกค้าขอโค้ดผ่านหน้าเว็บเพื่อเข้าสู่ระบบ' }) // แอบส่งเนียนๆ ไปเลย
    });

    const apiData = await response.json();

    if (!apiData.success) {
      return res.status(400).json({ message: apiData.error?.message || 'ไม่สามารถดึงโค้ดได้' });
    }

    res.json({ success: true, code: apiData.data.code });
  } catch (err) {
    res.status(500).json({ message: 'เซิร์ฟเวอร์ขัดข้องตอนดึงโค้ด' });
  }
});

app.post('/api/admin/users/balance', verifyToken, verifyAdmin, async (req, res) => {
  try {
    const { userId, amount, action } = req.body;
    const user = await User.findById(userId);
    if (!user) return res.status(404).json({ message: 'ไม่พบผู้ใช้' });

    const numAmount = parseFloat(amount);
    if (action === 'add') {
      user.balance += numAmount;
    } else if (action === 'subtract') {
      user.balance = Math.max(0, user.balance - numAmount);
    }
    
    await user.save();
    res.json({ success: true, message: `อัปเดตยอดเงินให้ ${user.username}#${user.tag} เป็น ฿${user.balance} สำเร็จ!` });
  } catch (err) {
    res.status(500).json({ message: 'เกิดข้อผิดพลาดในการอัปเดตยอดเงิน' });
  }
});

// 🔑 แอดมินตั้งรหัสผ่านใหม่ให้ลูกค้าโดยตรงจากหน้าหลังบ้าน (ไม่ต้องง้อเมล OTP)
app.post('/api/admin/users/:id/reset-password', verifyToken, verifyAdmin, async (req, res) => {
  try {
    const { newPassword } = req.body;
    if (!newPassword || String(newPassword).trim().length < 4) {
      return res.status(400).json({ message: 'กรุณาระบุรหัสผ่านใหม่อย่างน้อย 4 ตัวอักษร' });
    }

    const user = await User.findById(req.params.id);
    if (!user) return res.status(404).json({ message: 'ไม่พบผู้ใช้งานนี้' });

    user.password = await bcrypt.hash(String(newPassword).trim(), 10);
    user.resetCode = null;
    user.resetCodeExpires = null;
    await user.save();

    sendDiscordAlert(
      "🔑 แอดมินรีเซ็ตรหัสผ่านสำเร็จ",
      `**ผู้ใช้:** ${user.username}#${user.tag || '0000'}\n**อีเมล:** ${user.email}`,
      3066993
    );

    res.json({
      success: true,
      message: `ตั้งรหัสผ่านใหม่ให้ ${user.username}#${user.tag || '0000'} สำเร็จ!`
    });
  } catch (err) {
    res.status(500).json({ message: 'เกิดข้อผิดพลาดในการรีเซ็ตรหัสผ่าน' });
  }
});

// ==========================================
// 📊 API ดึงข้อมูลสถิติหน้าแอดมิน (จำนวนคน / ยอดขายรวม)
// ==========================================
app.get('/api/admin/stats', verifyToken, verifyAdmin, async (req, res) => {
  try {
    const usersCount = await User.countDocuments();
    const sales = await Order.aggregate([
      { $match: { status: 'completed' } },
      { $group: { _id: null, total: { $sum: '$price' } } }
    ]);
    const totalSales = sales.length > 0 ? sales[0].total : 0;
    res.json({ usersCount, totalSales });
  } catch (err) {
    res.status(500).json({ message: 'Error loading stats' });
  }
});

// ==========================================
// 👥 API ดึงรายชื่อผู้ใช้งานทั้งหมด
// ==========================================
app.get('/api/admin/users', verifyToken, verifyAdmin, async (req, res) => {
  try {
    const users = await User.find().select('-password').sort({ createdAt: -1 });
    res.json(users);
  } catch (err) {
    res.status(500).json({ message: 'Error loading users' });
  }
});

app.post('/api/admin/add-keys', verifyToken, verifyAdmin, async (req, res) => {
  try {
    const { productName, keysString } = req.body;
    const keysArray = keysString.split('\n').filter(k => k.trim() !== "");
    
    const keyDocs = keysArray.map(k => ({
      productName: productName,
      keyText: k.trim(),
      isUsed: false
    }));
    
    await Key.insertMany(keyDocs);
    res.json({ success: true, count: keysArray.length });
  } catch (err) {
    if (err.code === 11000) {
      return res.status(400).json({ success: false, message: 'มีคีย์นี้อยู่ในระบบแล้ว (ห้ามใส่คีย์ซ้ำ)' });
    }
    res.status(500).json({ success: false, message: 'เกิดข้อผิดพลาดในการเพิ่มคีย์' });
  }
});

// ==========================================
// 🎮 ระบบเชื่อมต่อและซิงค์ API 499K Network (รองรับ Auto-Sync ทุก 30 นาที)
// ==========================================
let isSyncing499k = false;

async function runSync499k() {
  if (!process.env.API_499K_KEY) {
    return { success: false, message: 'ยังไม่ได้ตั้งค่า API_499K_KEY' };
  }
  if (isSyncing499k) {
    return { success: false, message: 'กำลังซิงค์ข้อมูล 499K อยู่ กรุณารอสักครู่' };
  }
  isSyncing499k = true;
  try {
    const response = await fetch('https://store.499k-network.com/api/v1/products?expand=steam', { 
      method: 'GET',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${process.env.API_499K_KEY}` 
      }
    });

    const data = await response.json();
    if (!response.ok || !data.success) {
      return { success: false, status: 400, message: '499K ฟ้องว่ามี Error', details: data };
    }
    if (!data.data || !Array.isArray(data.data.products)) {
      return { success: false, status: 400, message: 'ข้อมูลจาก 499K ผิดรูปแบบ ไม่พบรายการสินค้า' };
    }

    let addedCount = 0;
    let updatedCount = 0;

    for (const p of data.data.products) {
      const rawPrice = parseFloat(p.price) || 15;
      let myPrice = rawPrice + 15;
      if (p.name && p.name.toLowerCase().includes('subnautica')) {
        myPrice = 40;
      }
      myPrice = Math.ceil(myPrice / 10) * 10;

      let customBadge = 'STEAM OFFLINE';
      if (p.type === 'rental') {
        customBadge = 'ไอดีเช่า';
      }

      const existingProduct = await Product.findOne({ apiProductId: String(p.product_id) });

      if (existingProduct) {
        if (!existingProduct.isCustomPrice) {
          existingProduct.price = myPrice;
        }
        if (!String(existingProduct.image || '').startsWith('data:')) {
          existingProduct.image = p.image || existingProduct.image || '/images/5.jpg';
        }
        existingProduct.apiStock = parseInt(p.stock) || 0;
        existingProduct.costPrice = rawPrice;
        existingProduct.denuvo = p.denuvo || false;
        existingProduct.badge = customBadge;
        await existingProduct.save();
        updatedCount++;
      } else {
        let desc = 'เกม PC แท้ (Offline)';
        if (p.steam && Array.isArray(p.steam.genres)) desc = p.steam.genres.join(', ');
        let cat = p.platform || 'API Game';
        if (cat.toLowerCase() === 'steam') cat = 'Steam Game';

        const newProduct = new Product({
          name: p.name || 'ไม่มีชื่อสินค้า',
          description: desc,
          category: cat,
          price: myPrice,
          badge: customBadge,
          image: p.image || '/images/5.jpg',
          is499k: true,
          apiProductId: String(p.product_id),
          apiStock: parseInt(p.stock) || 0,
          costPrice: rawPrice,
          denuvo: p.denuvo || false
        });
        await newProduct.save();
        addedCount++;
      }
    }

    rentalStatusCache.fetchedAt = 0;
    return {
      success: true,
      addedCount,
      updatedCount,
      message: `ดึงของสำเร็จ! เพิ่มใหม่ ${addedCount} รายการ, อัปเดต ${updatedCount} รายการ`
    };
  } finally {
    isSyncing499k = false;
  }
}

app.post('/api/admin/sync-499k', verifyToken, verifyAdmin, async (req, res) => {
  try {
    const result = await runSync499k();
    if (!result.success) {
      return res.status(result.status || 400).json(result);
    }
    res.json({ success: true, message: result.message });
  } catch (err) {
    console.error("499K Sync Error:", err);
    res.status(500).json({ success: false, message: `ระบบพัง: ${err.message}` });
  }
});

// ⏱️ ตั้งเวลา Auto-Sync สต็อก 499K อัตโนมัติทุก 30 นาที (ไม่ทับราคาที่แอดมินกำหนดเอง)
setTimeout(() => {
  if (process.env.API_499K_KEY) {
    runSync499k()
      .then((r) => console.log('🔄 Auto-Sync 499K (Startup):', r.message))
      .catch((e) => console.error('Auto-Sync 499K Error:', e.message));
  }
}, 15000);

setInterval(() => {
  if (process.env.API_499K_KEY) {
    runSync499k()
      .then((r) => console.log('🔄 Auto-Sync 499K (30m):', r.message))
      .catch((e) => console.error('Auto-Sync 499K Error:', e.message));
  }
}, 30 * 60 * 1000);

// ==========================================
// 🔑 ระบบเชื่อมต่อและซิงค์ API XTRAXIA RESELLER (รองรับ Auto-Sync ทุก 30 นาที)
// ==========================================
const XTRAXIA_API_BASE = 'https://xtraxiareseller.web2u.xyz/api/v1';

async function callXtraxiaApi(apiPath, body = null) {
  const apiKey = process.env.API_XTRAXIA_KEY;
  if (!apiKey) {
    return { ok: false, status: 500, error: { code: 'NO_API_KEY', message: 'ยังไม่ได้ตั้งค่า API_XTRAXIA_KEY บนเซิร์ฟเวอร์' } };
  }
  const res = await fetch(`${XTRAXIA_API_BASE}${apiPath}`, {
    method: body ? 'POST' : 'GET',
    headers: {
      'Authorization': `Bearer ${apiKey}`,
      'Content-Type': 'application/json'
    },
    body: body ? JSON.stringify(body) : undefined
  });

  const text = await res.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch (e) {
    if (text.includes('Just a moment') || res.status === 403) {
      return { ok: false, status: res.status, error: { code: 'CLOUDFLARE_BLOCK', message: 'ติดด่านตรวจ Cloudflare กรุณาแจ้งร้าน XTRAXIA เปิด path /api/v1/' } };
    }
    return { ok: false, status: res.status, error: { code: 'INVALID_RESPONSE', message: 'เซิร์ฟเวอร์ XTRAXIA ตอบกลับผิดรูปแบบ' } };
  }

  if (!json || !json.ok) {
    return {
      ok: false,
      status: res.status,
      error: json?.error || { code: 'API_ERROR', message: 'ไม่สามารถเชื่อมต่อ XTRAXIA ได้' }
    };
  }
  return { ok: true, status: res.status, data: json.data };
}

function calcXtraxiaTopupGross(netCost) {
  const cost = Math.max(0, Number(netCost) || 0);
  if (cost <= 0) return 0;
  // ซอง TrueMoney เข้า XTRAXIA หักค่าธรรมเนียม 2.9% ต่อซอง + ปัดเศษ (ขั้นต่ำ 10 บาท)
  let gross = Math.max(10, Math.ceil(cost / 0.971));
  while (Math.floor(gross * 0.971) < cost) {
    gross += 1;
  }
  return gross;
}

function calcXtraxiaSellPrice(rawCost) {
  const cost = Number(rawCost) || 0;
  let profit = 15;
  if (cost >= 500) profit = 100;
  else if (cost >= 300) profit = 70;
  else if (cost >= 150) profit = 50;
  else if (cost >= 80) profit = 30;
  else if (cost >= 40) profit = 20;
  return Math.ceil((cost + profit) / 10) * 10;
}

function normalizeXtraxiaName(str) {
  return String(str || '')
    .replace(/\s*-\s*XTRAXIA\s*$/i, '')
    .replace(/\([^)]*\)/g, ' ')
    .replace(/[^\p{L}\p{N}]+/gu, ' ')
    .toLowerCase()
    .replace(/\s+/g, ' ')
    .trim();
}

function normalizeXtraxiaVarKey(label, durationMinutes) {
  const l = String(label || '').toLowerCase().trim();
  if (l.includes('lifetime') || l.includes('ถาวร') || l.includes('ถาว')) return 'lifetime';
  if (durationMinutes && Number.isFinite(Number(durationMinutes))) {
    const mins = Number(durationMinutes);
    if (mins > 0) return `m_${mins}`;
  }
  const dayMatch = l.match(/(\d+)\s*(?:วัน|day|days|d\b)/i);
  if (dayMatch) return `m_${parseInt(dayMatch[1], 10) * 1440}`;
  const hrMatch = l.match(/(\d+)\s*(?:ชั่วโมง|ชม\.?|hr|hour|hours|h\b)/i);
  if (hrMatch) return `m_${parseInt(hrMatch[1], 10) * 60}`;
  return l.replace(/\s+/g, '');
}

function resolveXtraxiaRscText(html, rawVal) {
  if (!rawVal || typeof rawVal !== 'string') return '';
  const ref = rawVal.match(/^\$([0-9a-zA-Z]+)$/);
  if (!ref) return rawVal;
  const id = ref[1];
  const re = new RegExp(`${id}:T([0-9a-fA-F]+),`);
  const m = html.match(re);
  if (!m) return '';
  const byteLen = parseInt(m[1], 16);
  const start = m.index + m[0].length;
  let raw = '';
  for (let i = start; i < html.length && i < start + byteLen * 3 + 200; i++) {
    const ch = html[i];
    if (ch === '\\') {
      const next = html[i + 1] || '';
      if (next === 'n') { raw += '\n'; i++; }
      else if (next === 'r') { raw += '\r'; i++; }
      else if (next === 't') { raw += ' '; i++; }
      else if (next === '"') { raw += '"'; i++; }
      else if (next === '\\') { raw += '\\'; i++; }
      else if (next === 'u') {
        const hex = html.slice(i + 2, i + 6);
        if (/^[0-9a-fA-F]{4}$/.test(hex)) {
          raw += String.fromCharCode(parseInt(hex, 16));
          i += 5;
        } else {
          raw += ch;
        }
      } else {
        raw += next;
        i++;
      }
    } else if (ch === '"') {
      break;
    } else {
      raw += ch;
    }
    if (Buffer.byteLength(raw, 'utf8') >= byteLen) break;
  }
  return raw;
}

function cleanXtraxiaDescription(raw) {
  if (!raw) return '';
  let s = String(raw);
  s = s.replace(/\r\n/g, '\n').replace(/\\n/g, '\n').replace(/\\u0026/g, '&');
  s = s.replace(/\{[^}\n]{1,16}\}/g, '');
  s = s.replace(/:[a-zA-Z0-9_]{2,40}:/g, '');
  s = s.replace(/\*\*/g, '');
  s = s.replace(/^\s*#+\s*\|?\s*/gm, '');
  s = s.replace(/^\s*\|+\s*/gm, '');
  s = s.replace(/^\s*>\s*/gm, '• ');
  s = s.replace(/^\s*[•ㆍ·▪▸►\-*]\s*/gm, '• ');
  s = s
    .split('\n')
    .map(line => line.replace(/[ \t]{2,}/g, ' ').trim())
    .filter(line => line.length > 0 && line !== '•' && line !== '|')
    .join('\n');
  s = s.replace(/xtraxiastore\.com/gi, 'societyxshop.in.th');
  return s.trim();
}

function extractXtraxiaDescriptionFromHtml(pHtml) {
  const key = '\\"description\\":\\"';
  const idx = pHtml.indexOf(key);
  if (idx === -1) return '';
  const start = idx + key.length;
  let raw = '';
  for (let i = start; i < pHtml.length && i < start + 12000; i++) {
    if (pHtml[i] === '\\' && pHtml[i + 1] === '"') break;
    if (pHtml[i] === '\\' && pHtml[i + 1] === '\\' && pHtml[i + 2] === '"') {
      raw += '\\"';
      i += 2;
      continue;
    }
    raw += pHtml[i];
  }
  let decoded = raw
    .replace(/\\\\n/g, '\n')
    .replace(/\\n/g, '\n')
    .replace(/\\\\t/g, ' ')
    .replace(/\\u0026/g, '&')
    .replace(/\\\\/g, '\\');
  if (/^\$[0-9a-zA-Z]+$/.test(decoded.trim())) {
    decoded = resolveXtraxiaRscText(pHtml, decoded.trim());
  }
  return cleanXtraxiaDescription(decoded);
}

function extractXtraxiaImageFromHtml(pHtml) {
  const og = pHtml.match(/<meta\s+property="og:image"\s+content="([^"]+)"/i);
  if (og && og[1]) {
    const raw = og[1].replace(/&amp;/g, '&');
    const srcMatch = raw.match(/[?&]src=([^&]+)/);
    if (srcMatch && srcMatch[1]) {
      const decodedPath = decodeURIComponent(srcMatch[1]);
      if (decodedPath.startsWith('/')) return `https://xtraxiastore.com${decodedPath}`;
      if (decodedPath.startsWith('http')) return decodedPath;
    }
    if (raw.startsWith('/')) return `https://xtraxiastore.com${raw}`;
    if (raw.startsWith('http')) return raw;
  }
  const gm = pHtml.match(/\\"gallery\\":\[\\"([^\\"]+)\\"/);
  if (gm && gm[1]) {
    return gm[1].startsWith('/') ? `https://xtraxiastore.com${gm[1]}` : gm[1];
  }
  return '';
}

function resolvePermanentXtraxiaImage(apiImg, storeMatch) {
  const storeImg = storeMatch && storeMatch.image ? storeMatch.image : '';
  const raw = String(apiImg || '').trim();
  const isExpiringDiscord = /^https?:\/\/(cdn\.discordapp\.com|media\.discordapp\.net)\//i.test(raw);
  const isBlockedHost = /inficoz\.xyz/i.test(raw);
  if (isExpiringDiscord || isBlockedHost) {
    if (storeImg) return storeImg;
    if (isExpiringDiscord) {
      const file = raw.split('/').pop().split('?')[0].replace(/\.png$/i, '.webp');
      if (file) return `https://xtraxiastore.com/uploads/images/xtraxiastore/products/${file}`;
    }
  }
  return raw || storeImg || '/images/5.jpg';
}

async function fetchXtraxiaStoreRetailPrices() {
  const storeProducts = [];
  try {
    const listRes = await fetch('https://xtraxiastore.com/products', { signal: AbortSignal.timeout(12000) });
    if (!listRes.ok) return storeProducts;
    const html = await listRes.text();
    const prodPaths = [...new Set([...html.matchAll(/\/product\/id\/[a-zA-Z0-9_-]+/g)].map(m => m[0]))];

    for (let i = 0; i < prodPaths.length; i += 10) {
      const batch = prodPaths.slice(i, i + 10);
      const results = await Promise.all(batch.map(async (pPath) => {
        try {
          const pRes = await fetch(`https://xtraxiastore.com${pPath}`, { signal: AbortSignal.timeout(10000) });
          if (!pRes.ok) return null;
          const pHtml = await pRes.text();
          const tm = pHtml.match(/<title>([^<]+)<\/title>/);
          const rawTitle = tm ? tm[1].replace(/\s*-\s*XTRAXIA\s*$/i, '').replace(/\s*\|.*$/, '').trim() : '';
          const vm = pHtml.match(/\\"variants\\":(\[.*?\])/);
          if (!rawTitle || !vm) return null;
          const parsedVars = JSON.parse(vm[1].replace(/\\"/g, '"'));
          const description = extractXtraxiaDescriptionFromHtml(pHtml);
          const image = extractXtraxiaImageFromHtml(pHtml);
          return {
            rawTitle,
            normTitle: normalizeXtraxiaName(rawTitle),
            description,
            image,
            variants: parsedVars.map(v => ({
              name: String(v.name || ''),
              key: normalizeXtraxiaVarKey(v.name, null),
              price: Number(v.finalPrice ?? v.listPrice ?? 0)
            }))
          };
        } catch (e) {
          return null;
        }
      }));
      for (const r of results) if (r) storeProducts.push(r);
    }
  } catch (e) {
    console.warn('⚠️ Fetch xtraxiastore.com retail prices failed:', e.message);
  }
  return storeProducts;
}

function findMatchingStoreProduct(apiProdName, storeProducts) {
  if (!storeProducts || storeProducts.length === 0) return null;
  const rawLower = String(apiProdName || '').toLowerCase().trim();
  const normApi = normalizeXtraxiaName(apiProdName);
  if (!normApi) return null;

  let found = storeProducts.find(sp => sp.rawTitle.toLowerCase() === rawLower || sp.normTitle === normApi);
  if (found) return found;

  found = storeProducts.find(sp => sp.normTitle.includes(normApi) || normApi.includes(sp.normTitle));
  return found || null;
}

const XTRAXIA_PRICE_OVERRIDES = {
  'valo full': {
    m_1440: 89,   // 1 วัน
    m_4320: 159,  // 3 วัน
    m_10080: 249, // 7 วัน
    m_21600: 349, // 15 วัน
    m_43200: 549, // 30 วัน
    lifetime: 999 // LIFETIME
  },
  'valorant full': {
    m_1440: 89,
    m_4320: 159,
    m_10080: 249,
    m_21600: 349,
    m_43200: 549,
    lifetime: 999
  },
  'valo plus': {
    m_1440: 49,   // 1 วัน
    m_4320: 99,   // 3 วัน
    m_10080: 159, // 7 วัน
    m_43200: 499, // 30 วัน
    lifetime: 999 // LIFETIME
  }
};

function getXtraxiaPriceOverride(apiProdName, vKey) {
  const norm = normalizeXtraxiaName(apiProdName);
  const table = XTRAXIA_PRICE_OVERRIDES[norm];
  if (!table) return null;
  const val = table[vKey];
  return Number.isFinite(val) ? val : null;
}

let isSyncingXtraxia = false;

async function runSyncXtraxia() {
  if (!process.env.API_XTRAXIA_KEY) {
    return { success: false, message: 'ยังไม่ได้ตั้งค่า API_XTRAXIA_KEY' };
  }
  if (isSyncingXtraxia) {
    return { success: false, message: 'กำลังซิงค์ข้อมูล XTRAXIA อยู่ กรุณารอสักครู่' };
  }
  isSyncingXtraxia = true;
  try {
    const [apiRes, storeRetailList] = await Promise.all([
      callXtraxiaApi('/products'),
      fetchXtraxiaStoreRetailPrices()
    ]);
    if (!apiRes.ok) {
      return { success: false, status: 400, message: `XTRAXIA: ${apiRes.error?.message || 'ดึงข้อมูลไม่สำเร็จ'}`, details: apiRes.error };
    }
    const remoteProducts = apiRes.data?.products;
    if (!Array.isArray(remoteProducts)) {
      return { success: false, status: 400, message: 'ข้อมูลจาก XTRAXIA ผิดรูปแบบ ไม่พบรายการสินค้า' };
    }

    let addedCount = 0;
    let updatedCount = 0;
    let retailMatchedCount = 0;

    for (const p of remoteProducts) {
      const rawVariants = (Array.isArray(p.variants) ? p.variants : []).filter(v => {
        const lbl = String(v?.label || '').replace(/\s+/g, '').toLowerCase();
        return !lbl.includes('50เครื่อง') && !lbl.includes('เอาไว้แจก');
      });
      if (rawVariants.length === 0) continue;

      const storeMatch = findMatchingStoreProduct(p.name, storeRetailList);
      if (storeMatch) retailMatchedCount++;

      const mappedVariants = rawVariants
        .map(v => {
          const cost = Number(v.price) || 0;
          const vKey = normalizeXtraxiaVarKey(v.label, v.duration_minutes);
          let sellPrice = calcXtraxiaSellPrice(cost);
          const overridePrice = getXtraxiaPriceOverride(p.name, vKey);
          if (overridePrice !== null && overridePrice >= cost) {
            sellPrice = overridePrice;
          } else if (storeMatch && Array.isArray(storeMatch.variants)) {
            const matchedVar = storeMatch.variants.find(sv => sv.key === vKey) ||
              storeMatch.variants.find(sv => sv.name.toLowerCase().trim() === String(v.label || '').toLowerCase().trim());
            if (matchedVar && Number.isFinite(matchedVar.price) && matchedVar.price >= cost) {
              sellPrice = matchedVar.price;
            }
          }
          return {
            id: String(v.id),
            label: String(v.label || 'มาตรฐาน'),
            durationMinutes: v.duration_minutes ?? null,
            costPrice: cost,
            price: sellPrice,
            stock: v.stock === null || v.stock === undefined ? null : (parseInt(v.stock, 10) || 0),
            available: v.available !== false
          };
        })
        .sort((a, b) => a.costPrice - b.costPrice);

      const activeVariants = mappedVariants.filter(v => v.available !== false);
      const baseVariant = activeVariants[0] || mappedVariants[0];
      const lowestSellPrice = baseVariant ? baseVariant.price : 0;
      const lowestCostPrice = baseVariant ? baseVariant.costPrice : 0;
      const catName = (p.category && p.category.name) ? String(p.category.name).trim() : 'XTRAXIA';
      const totalStockVal = computeXtraxiaProductStock({ xtraxiaAvailable: p.available !== false, xtraxiaVariants: mappedVariants });
      const numericApiStock = totalStockVal === 'unlimited' ? 999 : totalStockVal;

      const existingProduct = await Product.findOne({ xtraxiaProductId: String(p.id) });

      if (existingProduct) {
        const existingVarMap = new Map(
          (Array.isArray(existingProduct.xtraxiaVariants) ? existingProduct.xtraxiaVariants : [])
            .map(v => [String(v.id), v])
        );
        const mergedVariants = mappedVariants.map(v => {
          const prev = existingVarMap.get(String(v.id));
          if (existingProduct.isCustomPrice && prev && Number.isFinite(Number(prev.price))) {
            return { ...v, price: Number(prev.price) };
          }
          return v;
        });

        const mergedActive = mergedVariants.filter(v => v.available !== false);
        const mergedPool = mergedActive.length > 0 ? mergedActive : mergedVariants;
        if (!existingProduct.isCustomPrice) {
          existingProduct.price = lowestSellPrice;
        } else if (mergedPool.length > 0) {
          existingProduct.price = Math.min(...mergedPool.map(v => Number(v.price) || 0));
        }
        existingProduct.name = p.name || existingProduct.name;
        const syncedStoreDesc = storeMatch && storeMatch.description ? storeMatch.description : '';
        if (syncedStoreDesc) existingProduct.description = syncedStoreDesc;
        else if (p.description) existingProduct.description = p.description;
        existingProduct.category = catName;
        if (!String(existingProduct.image || '').startsWith('data:')) {
          const resolvedImg = resolvePermanentXtraxiaImage(p.image || existingProduct.image, storeMatch);
          existingProduct.image = resolvedImg;
        }
        existingProduct.badge = p.badge || existingProduct.badge || 'AUTO KEY';
        existingProduct.isXtraxia = true;
        existingProduct.xtraxiaAvailable = p.available !== false;
        existingProduct.xtraxiaVariants = mergedVariants;
        existingProduct.costPrice = lowestCostPrice;
        existingProduct.apiStock = numericApiStock;
        const apiDlUrl = extractXtraxiaDownloadUrl(p);
        const overrideDlUrl = getXtraxiaDownloadOverride(existingProduct.name);
        if (overrideDlUrl) {
          existingProduct.downloadUrl = overrideDlUrl;
        } else if (apiDlUrl && !existingProduct.downloadUrl) {
          existingProduct.downloadUrl = apiDlUrl;
        } else if (String(existingProduct.downloadUrl || '').includes('loader-xtraxia1.vercel.app')) {
          existingProduct.downloadUrl = '';
        }
        if (/roblox\s*external/i.test(existingProduct.name) && !/รหัสแตกไฟล์/.test(existingProduct.description || '')) {
          existingProduct.description = `${existingProduct.description || ''}\n• รหัสแตกไฟล์: 1`.trim();
        }
        await existingProduct.save();
        updatedCount++;
      } else {
        // ไม่ดึงสินค้า XTRAXIA ที่แอดมินลบออกไปแล้วกลับมาใหม่
        continue;
      }
    }

    return {
      success: true,
      addedCount,
      updatedCount,
      retailMatchedCount,
      message: `ซิงค์ XTRAXIA สำเร็จ! เพิ่มใหม่ ${addedCount} รายการ, อัปเดต ${updatedCount} รายการ (ตั้งราคาตรง xtraxiastore.com ${retailMatchedCount} รายการ)`
    };
  } finally {
    isSyncingXtraxia = false;
  }
}

app.post('/api/admin/sync-xtraxia', verifyToken, verifyAdmin, async (req, res) => {
  try {
    const result = await runSyncXtraxia();
    if (!result.success) {
      return res.status(result.status || 400).json(result);
    }
    res.json({ success: true, message: result.message });
  } catch (err) {
    console.error("XTRAXIA Sync Error:", err);
    res.status(500).json({ success: false, message: `ระบบพัง: ${err.message}` });
  }
});

// ⏱️ ตั้งเวลา Auto-Sync สต็อก XTRAXIA อัตโนมัติทุก 30 นาที
setTimeout(() => {
  if (process.env.API_XTRAXIA_KEY) {
    runSyncXtraxia()
      .then((r) => console.log('🔄 Auto-Sync XTRAXIA (Startup):', r.message))
      .catch((e) => console.error('Auto-Sync XTRAXIA Error:', e.message));
  }
}, 20000);

setInterval(() => {
  if (process.env.API_XTRAXIA_KEY) {
    runSyncXtraxia()
      .then((r) => console.log('🔄 Auto-Sync XTRAXIA (30m):', r.message))
      .catch((e) => console.error('Auto-Sync XTRAXIA Error:', e.message));
  }
}, 30 * 60 * 1000);

async function initializeData() {
  const count = await Product.countDocuments();
  if (count === 0) {
    await Product.insertMany([
      { name: 'Fast Loot', category: 'PUBG PC', price: 79, description: 'เก็บของไวใช้ได้กับหน้าจอ 1920x1080 กับ 1728x1080 เท่านั้น', badge: 'HOT', image: '/images/1.gif' , soldCount: 11 },
      { name: 'Macro External', category: 'PUBG PC', price: 100, description: 'ไฟล์ .exe พกพา ใช้งานผ่านเว็บ ปรับความแรง & Key On/Off อิสระ\nถาวรตลอดชีพ ระบบล็อก HWID Key รับไฟล์และคีย์อัตโนมัติผ่านเว็บ Ticket', badge: 'ถาวร • ล็อก Key', image: '/images/4.jpg', soldCount: 5 },
      { name: 'Macro ALLMOUSE', category: 'PUBG PC', price: 199, description: 'สามารถใช้ได้กับเมาส์ทุกชนิด และมีตั้งค่าสำหรับDPI 400/800/1600', badge: 'HOT', image: '/images/2.gif', soldCount: 74 },
      { name: 'Special Pack', category: 'PUBG PC', price: 229, description: 'จะได้ตัวALLMOUSE พร้อมกับFAST LOOT คุ้มสุดๆ!!', badge: 'HOT', image: '/images/3.jpg', soldCount: 78 },
      { name: 'CMD SOCIETY', category: 'FIVEM', price: 29, description: 'ค่าขาว 100%', image: '/images/5.jpg', soldCount: 11 },
      { name: 'RESHADE&ROAD SOCIETY', category: 'FIVEM', price: 20, description: 'มีReshadeมากกว่า 200+ PRESET', image: '/images/6.jpg', soldCount: 1 },
      { name: 'SYSTEM TUNING PERFORMANCE', category: 'FIVEM', price: 5, description: 'ช่วยปรับค่าเน็ต และปรับค่าต่างๆในวินโด้ให้มีประสิทธิภาพมากขึ้น', badge: 'NEW', image: '/images/7.jpg', soldCount: 7 },
      { name: 'Macro FreeFire', category: 'FreeFire', price: 59, description: 'ลากหัวลั่นๆ ร้านแรกในไทยที่นำมาขาย', badge: 'NEW', image: '/images/10.jpg', soldCount: 1 }
    ]);
    console.log('✅ เพิ่มสินค้าเริ่มต้นเรียบร้อยแล้ว!');
  } else {
    console.log(`✅ พบสินค้าในระบบ ${count} รายการ (ไม่ต้องรีเซ็ตยอดขาย)`);
  }

  // 🔥 เพิ่มสินค้ากลุ่มเชื่อมเว็บ Ticket อัตโนมัติ (APEX / OW2 / CS2) ถ้ายังไม่มีในระบบ
  const ticketProducts = [
    {
      name: 'APEX Macro (ทุกเมาส์)',
      category: 'APEX',
      price: 100,
      description: 'มาโครคุมดีดสำหรับ Apex Legends รองรับทุกปืน มีระบบสลับปืนและตั้งค่าให้ครบถ้วน ไม่ล็อกเครื่อง รับของอัตโนมัติผ่านเว็บ Ticket',
      badge: 'NEW',
      image: '/images/apex.jpg',
      isCustomPrice: true
    },
    {
      name: 'OW2 แพ็กเกจ 1 วัน',
      category: 'OW2',
      price: 10,
      description: 'แพ็กเกจช่วยเล่นสำหรับ Overwatch 2 ใช้งานได้ 24 ชั่วโมง (ระบบ License Key อัตโนมัติผ่านเว็บ Ticket)',
      badge: '1 วัน',
      image: '/images/ow2.jpg',
      isCustomPrice: true
    },
    {
      name: 'OW2 แพ็กเกจ 3 วัน',
      category: 'OW2',
      price: 30,
      description: 'แพ็กเกจช่วยเล่นสำหรับ Overwatch 2 ใช้งานได้ 3 วันเต็ม (ระบบ License Key อัตโนมัติผ่านเว็บ Ticket)',
      badge: '3 วัน',
      image: '/images/ow2.jpg',
      isCustomPrice: true
    },
    {
      name: 'OW2 แพ็กเกจ 7 วัน',
      category: 'OW2',
      price: 50,
      description: 'แพ็กเกจช่วยเล่นสำหรับ Overwatch 2 ใช้งานได้ 7 วันเต็ม (ระบบ License Key อัตโนมัติผ่านเว็บ Ticket)',
      badge: '7 วัน',
      image: '/images/ow2.jpg',
      isCustomPrice: true
    },
    {
      name: 'OW2 แพ็กเกจ 30 วัน (1 เดือน)',
      category: 'OW2',
      price: 70,
      description: 'แพ็กเกจช่วยเล่นสำหรับ Overwatch 2 ใช้งานได้ 30 วัน (ระบบ License Key อัตโนมัติผ่านเว็บ Ticket)',
      badge: '30 วัน',
      image: '/images/ow2.jpg',
      isCustomPrice: true
    },
    {
      name: 'OW2 แพ็กเกจถาวร (Lifetime)',
      category: 'OW2',
      price: 100,
      description: 'แพ็กเกจช่วยเล่นสำหรับ Overwatch 2 อัปเดตฟรีตลอดชีพ (ระบบ License Key อัตโนมัติผ่านเว็บ Ticket)',
      badge: 'ถาวร',
      image: '/images/ow2.jpg',
      isCustomPrice: true
    },
    {
      name: 'CS2 แพ็กเกจ 1 วัน',
      category: 'CS2',
      price: 10,
      description: 'แพ็กเกจช่วยเล่นสำหรับ Counter-Strike 2 ใช้งานได้ 24 ชั่วโมง (ระบบ License Key อัตโนมัติผ่านเว็บ Ticket)',
      badge: '1 วัน',
      image: '/images/cs2.jpg',
      isCustomPrice: true
    },
    {
      name: 'CS2 แพ็กเกจ 3 วัน',
      category: 'CS2',
      price: 30,
      description: 'แพ็กเกจช่วยเล่นสำหรับ Counter-Strike 2 ใช้งานได้ 3 วันเต็ม (ระบบ License Key อัตโนมัติผ่านเว็บ Ticket)',
      badge: '3 วัน',
      image: '/images/cs2.jpg',
      isCustomPrice: true
    },
    {
      name: 'CS2 แพ็กเกจ 7 วัน',
      category: 'CS2',
      price: 50,
      description: 'แพ็กเกจช่วยเล่นสำหรับ Counter-Strike 2 ใช้งานได้ 7 วันเต็ม (ระบบ License Key อัตโนมัติผ่านเว็บ Ticket)',
      badge: '7 วัน',
      image: '/images/cs2.jpg',
      isCustomPrice: true
    },
    {
      name: 'CS2 แพ็กเกจ 30 วัน (1 เดือน)',
      category: 'CS2',
      price: 70,
      description: 'แพ็กเกจช่วยเล่นสำหรับ Counter-Strike 2 ใช้งานได้ 30 วัน (ระบบ License Key อัตโนมัติผ่านเว็บ Ticket)',
      badge: '30 วัน',
      image: '/images/cs2.jpg',
      isCustomPrice: true
    },
    {
      name: 'CS2 แพ็กเกจถาวร (Lifetime)',
      category: 'CS2',
      price: 100,
      description: 'แพ็กเกจช่วยเล่นสำหรับ Counter-Strike 2 อัปเดตฟรีตลอดชีพ (ระบบ License Key อัตโนมัติผ่านเว็บ Ticket)',
      badge: 'ถาวร',
      image: '/images/cs2.jpg',
      isCustomPrice: true
    }
  ];

  let addedTicketProds = 0;
  for (const tp of ticketProducts) {
    const exists = await Product.findOne({ name: tp.name });
    if (!exists) {
      await new Product(tp).save();
      addedTicketProds++;
    }
  }
  if (addedTicketProds > 0) {
    console.log(`✅ เพิ่มสินค้าเชื่อมเว็บ Ticket (APEX/OW2/CS2) ใหม่จำนวน ${addedTicketProds} รายการเรียบร้อย!`);
  }

  // 🔥 อัปเดต Macro External ให้เป็นเวอร์ชันถาวรล็อก HWID Key (เชื่อมเว็บ Ticket)
  const extProd = await Product.findOne({ name: { $regex: /macro\s*external/i } });
  const extDesc = 'ไฟล์ .exe พกพา ใช้งานผ่านเว็บ ปรับความแรง & Key On/Off อิสระ\nถาวรตลอดชีพ ระบบล็อก HWID Key รับไฟล์และคีย์อัตโนมัติผ่านเว็บ Ticket';
  if (extProd) {
    if (extProd.price !== 100 || extProd.badge !== 'ถาวร • ล็อก Key') {
      extProd.price = 100;
      extProd.badge = 'ถาวร • ล็อก Key';
      extProd.description = extDesc;
      extProd.isCustomPrice = true;
      await extProd.save();
      console.log('✅ อัปเดต Macro External เป็น 100 บาท (ราคาปกติ) เรียบร้อย!');
    }
  } else {
    await new Product({
      name: 'Macro External',
      category: 'PUBG PC',
      price: 100,
      description: extDesc,
      badge: 'ถาวร • ล็อก Key',
      image: '/images/4.jpg',
      isCustomPrice: true
    }).save();
  }

  // 🔥 คืนราคาปกติหลังหมดโปรโมชั่น (รันครั้งเดียวไม่ทับราคาที่แอดมินแก้เองในอนาคต)
  try {
    const regularFlag = await SitePopup.findOne({ key: 'regular_prices_2027_01_01' }).lean();
    if (!regularFlag) {
      const regularUpdates = [
        { filter: { name: { $regex: /fast\s*loot/i } }, price: 49 },
        { filter: { name: { $regex: /macro\s*external/i } }, price: 100 },
        { filter: { name: { $regex: /macro\s*allmouse|no\s*recoil/i } }, price: 159 },
        { filter: { name: { $regex: /special\s*pack/i } }, price: 189 },
        { filter: { name: { $regex: /apex\s*macro/i } }, price: 100 },
        { filter: { name: { $regex: /^ow2.*(ถาวร|lifetime)/i } }, price: 100 },
        { filter: { name: { $regex: /^cs2.*(ถาวร|lifetime)/i } }, price: 100 }
      ];
      for (const u of regularUpdates) {
        await Product.updateMany(u.filter, { $set: { price: u.price, isCustomPrice: true } });
      }
      await SitePopup.findOneAndUpdate(
        { key: 'regular_prices_2027_01_01' },
        { key: 'regular_prices_2027_01_01', enabled: true, updatedAt: new Date() },
        { upsert: true }
      );
      console.log('✅ คืนราคาปกติ (2027-01-01) ในฐานข้อมูลเรียบร้อย!');
    }
  } catch (e) {
    console.warn('⚠️ Regular price migration warning:', e.message);
  }

  // 🔥 ตั้งลิงก์ดาวน์โหลดเฉพาะสำหรับ ONE CLICK ปลดแบน และ Roblox External
  try {
    const oneClickProd = await Product.findOne({ name: { $regex: /one\s*click|ปลดแบน/i }, isXtraxia: true });
    if (oneClickProd && oneClickProd.downloadUrl !== XTRAXIA_ONECLICK_URL) {
      oneClickProd.downloadUrl = XTRAXIA_ONECLICK_URL;
      await oneClickProd.save();
      console.log('✅ ตั้งลิงก์ดาวน์โหลด ONE CLICK ปลดแบน เรียบร้อย!');
    }
    const robloxProd = await Product.findOne({ name: { $regex: /roblox\s*external/i }, isXtraxia: true });
    if (robloxProd) {
      let changed = false;
      if (robloxProd.downloadUrl !== XTRAXIA_ROBLOX_EXT_URL) {
        robloxProd.downloadUrl = XTRAXIA_ROBLOX_EXT_URL;
        changed = true;
      }
      if (!/รหัสแตกไฟล์/.test(robloxProd.description || '')) {
        robloxProd.description = `${robloxProd.description || ''}\n• รหัสแตกไฟล์: 1`.trim();
        changed = true;
      }
      if (changed) {
        await robloxProd.save();
        console.log('✅ ตั้งลิงก์ดาวน์โหลด Roblox External (+ รหัสแตกไฟล์: 1) เรียบร้อย!');
      }
    }
  } catch (e) {
    console.warn('⚠️ Download override migration warning:', e.message);
  }
}

async function migrateUserTags() {
  try {
    const usersWithoutTag = await User.find({ tag: null });
    if (usersWithoutTag.length > 0) {
      for (let user of usersWithoutTag) {
        user.tag = Math.floor(1000 + Math.random() * 9000).toString();
        await user.save();
      }
      console.log(`✅ [Migration] สุ่มเสก Tag ให้ลูกค้าเก่าจำนวน ${usersWithoutTag.length} คนเรียบร้อยแล้ว!`);
    }
  } catch(err) { 
    console.log('❌ เกิดข้อผิดพลาดตอนอัปเดตแท็กลูกค้าเก่า', err); 
  }
}

const PORT = process.env.PORT || 5000;

server.listen(PORT, '0.0.0.0', async () => {
  console.log(`🚀 Server running on port ${PORT}`);
  await initializeData();
  await migrateUserTags(); 
});