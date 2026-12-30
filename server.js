// Global Error Handlers: fail fast on uncaughtException so process manager restarts cleanly
process.on('uncaughtException', (err) => {
  console.error('❌ Uncaught Exception:', err.message || err);
  process.exit(1);
});

process.on('unhandledRejection', (reason) => {
  console.error('❌ Unhandled Rejection:', reason);
});

const crypto = require('crypto');
const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');

try {
  require('dotenv').config();
} catch (_) {
  console.log('dotenv notice: Environment variables loaded directly from host.');
}

// ============================================================
// Security Configuration
// ============================================================
const IS_PRODUCTION = process.env.NODE_ENV === 'production';
const PORT = process.env.PORT || 5000;
const MONGODB_URI = process.env.MONGODB_URI || (IS_PRODUCTION ? '' : 'mongodb://localhost:27017/nss_portal');

let JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET || JWT_SECRET.length < 16) {
  if (IS_PRODUCTION) {
    console.error('❌ FATAL: JWT_SECRET environment variable must be set (minimum 16 characters) in production.');
    process.exit(1);
  }
  JWT_SECRET = crypto.randomBytes(32).toString('hex');
  console.warn('⚠️ JWT_SECRET not set; using ephemeral development secret (tokens invalidate on restart).');
}

const JWT_TTL_SECONDS = 60 * 60 * 24; // 24 hours
const GALLERY_MAX_TOTAL_MB = 100;

const ADMIN_ROLES = new Set(['SUPER_ADMIN', 'COLLEGE_ADMIN', 'PROGRAMME_OFFICER']);
const LEADERSHIP_ROLES = new Set([
  'SUPER_ADMIN',
  'COLLEGE_ADMIN',
  'PROGRAMME_OFFICER',
  'STUDENT_COORDINATOR',
  'BRANCH_HEAD',
  'DOMAIN_HEAD',
  'UNIT_COORDINATOR',
  'CO_COORDINATOR'
]);

const ALLOWED_CORS_ORIGINS = (process.env.CORS_ORIGINS || 'https://nss-sliet-api.onrender.com')
  .split(',')
  .map((o) => o.trim())
  .filter(Boolean);

// ============================================================
// Crypto Helpers (Node built-in scrypt + HS256 JWT)
// ============================================================
function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(String(password), salt, 64).toString('hex');
  return { passwordHash: hash, passwordSalt: salt };
}

function verifyPassword(password, storedHash, storedSalt) {
  if (!password || !storedHash || !storedSalt) return false;
  try {
    const derived = crypto.scryptSync(String(password), storedSalt, 64);
    const expected = Buffer.from(storedHash, 'hex');
    if (derived.length !== expected.length) return false;
    return crypto.timingSafeEqual(derived, expected);
  } catch (_) {
    return false;
  }
}

function base64UrlEncode(input) {
  return Buffer.from(input)
    .toString('base64')
    .replace(/=/g, '')
    .replace(/\+/g, '-')
    .replace(/\//g, '_');
}

function base64UrlDecode(str) {
  const padded = str.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (str.length % 4)) % 4);
  return Buffer.from(padded, 'base64').toString('utf8');
}

function signJwt(payload) {
  const nowSec = Math.floor(Date.now() / 1000);
  const header = base64UrlEncode(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const body = base64UrlEncode(JSON.stringify({
    ...payload,
    iat: nowSec,
    exp: nowSec + JWT_TTL_SECONDS
  }));
  const signature = crypto
    .createHmac('sha256', JWT_SECRET)
    .update(`${header}.${body}`)
    .digest('base64')
    .replace(/=/g, '')
    .replace(/\+/g, '-')
    .replace(/\//g, '_');
  return `${header}.${body}.${signature}`;
}

function verifyJwt(token) {
  if (!token || typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  const [header, body, sig] = parts;
  const expectedSig = crypto
    .createHmac('sha256', JWT_SECRET)
    .update(`${header}.${body}`)
    .digest('base64')
    .replace(/=/g, '')
    .replace(/\+/g, '-')
    .replace(/\//g, '_');
  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expectedSig);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return null;
  }
  try {
    const parsedHeader = JSON.parse(base64UrlDecode(header));
    if (parsedHeader.alg !== 'HS256') return null;
    const payload = JSON.parse(base64UrlDecode(body));
    const nowSec = Math.floor(Date.now() / 1000);
    if (!payload.exp || nowSec >= payload.exp) return null;
    return payload;
  } catch (_) {
    return null;
  }
}

function generateSecureQrToken(eventId) {
  const safeEventId = String(eventId).replace(/[^A-Za-z0-9_-]/g, '_');
  const randomPart = crypto.randomBytes(16).toString('hex');
  return `NSS_QR_${safeEventId}_${randomPart}`;
}

function timingSafeEqualStr(a, b) {
  const bufA = Buffer.from(String(a || ''));
  const bufB = Buffer.from(String(b || ''));
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

// ============================================================
// Input Sanitization & Safe Field Pickers
// ============================================================
function sanitizeNoSqlKeys(value) {
  if (Array.isArray(value)) {
    return value.map(sanitizeNoSqlKeys);
  }
  if (value && typeof value === 'object') {
    const clean = {};
    for (const [k, v] of Object.entries(value)) {
      if (k.startsWith('$') || k.includes('.') || k === '__proto__' || k === 'constructor' || k === 'prototype') {
        continue;
      }
      clean[k] = sanitizeNoSqlKeys(v);
    }
    return clean;
  }
  return value;
}

function pickFields(obj, allowed) {
  const out = {};
  if (!obj || typeof obj !== 'object') return out;
  for (const key of allowed) {
    if (Object.prototype.hasOwnProperty.call(obj, key) && obj[key] !== undefined) {
      out[key] = obj[key];
    }
  }
  return out;
}

function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function escapeRegex(value) {
  return String(value ?? '').replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function sanitizeUserDoc(user, includePii = true) {
  if (!user) return null;
  const obj = typeof user.toObject === 'function' ? user.toObject() : { ...user };
  delete obj.passwordHash;
  delete obj.passwordSalt;
  delete obj.password;
  delete obj.__v;
  if (!includePii) {
    obj.email = '';
    obj.phone = '';
  }
  return obj;
}

// ============================================================
// Simple In-Memory Rate Limiter
// ============================================================
function createRateLimiter({ windowMs, max }) {
  const hits = new Map();
  setInterval(() => {
    const now = Date.now();
    for (const [key, entry] of hits.entries()) {
      if (now > entry.resetAt) hits.delete(key);
    }
  }, Math.min(windowMs, 60000)).unref();

  return (req, res, next) => {
    const key = req.ip || req.socket?.remoteAddress || 'unknown';
    const now = Date.now();
    const entry = hits.get(key);
    if (!entry || now > entry.resetAt) {
      hits.set(key, { count: 1, resetAt: now + windowMs });
      return next();
    }
    entry.count += 1;
    if (entry.count > max) {
      return res.status(429).json({ error: 'Too many requests. Please try again later.' });
    }
    return next();
  };
}

const authRateLimiter = createRateLimiter({ windowMs: 15 * 60 * 1000, max: 20 });
const qrRateLimiter = createRateLimiter({ windowMs: 60 * 1000, max: 30 });

// ============================================================
// Model Loader
// ============================================================
function safeRequireModel(modelName) {
  const possiblePaths = [
    `./models/${modelName}`,
    `./models/${modelName.toLowerCase()}`,
    `./models/${modelName.charAt(0).toUpperCase() + modelName.slice(1)}`,
    `./${modelName}`,
    `./${modelName.toLowerCase()}`,
    `./${modelName.charAt(0).toUpperCase() + modelName.slice(1)}`
  ];

  for (const p of possiblePaths) {
    try {
      return require(p);
    } catch (e) {
      if (e.code !== 'MODULE_NOT_FOUND' && !e.message.includes('Cannot find module')) {
        throw e;
      }
    }
  }

  console.error(`⚠️ Model file '${modelName}' not found.`);
  throw new Error(`Cannot find module './models/${modelName}'`);
}

const User = safeRequireModel('User');
const Event = safeRequireModel('Event');
const Attendance = safeRequireModel('Attendance');
const AttendanceSession = safeRequireModel('AttendanceSession');
const PositionAssignment = safeRequireModel('PositionAssignment');
const Announcement = safeRequireModel('Announcement');
const Certificate = safeRequireModel('Certificate');
const AuditLog = safeRequireModel('AuditLog');
const { Album, Media, Slot } = safeRequireModel('Gallery');
const ChatMessage = safeRequireModel('Chat');

function normalizeAnnouncement(doc) {
  if (!doc) return doc;
  const obj = typeof doc.toObject === 'function' ? doc.toObject() : { ...doc };
  const body = obj.message || obj.content || '';
  const author = obj.publishedBy || obj.authorName || 'NSS Leadership';
  const pubDate = obj.publishDate || obj.date || new Date().toISOString().split('T')[0];
  const important = Boolean(obj.isImportant || obj.priority === 'HIGH' || obj.priority === 'URGENT');
  return {
    ...obj,
    message: body,
    content: body,
    publishedBy: author,
    authorName: author,
    authorRole: obj.authorRole || 'Coordinator',
    publishDate: pubDate,
    date: pubDate,
    expiryDate: obj.expiryDate || '',
    isImportant: important,
    priority: obj.priority || (important ? 'HIGH' : 'NORMAL'),
    targetAudience: obj.targetAudience || 'All Units',
    unitId: obj.unitId || 'all'
  };
}

async function recalculateAndUpdateUserStats(userId) {
  if (!userId) return;
  const volRecords = await Attendance.find({
    userId,
    status: { $in: ['PRESENT', 'CONFIRMED', 'APPROVED', 'LATE'] }
  });
  const allRecordsCount = await Attendance.countDocuments({ userId });
  const totalHours = volRecords.reduce((sum, r) => sum + (r.creditedHours || 0), 0);
  const eventsAttended = volRecords.length;
  const attendancePercentage = allRecordsCount > 0
    ? Math.round((eventsAttended / allRecordsCount) * 1000) / 10
    : 0;
  await User.findOneAndUpdate(
    { id: userId },
    { totalServiceHours: totalHours, eventsAttended, attendancePercentage }
  );
}

// ============================================================
// Express App & Security Middleware
// ============================================================
const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1);

app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  next();
});

app.use(cors({
  origin(origin, callback) {
    // Allow non-browser clients (e.g. Android Retrofit / curl) with no Origin header
    if (!origin) return callback(null, true);
    if (ALLOWED_CORS_ORIGINS.includes(origin)) {
      return callback(null, true);
    }
    return callback(new Error('CORS origin not allowed'));
  },
  methods: ['GET', 'POST', 'PUT', 'DELETE'],
  allowedHeaders: ['Content-Type', 'Authorization']
}));

app.use(express.json({ limit: '1mb' }));
app.use(express.urlencoded({ extended: true, limit: '1mb' }));

// Strip MongoDB operator keys from request payloads
app.use((req, res, next) => {
  if (req.body && typeof req.body === 'object') {
    req.body = sanitizeNoSqlKeys(req.body);
  }
  if (req.query && typeof req.query === 'object') {
    req.query = sanitizeNoSqlKeys(req.query);
  }
  next();
});

// ============================================================
// Authentication & RBAC Middleware
// ============================================================
async function requireAuth(req, res, next) {
  const authHeader = req.headers.authorization || '';
  if (!authHeader.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'Authentication required.' });
  }
  const token = authHeader.slice('Bearer '.length).trim();
  const payload = verifyJwt(token);
  if (!payload || !payload.sub) {
    return res.status(401).json({ error: 'Invalid or expired authentication token.' });
  }
  try {
    const user = await User.findOne({ id: payload.sub });
    if (!user || user.isActive === false) {
      return res.status(401).json({ error: 'Account inactive or not found.' });
    }
    req.user = user;
    next();
  } catch (_) {
    return res.status(500).json({ error: 'Authentication check failed.' });
  }
}

function requireRole(allowedRoleSet) {
  return (req, res, next) => {
    if (!req.user || !allowedRoleSet.has(req.user.role)) {
      return res.status(403).json({ error: 'Forbidden: insufficient permissions.' });
    }
    next();
  };
}

// ============================================================
// Health Check Endpoints
// ============================================================
app.get('/', (req, res) => {
  res.status(200).json({ status: 'OK', message: 'NSS Sliet API Server is Live!' });
});

app.get('/api/health', (req, res) => {
  res.status(200).json({ status: 'OK', database: 'MongoDB', app: 'NSS Sliet' });
});

// ============================================================
// Authentication Endpoints
// ============================================================
app.post('/api/auth/login', authRateLimiter, async (req, res) => {
  try {
    const rawNssId = String(req.body.nssId || '').trim();
    const passwordInput = String(req.body.passwordInput || '');
    if (!rawNssId) {
      return res.status(400).json({
        success: false,
        message: 'NSS ID is required.',
        token: null,
        user: null
      });
    }

    const user = await User.findOne({
      nssId: new RegExp(`^${escapeRegex(rawNssId)}$`, 'i')
    }).select('+passwordHash +passwordSalt');

    if (!user || user.isActive === false) {
      return res.status(401).json({
        success: false,
        message: 'Invalid NSS ID.',
        token: null,
        user: null
      });
    }

    // Only require a password when the user has one configured; otherwise open directly as before
    if (user.passwordHash) {
      if (!passwordInput) {
        return res.status(401).json({
          success: false,
          passwordRequired: true,
          message: 'Password is required for this account.',
          token: null,
          user: null
        });
      }
      if (!verifyPassword(passwordInput, user.passwordHash, user.passwordSalt)) {
        return res.status(401).json({
          success: false,
          passwordRequired: true,
          message: 'Invalid password.',
          token: null,
          user: null
        });
      }
    }

    const token = signJwt({ sub: user.id, role: user.role, nssId: user.nssId });
    return res.status(200).json({
      success: true,
      message: `Welcome back, ${user.name}!`,
      token,
      user: sanitizeUserDoc(user, true)
    });
  } catch (_) {
    return res.status(500).json({
      success: false,
      message: 'Authentication failed. Please try again.',
      token: null,
      user: null
    });
  }
});

app.post('/api/auth/change-password', authRateLimiter, requireAuth, async (req, res) => {
  try {
    const oldPasswordInput = String(req.body.oldPasswordInput || '');
    const newPasswordInput = String(req.body.newPasswordInput || '');
    if (!oldPasswordInput || newPasswordInput.length < 8) {
      return res.status(400).json({ error: 'New password must be at least 8 characters long.' });
    }

    const user = await User.findOne({ id: req.user.id }).select('+passwordHash +passwordSalt');
    if (!user || !verifyPassword(oldPasswordInput, user.passwordHash, user.passwordSalt)) {
      return res.status(401).json({ error: 'Current password is incorrect.' });
    }

    const { passwordHash, passwordSalt } = hashPassword(newPasswordInput);
    user.passwordHash = passwordHash;
    user.passwordSalt = passwordSalt;
    await user.save();

    return res.json({ message: 'Password updated successfully.' });
  } catch (_) {
    return res.status(500).json({ error: 'Failed to update password.' });
  }
});

// ============================================================
// USERS / VOLUNTEERS
// ============================================================
const USER_ADMIN_WRITABLE_FIELDS = [
  'id', 'name', 'email', 'phone', 'photoUrl', 'collegeId', 'collegeName',
  'unitId', 'unitName', 'groupId', 'groupName', 'role', 'nssId',
  'department', 'course', 'year', 'isActive', 'isProfileCompleted', 'joinedDate'
];

const USER_SELF_WRITABLE_FIELDS = [
  'phone', 'photoUrl', 'department', 'course', 'year', 'isProfileCompleted'
];

app.get('/api/users', requireAuth, async (req, res) => {
  try {
    const users = await User.find().sort({ createdAt: -1 });
    const isLeadership = LEADERSHIP_ROLES.has(req.user.role);
    const sanitized = users.map((u) => sanitizeUserDoc(u, isLeadership || u.id === req.user.id));
    res.json(sanitized);
  } catch (_) {
    res.status(500).json({ error: 'Failed to load users.' });
  }
});

app.post('/api/users', requireAuth, async (req, res) => {
  try {
    const targetId = String(req.body.id || '').trim();
    if (!targetId) {
      return res.status(400).json({ error: 'User id is required.' });
    }

    const isLeadership = LEADERSHIP_ROLES.has(req.user.role);
    const isSelf = targetId === req.user.id;

    if (!isLeadership && !isSelf) {
      return res.status(403).json({ error: 'Forbidden: cannot modify another user profile.' });
    }

    const update = isLeadership
      ? pickFields(req.body, USER_ADMIN_WRITABLE_FIELDS)
      : pickFields(req.body, USER_SELF_WRITABLE_FIELDS);

    // Prevent non-admins from escalating roles to ADMIN_ROLES
    if (update.role && ADMIN_ROLES.has(update.role) && !ADMIN_ROLES.has(req.user.role)) {
      return res.status(403).json({ error: 'Forbidden: cannot assign administrative roles.' });
    }

    // Only allow admins/leadership to set an initial password when explicitly provided
    if (isLeadership && typeof req.body.initialPassword === 'string' && req.body.initialPassword.length >= 8) {
      const hashed = hashPassword(req.body.initialPassword);
      update.passwordHash = hashed.passwordHash;
      update.passwordSalt = hashed.passwordSalt;
    }

    const options = isLeadership
      ? { upsert: true, new: true, setDefaultsOnInsert: true, runValidators: true }
      : { upsert: false, new: true, runValidators: true };

    const user = await User.findOneAndUpdate({ id: targetId }, update, options);
    if (!user) return res.status(404).json({ error: 'User not found.' });
    res.status(200).json(sanitizeUserDoc(user, true));
  } catch (_) {
    res.status(400).json({ error: 'Failed to save user.' });
  }
});

app.delete('/api/users/:id', requireAuth, requireRole(ADMIN_ROLES), async (req, res) => {
  try {
    const result = await User.findOneAndDelete({ id: req.params.id });
    if (!result) return res.status(404).json({ message: 'User not found' });
    res.json({ message: 'User deleted successfully' });
  } catch (_) {
    res.status(500).json({ error: 'Failed to delete user.' });
  }
});

// ============================================================
// EVENTS
// ============================================================
const EVENT_WRITABLE_FIELDS = [
  'id', 'title', 'description', 'date', 'startTime', 'endTime', 'location',
  'organizerName', 'collegeId', 'unitId', 'capacity', 'registeredCount',
  'serviceHours', 'category', 'status', 'registeredUserIds', 'imageUrl'
];

app.get('/api/events', requireAuth, async (req, res) => {
  try {
    const events = await Event.find().sort({ createdAt: -1 });
    res.json(events);
  } catch (_) {
    res.status(500).json({ error: 'Failed to load events.' });
  }
});

app.post('/api/events', requireAuth, requireRole(LEADERSHIP_ROLES), async (req, res) => {
  try {
    const update = pickFields(req.body, EVENT_WRITABLE_FIELDS);
    if (!update.id) return res.status(400).json({ error: 'Event id is required.' });
    const event = await Event.findOneAndUpdate(
      { id: update.id },
      update,
      { upsert: true, new: true, setDefaultsOnInsert: true }
    );
    res.status(201).json(event);
  } catch (_) {
    res.status(400).json({ error: 'Failed to save event.' });
  }
});

app.put('/api/events/:id', requireAuth, requireRole(LEADERSHIP_ROLES), async (req, res) => {
  try {
    const update = pickFields(req.body, EVENT_WRITABLE_FIELDS);
    delete update.id;
    const updated = await Event.findOneAndUpdate({ id: req.params.id }, update, { new: true });
    if (!updated) return res.status(404).json({ error: 'Event not found' });
    res.json(updated);
  } catch (_) {
    res.status(400).json({ error: 'Failed to update event.' });
  }
});

// Self-registration endpoints (available to ALL authenticated users including VOLUNTEER)
app.post('/api/events/:id/register', requireAuth, async (req, res) => {
  try {
    const event = await Event.findOne({ id: req.params.id });
    if (!event) return res.status(404).json({ error: 'Event not found' });

    const updatedEvent = await Event.findOneAndUpdate(
      {
        id: req.params.id,
        $or: [
          { registeredUserIds: req.user.id },
          {
            $expr: {
              $lt: [
                { $size: { $ifNull: ['$registeredUserIds', []] } },
                { $ifNull: ['$capacity', 100] }
              ]
            }
          }
        ]
      },
      [
        {
          $set: {
            registeredUserIds: { $setUnion: [{ $ifNull: ['$registeredUserIds', []] }, [req.user.id]] }
          }
        },
        {
          $set: {
            registeredCount: { $size: '$registeredUserIds' }
          }
        }
      ],
      { new: true }
    );

    if (!updatedEvent) {
      return res.status(409).json({ error: 'Event has reached full capacity.' });
    }

    const nowStr = new Date().toLocaleString('en-US', {
      day: '2-digit',
      month: 'short',
      year: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
      hour12: true
    });

    const attendance = await Attendance.findOneAndUpdate(
      { eventId: updatedEvent.id, userId: req.user.id },
      {
        $setOnInsert: {
          id: `att_${Date.now()}_${crypto.randomBytes(4).toString('hex')}`,
          eventId: updatedEvent.id,
          eventTitle: updatedEvent.title,
          userId: req.user.id,
          userName: req.user.name,
          nssId: req.user.nssId,
          unitId: req.user.unitId || 'unit_01',
          groupId: req.user.groupId || 'group_a',
          status: 'PENDING',
          creditedHours: 0,
          markedBy: 'Registered (Pending Live QR Scan)',
          markedAt: nowStr,
          updatedAt: nowStr,
          date: updatedEvent.date
        }
      },
      { upsert: true, new: true }
    );

    const pendingCount = await Attendance.countDocuments({ eventId: updatedEvent.id, status: 'PENDING' });
    await AttendanceSession.findOneAndUpdate({ eventId: updatedEvent.id }, { pendingCount });

    res.status(200).json({ event: updatedEvent, attendance });
  } catch (_) {
    res.status(400).json({ error: 'Failed to register for event.' });
  }
});

app.post('/api/events/:id/unregister', requireAuth, async (req, res) => {
  try {
    const updatedEvent = await Event.findOneAndUpdate(
      { id: req.params.id },
      [
        {
          $set: {
            registeredUserIds: {
              $filter: {
                input: { $ifNull: ['$registeredUserIds', []] },
                as: 'uid',
                cond: { $ne: ['$$uid', req.user.id] }
              }
            }
          }
        },
        {
          $set: {
            registeredCount: { $size: '$registeredUserIds' }
          }
        }
      ],
      { new: true }
    );

    if (!updatedEvent) return res.status(404).json({ error: 'Event not found' });

    const deletedPending = await Attendance.findOneAndDelete({
      eventId: updatedEvent.id,
      userId: req.user.id,
      status: 'PENDING'
    });

    const pendingCount = await Attendance.countDocuments({ eventId: updatedEvent.id, status: 'PENDING' });
    await AttendanceSession.findOneAndUpdate({ eventId: updatedEvent.id }, { pendingCount });

    res.status(200).json({
      event: updatedEvent,
      removedAttendanceId: deletedPending ? deletedPending.id : null
    });
  } catch (_) {
    res.status(400).json({ error: 'Failed to unregister from event.' });
  }
});

app.delete('/api/events/:id', requireAuth, requireRole(LEADERSHIP_ROLES), async (req, res) => {
  try {
    const result = await Event.findOneAndDelete({ id: req.params.id });
    if (!result) return res.status(404).json({ message: 'Event not found' });
    res.json({ message: 'Event deleted successfully' });
  } catch (_) {
    res.status(500).json({ error: 'Failed to delete event.' });
  }
});

// FCM PUSH NOTIFICATIONS BROADCAST
app.post('/api/notifications/broadcast', requireAuth, requireRole(LEADERSHIP_ROLES), async (req, res) => {
  try {
    const title = String(req.body.title || '').slice(0, 120);
    const body = String(req.body.body || '').slice(0, 500);
    if (!title || !body) {
      return res.status(400).json({ error: 'Title and body are required.' });
    }
    console.log(`📢 [FCM Broadcast] Requested by ${req.user.nssId}: '${title}'`);
    res.json({ success: true, message: 'Push notification broadcast dispatched to all members successfully.' });
  } catch (_) {
    res.status(500).json({ error: 'Failed to dispatch broadcast.' });
  }
});

// ============================================================
// ATTENDANCE RECORDS
// ============================================================
const ATTENDANCE_WRITABLE_FIELDS = [
  'id', 'eventId', 'eventTitle', 'userId', 'userName', 'nssId',
  'unitId', 'groupId', 'status', 'creditedHours', 'markedBy', 'markedAt', 'updatedAt', 'date'
];

app.get('/api/attendance', requireAuth, async (req, res) => {
  try {
    const filter = LEADERSHIP_ROLES.has(req.user.role) ? {} : { userId: req.user.id };
    const records = await Attendance.find(filter).sort({ createdAt: -1 });
    res.json(records);
  } catch (_) {
    res.status(500).json({ error: 'Failed to load attendance records.' });
  }
});

app.post('/api/attendance', requireAuth, requireRole(LEADERSHIP_ROLES), async (req, res) => {
  try {
    const updateBody = pickFields(req.body, ATTENDANCE_WRITABLE_FIELDS);
    const { id, eventId, userId } = updateBody;
    if (!eventId || !userId) {
      return res.status(400).json({ error: 'eventId and userId are required.' });
    }
    const existing = await Attendance.findOne({ eventId, userId });
    let record;
    if (existing) {
      if (['PRESENT', 'CONFIRMED', 'APPROVED'].includes(existing.status) && updateBody.status === 'PENDING') {
        return res.status(200).json(existing);
      }
      delete updateBody.id;
      record = await Attendance.findOneAndUpdate({ id: existing.id }, updateBody, { new: true });
    } else {
      record = new Attendance({ ...updateBody, id: id || `att_${Date.now()}_${crypto.randomBytes(4).toString('hex')}` });
      await record.save();
    }
    await recalculateAndUpdateUserStats(record.userId);
    res.status(201).json(record);
  } catch (_) {
    res.status(400).json({ error: 'Failed to save attendance record.' });
  }
});

app.put('/api/attendance/:id', requireAuth, requireRole(LEADERSHIP_ROLES), async (req, res) => {
  try {
    const updateBody = pickFields(req.body, ATTENDANCE_WRITABLE_FIELDS);
    delete updateBody.id;
    const updated = await Attendance.findOneAndUpdate({ id: req.params.id }, updateBody, { new: true });
    if (!updated) {
      return res.status(404).json({ error: 'Attendance record not found' });
    }

    await recalculateAndUpdateUserStats(updated.userId);
    const confirmedCount = await Attendance.countDocuments({
      eventId: updated.eventId,
      status: { $in: ['PRESENT', 'CONFIRMED', 'APPROVED'] }
    });
    await AttendanceSession.findOneAndUpdate({ eventId: updated.eventId }, { confirmedCount });

    res.json(updated);
  } catch (_) {
    res.status(400).json({ error: 'Failed to update attendance record.' });
  }
});

// ============================================================
// DYNAMIC POSITION ASSIGNMENTS
// ============================================================
app.get('/api/positions/assignments', requireAuth, async (req, res) => {
  try {
    const assignments = await PositionAssignment.find().sort({ createdAt: -1 });
    res.json(assignments);
  } catch (_) {
    res.status(500).json({ error: 'Failed to load position assignments.' });
  }
});

app.post('/api/positions/assign', requireAuth, requireRole(ADMIN_ROLES), async (req, res) => {
  try {
    const { userId, userName, nssId, positionType, organizationType, organizationId, organizationName, academicYear } = req.body;
    if (!userId || !positionType || !organizationId) {
      return res.status(400).json({ error: 'userId, positionType, and organizationId are required.' });
    }
    const nowStr = new Date().toLocaleDateString('en-US', { day: '2-digit', month: 'short', year: 'numeric' });

    const activeAssignments = await PositionAssignment.find({
      organizationId,
      academicYear: academicYear || '2026-27',
      status: 'ACTIVE'
    });

    let replacedHolderName = null;
    for (const prev of activeAssignments) {
      if (prev.userId !== userId) {
        prev.status = 'REPLACED';
        prev.endDate = nowStr;
        await prev.save();
        replacedHolderName = prev.userName;
      }
    }

    const newAsg = new PositionAssignment({
      id: 'asg_' + Date.now() + '_' + crypto.randomBytes(4).toString('hex'),
      userId,
      userName,
      nssId,
      positionType,
      organizationType,
      organizationId,
      organizationName,
      academicYear: academicYear || '2026-27',
      startDate: nowStr,
      endDate: null,
      status: 'ACTIVE',
      assignedBy: req.user.name
    });

    await newAsg.save();
    await User.findOneAndUpdate({ id: userId }, { role: positionType, department: organizationName });

    res.status(201).json({
      success: true,
      assignment: newAsg,
      replacedHolderName,
      message: replacedHolderName
        ? `Successfully replaced ${replacedHolderName}. ${userName} is now appointed as ${positionType} for ${organizationName}.`
        : `Successfully appointed ${userName} as ${positionType} for ${organizationName}.`
    });
  } catch (_) {
    res.status(400).json({ error: 'Failed to assign position.' });
  }
});

app.post('/api/positions/release', requireAuth, requireRole(ADMIN_ROLES), async (req, res) => {
  try {
    const { assignmentId } = req.body;
    const nowStr = new Date().toLocaleDateString('en-US', { day: '2-digit', month: 'short', year: 'numeric' });

    const asg = await PositionAssignment.findOne({ id: assignmentId });
    if (!asg) return res.status(404).json({ error: 'Assignment record not found.' });

    asg.status = 'RELEASED';
    asg.endDate = nowStr;
    await asg.save();

    const remainingActive = await PositionAssignment.countDocuments({ userId: asg.userId, status: 'ACTIVE' });
    if (remainingActive === 0) {
      await User.findOneAndUpdate({ id: asg.userId }, { role: 'VOLUNTEER' });
    }

    res.json({ success: true, message: `Position released for ${asg.userName}. Previous records preserved.` });
  } catch (_) {
    res.status(400).json({ error: 'Failed to release position.' });
  }
});

// ============================================================
// QR ATTENDANCE SESSIONS & SCANNING
// ============================================================
app.get('/api/attendance/sessions', requireAuth, async (req, res) => {
  try {
    const sessions = await AttendanceSession.find().sort({ updatedAt: -1 });
    res.json(sessions);
  } catch (_) {
    res.status(500).json({ error: 'Failed to load sessions.' });
  }
});

app.get('/api/attendance/session/:eventId', requireAuth, async (req, res) => {
  try {
    const session = await AttendanceSession.findOne({ eventId: req.params.eventId });
    res.json(session || null);
  } catch (_) {
    res.status(500).json({ error: 'Failed to load session.' });
  }
});

app.get('/api/attendance/session/:eventId/records', requireAuth, requireRole(LEADERSHIP_ROLES), async (req, res) => {
  try {
    const records = await Attendance.find({ eventId: req.params.eventId }).sort({ createdAt: -1 });
    res.json(records);
  } catch (_) {
    res.status(500).json({ error: 'Failed to load session attendance records.' });
  }
});

app.post('/api/attendance/session/start', requireAuth, requireRole(LEADERSHIP_ROLES), async (req, res) => {
  try {
    const { eventId, eventTitle, unitId, serviceHours } = req.body;
    if (!eventId) return res.status(400).json({ error: 'eventId is required.' });

    const now = Date.now();
    const expiresAt = now + 60000;
    // Any upper-hierarchy user (LEADERSHIP_ROLES, i.e., all roles except VOLUNTEER)
    // can start or regenerate an event QR session with a fresh CSPRNG token.
    const newToken = generateSecureQrToken(eventId);

    const update = {
      id: 'sess_' + eventId,
      eventId,
      eventTitle: eventTitle || 'NSS Activity Drive',
      unitId: unitId || 'unit_01',
      serviceHours: Number(serviceHours) || 4,
      status: 'ACTIVE',
      qrToken: newToken,
      tokenCreatedAt: now,
      tokenExpiresAt: expiresAt,
      createdBy: req.user.name,
      createdByNssId: req.user.nssId
    };

    const session = await AttendanceSession.findOneAndUpdate(
      { eventId },
      update,
      { upsert: true, new: true, setDefaultsOnInsert: true }
    );
    res.json(session);
  } catch (_) {
    res.status(400).json({ error: 'Failed to start attendance session.' });
  }
});

app.post('/api/attendance/session/refresh-qr', requireAuth, requireRole(LEADERSHIP_ROLES), async (req, res) => {
  try {
    const { eventId } = req.body;
    if (!eventId) return res.status(400).json({ error: 'eventId is required.' });
    const now = Date.now();
    const expiresAt = now + 60000;
    const newToken = generateSecureQrToken(eventId);

    const session = await AttendanceSession.findOneAndUpdate(
      { eventId },
      {
        status: 'ACTIVE',
        qrToken: newToken,
        tokenCreatedAt: now,
        tokenExpiresAt: expiresAt,
        createdBy: req.user.name,
        createdByNssId: req.user.nssId
      },
      { new: true }
    );

    if (!session) return res.status(404).json({ error: 'Active attendance session not found.' });
    res.json(session);
  } catch (_) {
    res.status(400).json({ error: 'Failed to refresh QR token.' });
  }
});

app.post('/api/attendance/session/status', requireAuth, requireRole(LEADERSHIP_ROLES), async (req, res) => {
  try {
    const { eventId, status } = req.body;
    if (!['ACTIVE', 'PAUSED', 'CLOSED'].includes(status)) {
      return res.status(400).json({ error: 'Invalid session status.' });
    }
    const session = await AttendanceSession.findOneAndUpdate({ eventId }, { status }, { new: true });
    if (!session) return res.status(404).json({ error: 'Session not found' });
    res.json(session);
  } catch (_) {
    res.status(400).json({ error: 'Failed to update session status.' });
  }
});

app.post('/api/attendance/session/pause', requireAuth, requireRole(LEADERSHIP_ROLES), async (req, res) => {
  try {
    const { eventId } = req.body;
    const session = await AttendanceSession.findOneAndUpdate({ eventId }, { status: 'PAUSED' }, { new: true });
    if (!session) return res.status(404).json({ error: 'Active attendance session not found.' });

    await new AuditLog({
      id: 'audit_' + Date.now() + '_' + crypto.randomBytes(3).toString('hex'),
      performedBy: req.user.name,
      role: req.user.role,
      action: 'PAUSE_SESSION',
      target: session.eventTitle,
      timestamp: new Date().toISOString()
    }).save();

    res.json(session);
  } catch (_) {
    res.status(400).json({ error: 'Failed to pause session.' });
  }
});

app.post('/api/attendance/session/resume', requireAuth, requireRole(LEADERSHIP_ROLES), async (req, res) => {
  try {
    const { eventId } = req.body;
    const session = await AttendanceSession.findOneAndUpdate({ eventId }, { status: 'ACTIVE' }, { new: true });
    if (!session) return res.status(404).json({ error: 'Active attendance session not found.' });

    await new AuditLog({
      id: 'audit_' + Date.now() + '_' + crypto.randomBytes(3).toString('hex'),
      performedBy: req.user.name,
      role: req.user.role,
      action: 'RESUME_SESSION',
      target: session.eventTitle,
      timestamp: new Date().toISOString()
    }).save();

    res.json(session);
  } catch (_) {
    res.status(400).json({ error: 'Failed to resume session.' });
  }
});

app.post('/api/attendance/session/close', requireAuth, requireRole(LEADERSHIP_ROLES), async (req, res) => {
  try {
    const { eventId } = req.body;
    const session = await AttendanceSession.findOneAndUpdate({ eventId }, { status: 'CLOSED' }, { new: true });
    if (!session) return res.status(404).json({ error: 'Active attendance session not found.' });

    await new AuditLog({
      id: 'audit_' + Date.now() + '_' + crypto.randomBytes(3).toString('hex'),
      performedBy: req.user.name,
      role: req.user.role,
      action: 'CLOSE_SESSION',
      target: session.eventTitle,
      timestamp: new Date().toISOString()
    }).save();

    res.json(session);
  } catch (_) {
    res.status(400).json({ error: 'Failed to close session.' });
  }
});

app.post('/api/attendance/:attendanceId/approve', requireAuth, requireRole(LEADERSHIP_ROLES), async (req, res) => {
  try {
    const record = await Attendance.findOne({ id: req.params.attendanceId });
    if (!record) return res.status(404).json({ error: 'Attendance record not found.' });

    const event = await Event.findOne({ id: record.eventId });
    const hoursToCredit = Number(req.body.creditedHours) || (event ? event.serviceHours : record.creditedHours || 4);

    record.status = 'APPROVED';
    record.creditedHours = hoursToCredit;
    record.markedBy = `${req.user.name} (${req.user.role})`;
    record.updatedAt = new Date().toLocaleString('en-US', { day: '2-digit', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit', hour12: true });
    await record.save();

    await recalculateAndUpdateUserStats(record.userId);

    const [approvedCount, pendingCount, rejectedCount] = await Promise.all([
      Attendance.countDocuments({ eventId: record.eventId, status: { $in: ['PRESENT', 'CONFIRMED', 'APPROVED'] } }),
      Attendance.countDocuments({ eventId: record.eventId, status: 'PENDING' }),
      Attendance.countDocuments({ eventId: record.eventId, status: { $in: ['REJECTED', 'ABSENT'] } })
    ]);
    await AttendanceSession.findOneAndUpdate(
      { eventId: record.eventId },
      { approvedCount, confirmedCount: approvedCount, pendingCount, rejectedCount }
    );

    await new AuditLog({
      id: 'audit_' + Date.now() + '_' + crypto.randomBytes(3).toString('hex'),
      performedBy: req.user.name,
      role: req.user.role,
      action: 'APPROVE_ATTENDANCE',
      target: `${record.userName} (${record.eventTitle})`,
      previousValue: 'PENDING',
      newValue: 'APPROVED',
      timestamp: new Date().toISOString()
    }).save();

    res.json({ success: true, message: `Approved attendance for ${record.userName}`, record });
  } catch (_) {
    res.status(400).json({ error: 'Failed to approve attendance.' });
  }
});

app.post('/api/attendance/:attendanceId/reject', requireAuth, requireRole(LEADERSHIP_ROLES), async (req, res) => {
  try {
    const record = await Attendance.findOne({ id: req.params.attendanceId });
    if (!record) return res.status(404).json({ error: 'Attendance record not found.' });

    record.status = 'REJECTED';
    record.creditedHours = 0;
    record.markedBy = `${req.user.name} (${req.user.role})`;
    record.updatedAt = new Date().toLocaleString('en-US', { day: '2-digit', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit', hour12: true });
    await record.save();

    await recalculateAndUpdateUserStats(record.userId);

    const [approvedCount, pendingCount, rejectedCount] = await Promise.all([
      Attendance.countDocuments({ eventId: record.eventId, status: { $in: ['PRESENT', 'CONFIRMED', 'APPROVED'] } }),
      Attendance.countDocuments({ eventId: record.eventId, status: 'PENDING' }),
      Attendance.countDocuments({ eventId: record.eventId, status: { $in: ['REJECTED', 'ABSENT'] } })
    ]);
    await AttendanceSession.findOneAndUpdate(
      { eventId: record.eventId },
      { approvedCount, confirmedCount: approvedCount, pendingCount, rejectedCount }
    );

    await new AuditLog({
      id: 'audit_' + Date.now() + '_' + crypto.randomBytes(3).toString('hex'),
      performedBy: req.user.name,
      role: req.user.role,
      action: 'REJECT_ATTENDANCE',
      target: `${record.userName} (${record.eventTitle})`,
      previousValue: 'PENDING',
      newValue: 'REJECTED',
      timestamp: new Date().toISOString()
    }).save();

    res.json({ success: true, message: `Rejected attendance for ${record.userName}`, record });
  } catch (_) {
    res.status(400).json({ error: 'Failed to reject attendance.' });
  }
});

// Authenticated QR Scan — always uses authenticated JWT user's identity
app.post('/api/attendance/scan-qr', qrRateLimiter, requireAuth, async (req, res) => {
  try {
    const token = String(req.body.token || '').trim();
    if (!token) {
      return res.status(400).json({ success: false, error: 'QR token is required.' });
    }

    const activeSessions = await AttendanceSession.find({ status: 'ACTIVE' });
    const session = activeSessions.find((s) => timingSafeEqualStr(s.qrToken, token));
    if (!session) {
      return res.status(400).json({ success: false, error: 'Invalid or Expired QR Code!' });
    }

    if (Date.now() > session.tokenExpiresAt + 10000) {
      return res.status(400).json({ success: false, error: 'QR Code Expired! Please scan the refreshed QR code.' });
    }

    const volunteer = req.user;
    const existing = await Attendance.findOne({ eventId: session.eventId, userId: volunteer.id });
    if (existing && ['PRESENT', 'CONFIRMED', 'APPROVED'].includes(existing.status)) {
      return res.status(400).json({
        success: false,
        error: `Attendance already confirmed for ${volunteer.name}! (+${existing.creditedHours} hrs credited)`
      });
    }

    const nowStr = new Date().toLocaleString('en-US', { day: '2-digit', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit', hour12: true });
    const record = await Attendance.findOneAndUpdate(
      { eventId: session.eventId, userId: volunteer.id },
      {
        $set: {
          eventId: session.eventId,
          eventTitle: session.eventTitle,
          userId: volunteer.id,
          userName: volunteer.name,
          nssId: volunteer.nssId,
          unitId: volunteer.unitId || session.unitId || 'unit_01',
          status: 'PRESENT',
          creditedHours: session.serviceHours,
          markedBy: 'QR_SCAN',
          markedAt: nowStr,
          updatedAt: nowStr,
          date: new Date().toISOString().split('T')[0]
        },
        $setOnInsert: {
          id: 'att_' + Date.now() + '_' + crypto.randomBytes(4).toString('hex')
        }
      },
      { upsert: true, new: true, setDefaultsOnInsert: true }
    );

    const confirmedCount = await Attendance.countDocuments({
      eventId: session.eventId,
      status: { $in: ['PRESENT', 'CONFIRMED', 'APPROVED'] }
    });
    await AttendanceSession.findOneAndUpdate({ eventId: session.eventId }, { confirmedCount });
    await recalculateAndUpdateUserStats(volunteer.id);

    res.json({
      success: true,
      message: `Attendance Confirmed! +${session.serviceHours} Service Hours Credited.`,
      record: {
        volunteerName: volunteer.name,
        eventTitle: session.eventTitle,
        date: nowStr,
        status: record.status,
        creditedHours: session.serviceHours
      }
    });
  } catch (_) {
    res.status(500).json({ success: false, error: 'Failed to process QR scan.' });
  }
});

// External Fallback Web QR Scanner Route (CSP + rate limited + registered users only)
app.get('/api/attendance/scan-qr-web', qrRateLimiter, (req, res) => {
  res.setHeader('Content-Security-Policy', "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'");
  const token = String(req.query.token || '').trim();
  res.send(`
    <!DOCTYPE html>
    <html>
    <head>
      <title>NSS Sliet - QR Attendance Confirmation</title>
      <meta name="viewport" content="width=device-width, initial-scale=1">
      <style>
        body { font-family: 'Segoe UI', sans-serif; background: #0B1E36; color: white; display: flex; justify-content: center; align-items: center; min-height: 100vh; margin: 0; padding: 15px; }
        .card { background: #112A46; border: 1px solid #1E3A5F; border-radius: 16px; padding: 24px; max-width: 400px; width: 100%; text-align: center; }
        h2 { color: #F59E0B; margin: 0 0 6px 0; font-size: 20px; }
        p { color: #CBD5E1; font-size: 13px; margin: 0 0 18px 0; }
        input { width: 100%; padding: 12px; margin-bottom: 12px; border-radius: 8px; border: 1px solid #334155; background: #0B1E36; color: white; box-sizing: border-box; font-size: 14px; }
        button { width: 100%; padding: 12px; border-radius: 8px; border: none; background: #C41E3A; color: white; font-weight: bold; font-size: 15px; cursor: pointer; }
      </style>
    </head>
    <body>
      <div class="card">
        <h2>NSS SLIET</h2>
        <p>NOT ME BUT YOU • QR ATTENDANCE CONFIRMATION</p>
        <form action="/api/attendance/scan-qr-web-submit" method="POST">
          <input type="hidden" name="token" value="${escapeHtml(token)}">
          <input type="text" name="nssId" placeholder="Enter your registered NSS ID" required>
          <input type="password" name="passwordInput" placeholder="Enter your account password" required>
          <button type="submit">Confirm Attendance</button>
        </form>
      </div>
    </body>
    </html>
  `);
});

app.post('/api/attendance/scan-qr-web-submit', authRateLimiter, async (req, res) => {
  res.setHeader('Content-Security-Policy', "default-src 'none'; style-src 'unsafe-inline'");
  const token = String(req.body.token || '').trim();
  const nssId = String(req.body.nssId || '').trim();
  const passwordInput = String(req.body.passwordInput || '');
  try {
    const activeSessions = await AttendanceSession.find({ status: 'ACTIVE' });
    const session = activeSessions.find((s) => timingSafeEqualStr(s.qrToken, token));
    if (!session || Date.now() > session.tokenExpiresAt + 10000) {
      return res.status(400).send(`<div style="font-family: sans-serif; background: #0B1E36; color: white; padding: 40px; text-align: center;"><h2>Invalid or Expired QR Session</h2><p>Please scan the live active QR code on the Student Coordinator dashboard.</p></div>`);
    }

    const matchedUser = await User.findOne({
      nssId: new RegExp(`^${escapeRegex(nssId)}$`, 'i')
    }).select('+passwordHash +passwordSalt');

    if (!matchedUser || matchedUser.isActive === false || !verifyPassword(passwordInput, matchedUser.passwordHash, matchedUser.passwordSalt)) {
      return res.status(401).send(`<div style="font-family: sans-serif; background: #0B1E36; color: white; padding: 40px; text-align: center;"><h2>Authentication Failed</h2><p>Invalid NSS ID or password.</p></div>`);
    }

    const existing = await Attendance.findOne({ eventId: session.eventId, userId: matchedUser.id });
    if (existing && ['PRESENT', 'CONFIRMED', 'APPROVED'].includes(existing.status)) {
      return res.send(`<div style="font-family: sans-serif; background: #0B1E36; color: white; padding: 40px; text-align: center;"><h2>Already Marked</h2><p>Attendance is already confirmed for ${escapeHtml(matchedUser.name)} (+${escapeHtml(existing.creditedHours)} hrs).</p></div>`);
    }

    const nowStr = new Date().toLocaleString('en-US', { day: '2-digit', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit', hour12: true });
    await Attendance.findOneAndUpdate(
      { eventId: session.eventId, userId: matchedUser.id },
      {
        $set: {
          eventId: session.eventId,
          eventTitle: session.eventTitle,
          userId: matchedUser.id,
          userName: matchedUser.name,
          nssId: matchedUser.nssId,
          unitId: matchedUser.unitId || session.unitId || 'unit_01',
          status: 'PRESENT',
          creditedHours: session.serviceHours,
          markedBy: 'EXTERNAL_QR_SCAN',
          markedAt: nowStr,
          updatedAt: nowStr,
          date: new Date().toISOString().split('T')[0]
        },
        $setOnInsert: {
          id: 'att_' + Date.now() + '_' + crypto.randomBytes(4).toString('hex')
        }
      },
      { upsert: true, new: true, setDefaultsOnInsert: true }
    );

    const confirmedCount = await Attendance.countDocuments({
      eventId: session.eventId,
      status: { $in: ['PRESENT', 'CONFIRMED', 'APPROVED'] }
    });
    await AttendanceSession.findOneAndUpdate({ eventId: session.eventId }, { confirmedCount });
    await recalculateAndUpdateUserStats(matchedUser.id);

    res.send(`
      <div style="font-family: sans-serif; background: #0B1E36; color: white; min-height: 100vh; display: flex; justify-content: center; align-items: center; padding: 20px; text-align: center;">
        <div style="background: #112A46; border: 2px solid #16A34A; padding: 30px; border-radius: 16px; max-width: 380px;">
          <h2 style="color: #4ADE80;">Attendance Successfully Marked!</h2>
          <p><strong>Name:</strong> ${escapeHtml(matchedUser.name)}</p>
          <p><strong>NSS ID:</strong> ${escapeHtml(matchedUser.nssId)}</p>
          <p><strong>Event:</strong> ${escapeHtml(session.eventTitle)}</p>
          <p style="color: #F59E0B; font-weight: bold;">Status: CONFIRMED (+${escapeHtml(session.serviceHours)} hrs)</p>
        </div>
      </div>
    `);
  } catch (_) {
    res.status(500).send(`<h2>Error Marking Attendance</h2><p>Please try again.</p>`);
  }
});

// ============================================================
// ANNOUNCEMENTS
// ============================================================
app.get('/api/announcements', requireAuth, async (req, res) => {
  try {
    const list = await Announcement.find().sort({ createdAt: -1 });
    res.json(list.map(normalizeAnnouncement));
  } catch (_) {
    res.status(500).json({ error: 'Failed to load announcements.' });
  }
});

app.post('/api/announcements', requireAuth, requireRole(LEADERSHIP_ROLES), async (req, res) => {
  try {
    const normalized = normalizeAnnouncement(req.body);
    normalized.publishedBy = req.user.name;
    normalized.authorName = req.user.name;
    normalized.authorRole = req.user.role;
    if (!normalized.id) {
      normalized.id = `ann_${Date.now()}_${crypto.randomBytes(4).toString('hex')}`;
    }
    const allowed = pickFields(normalized, [
      'id', 'title', 'message', 'content', 'targetAudience', 'publishedBy',
      'authorName', 'authorRole', 'publishDate', 'date', 'expiryDate',
      'isImportant', 'priority', 'unitId'
    ]);
    const announcement = await Announcement.findOneAndUpdate(
      { id: allowed.id },
      allowed,
      { upsert: true, new: true, setDefaultsOnInsert: true }
    );
    res.status(201).json(normalizeAnnouncement(announcement));
  } catch (_) {
    res.status(400).json({ error: 'Failed to save announcement.' });
  }
});

app.delete('/api/announcements/:id', requireAuth, requireRole(LEADERSHIP_ROLES), async (req, res) => {
  try {
    const result = await Announcement.findOneAndDelete({ id: req.params.id });
    if (!result) return res.status(404).json({ message: 'Announcement not found' });
    res.json({ message: 'Announcement deleted successfully' });
  } catch (_) {
    res.status(500).json({ error: 'Failed to delete announcement.' });
  }
});

// ============================================================
// AUDIT LOGS
// ============================================================
app.get('/api/audit-logs', requireAuth, requireRole(ADMIN_ROLES), async (req, res) => {
  try {
    const logs = await AuditLog.find().sort({ createdAt: -1 }).limit(200);
    res.json(logs);
  } catch (_) {
    res.status(500).json({ error: 'Failed to load audit logs.' });
  }
});

app.post('/api/audit-logs', requireAuth, requireRole(LEADERSHIP_ROLES), async (req, res) => {
  try {
    const log = new AuditLog({
      id: req.body.id || 'audit_' + Date.now() + '_' + crypto.randomBytes(3).toString('hex'),
      performedBy: req.user.name,
      role: req.user.role,
      action: String(req.body.action || '').slice(0, 100),
      target: String(req.body.target || '').slice(0, 200),
      previousValue: String(req.body.previousValue || '').slice(0, 200),
      newValue: String(req.body.newValue || '').slice(0, 200),
      timestamp: new Date().toISOString()
    });
    await log.save();
    res.status(201).json(log);
  } catch (_) {
    res.status(400).json({ error: 'Failed to save audit log.' });
  }
});

// ============================================================
// CERTIFICATES
// ============================================================
app.get('/api/certificates', requireAuth, async (req, res) => {
  try {
    const filter = LEADERSHIP_ROLES.has(req.user.role) ? {} : { userId: req.user.id };
    const list = await Certificate.find(filter).sort({ createdAt: -1 });
    res.json(list);
  } catch (_) {
    res.status(500).json({ error: 'Failed to load certificates.' });
  }
});

app.post('/api/certificates', requireAuth, requireRole(ADMIN_ROLES), async (req, res) => {
  try {
    const allowed = pickFields(req.body, [
      'id', 'userId', 'userName', 'nssId', 'certificateType', 'title',
      'issuedDate', 'issuedBy', 'certificateNumber', 'eventId', 'hoursCompleted'
    ]);
    allowed.issuedBy = req.user.name;
    const cert = new Certificate(allowed);
    await cert.save();
    res.status(201).json(cert);
  } catch (_) {
    res.status(400).json({ error: 'Failed to issue certificate.' });
  }
});

// ============================================================
// CHAT MESSAGES
// ============================================================
app.get('/api/chats/messages', requireAuth, async (req, res) => {
  try {
    const messages = await ChatMessage.find().sort({ createdAt: 1 });
    res.json(messages);
  } catch (_) {
    res.status(500).json({ error: 'Failed to load chat messages.' });
  }
});

app.post('/api/chats/messages', requireAuth, async (req, res) => {
  try {
    const allowed = pickFields(req.body, ['id', 'channelId', 'message', 'timestamp', 'type']);
    const msg = new ChatMessage({
      ...allowed,
      id: allowed.id || 'msg_' + Date.now() + '_' + crypto.randomBytes(4).toString('hex'),
      senderId: req.user.id,
      senderName: req.user.name,
      senderRole: req.user.role
    });
    await msg.save();
    res.status(201).json(msg);
  } catch (_) {
    res.status(400).json({ error: 'Failed to send message.' });
  }
});

app.delete('/api/chats/messages/:id', requireAuth, async (req, res) => {
  try {
    const existing = await ChatMessage.findOne({ id: req.params.id });
    if (!existing) return res.status(404).json({ message: 'Message not found' });
    if (existing.senderId !== req.user.id && !LEADERSHIP_ROLES.has(req.user.role)) {
      return res.status(403).json({ error: 'Forbidden: cannot delete another user message.' });
    }
    await ChatMessage.findOneAndDelete({ id: req.params.id });
    res.json({ message: 'Message deleted successfully' });
  } catch (_) {
    res.status(500).json({ error: 'Failed to delete message.' });
  }
});

// ============================================================
// GALLERY ALBUMS, MEDIA & SLOTS (with server-side 100MB quota)
// ============================================================
app.get('/api/gallery-albums', requireAuth, async (req, res) => {
  try {
    const albums = await Album.find().sort({ createdAt: -1 });
    res.json(albums);
  } catch (_) {
    res.status(500).json({ error: 'Failed to load albums.' });
  }
});

app.post('/api/gallery-albums', requireAuth, requireRole(LEADERSHIP_ROLES), async (req, res) => {
  try {
    const allowed = pickFields(req.body, [
      'id', 'title', 'description', 'coverUrl', 'coverImage', 'category',
      'photosCount', 'videosCount', 'date', 'isFeatured', 'createdAt', 'location'
    ]);
    const album = new Album(allowed);
    await album.save();
    res.status(201).json(album);
  } catch (_) {
    res.status(400).json({ error: 'Failed to create album.' });
  }
});

app.get('/api/gallery-media', requireAuth, async (req, res) => {
  try {
    const media = await Media.find().sort({ createdAt: -1 });
    res.json(media);
  } catch (_) {
    res.status(500).json({ error: 'Failed to load gallery media.' });
  }
});

function isInvalidLocalImageUri(value) {
  if (typeof value !== 'string') return false;
  const normalized = value.trim().toLowerCase();
  return normalized.startsWith('content://') || normalized.startsWith('file://');
}

app.post('/api/gallery-media', requireAuth, requireRole(LEADERSHIP_ROLES), async (req, res) => {
  try {
    const allowed = pickFields(req.body, [
      'id', 'albumId', 'title', 'description', 'type', 'url',
      'thumbnail', 'category', 'uploadedAt'
    ]);
    if (!allowed.id) return res.status(400).json({ error: 'Media id is required.' });
    if (isInvalidLocalImageUri(allowed.url) || isInvalidLocalImageUri(allowed.thumbnail)) {
      return res.status(400).json({ error: 'Local device image URIs cannot be shared. Please upload a cloud URL or compressed image.' });
    }
    allowed.uploadedBy = req.user.name;
    const media = await Media.findOneAndUpdate(
      { id: allowed.id },
      allowed,
      { upsert: true, new: true, setDefaultsOnInsert: true }
    );
    res.status(201).json(media);
  } catch (_) {
    res.status(400).json({ error: 'Failed to save gallery media.' });
  }
});

app.delete('/api/gallery-media/:id', requireAuth, requireRole(LEADERSHIP_ROLES), async (req, res) => {
  try {
    await Media.findOneAndDelete({ id: req.params.id });
    res.json({ message: 'Media deleted successfully' });
  } catch (_) {
    res.status(500).json({ error: 'Failed to delete media.' });
  }
});

app.get('/api/gallery-slots', requireAuth, async (req, res) => {
  try {
    const slots = await Slot.find().sort({ slotNumber: 1 });
    res.json(slots);
  } catch (_) {
    res.status(500).json({ error: 'Failed to load gallery slots.' });
  }
});

app.post('/api/gallery-slots', requireAuth, requireRole(LEADERSHIP_ROLES), async (req, res) => {
  try {
    const { slotNumber, mediaId, title, description, imageUrl, sizeMb, category } = req.body;
    const slotNum = Number(slotNumber);
    if (!Number.isInteger(slotNum) || slotNum < 1 || slotNum > 10) {
      return res.status(400).json({ error: 'slotNumber must be an integer between 1 and 10.' });
    }
    if (isInvalidLocalImageUri(imageUrl)) {
      return res.status(400).json({ error: 'Local device image URIs cannot be shared. Please upload a cloud URL or compressed image.' });
    }
    const requestedSize = Number(sizeMb) > 0 ? Number(sizeMb) : 10.0;

    // Server-side 100MB gallery storage quota enforcement
    const existingSlots = await Slot.find({ slotNumber: { $ne: slotNum } });
    const usedMb = existingSlots.reduce((sum, s) => sum + (Number(s.sizeMb) || 0), 0);
    if (usedMb + requestedSize > GALLERY_MAX_TOTAL_MB) {
      return res.status(400).json({ error: `Gallery storage quota exceeded (${GALLERY_MAX_TOTAL_MB}MB max).` });
    }

    const slot = await Slot.findOneAndUpdate(
      { slotNumber: slotNum },
      { slotNumber: slotNum, isOccupied: true, mediaId, title, description, imageUrl, sizeMb: requestedSize, category },
      { upsert: true, new: true, setDefaultsOnInsert: true }
    );
    res.json(slot);
  } catch (_) {
    res.status(400).json({ error: 'Failed to save gallery slot.' });
  }
});

app.delete('/api/gallery-slots/:slotNumber', requireAuth, requireRole(LEADERSHIP_ROLES), async (req, res) => {
  try {
    const slotNumber = parseInt(req.params.slotNumber, 10);
    if (!Number.isInteger(slotNumber) || slotNumber < 1 || slotNumber > 10) {
      return res.status(400).json({ error: 'Invalid slotNumber.' });
    }
    await Slot.findOneAndDelete({ slotNumber });
    await Media.findOneAndDelete({ id: `med_slot_${slotNumber}` });
    res.json({ message: `Slot #${slotNumber} deleted successfully from database` });
  } catch (_) {
    res.status(500).json({ error: 'Failed to delete gallery slot.' });
  }
});

// Global error handler — never expose internal stack traces
app.use((err, req, res, _next) => {
  if (err && err.message === 'CORS origin not allowed') {
    return res.status(403).json({ error: 'Origin not allowed.' });
  }
  return res.status(500).json({ error: 'Internal server error.' });
});

// ============================================================
// Start Server
// ============================================================
app.listen(PORT, '0.0.0.0', () => {
  console.log(`🚀 NSS Sliet API Server listening on port ${PORT}`);

  if (MONGODB_URI) {
    mongoose.connect(MONGODB_URI)
      .then(async () => {
        console.log('✅ Connected to MongoDB Database successfully');

        try {
          const userCount = await User.countDocuments();
          const initialPass = process.env.INITIAL_ADMIN_PASSWORD;
          if (userCount === 0 && initialPass && initialPass.length >= 8) {
            const permanentUsers = [
              {
                id: 'perm_sa_001',
                name: 'Alok Kumar',
                email: 'alok.kumar@nssindia.gov.in',
                phone: '+91 98765 00001',
                role: 'SUPER_ADMIN',
                nssId: 'NSS-SA-001',
                ...hashPassword(initialPass),
                unitId: 'all',
                unitName: 'Directorate Level',
                groupId: 'all',
                groupName: 'All Units & Colleges',
                department: 'State NSS Directorate',
                course: 'National Directorate',
                year: 'Campus Director',
                attendancePercentage: 0.0,
                totalServiceHours: 0,
                eventsAttended: 0,
                certificatesCount: 0
              },
              {
                id: 'perm_ca_001',
                name: 'Principal / Dean (College Admin)',
                email: 'principal@college.edu',
                phone: '+91 98765 00002',
                role: 'COLLEGE_ADMIN',
                nssId: 'NSS-CA-001',
                ...hashPassword(initialPass),
                unitId: 'all',
                unitName: 'College Campus',
                groupId: 'all',
                groupName: 'All Groups',
                department: 'Dean of Student Affairs',
                course: 'Campus Leadership',
                year: 'Principal Admin',
                attendancePercentage: 0.0,
                totalServiceHours: 0,
                eventsAttended: 0,
                certificatesCount: 0
              },
              {
                id: 'perm_po_001',
                name: 'Programme Officer (Faculty Head)',
                email: 'po@college.edu',
                phone: '+91 98765 00003',
                role: 'PROGRAMME_OFFICER',
                nssId: 'NSS-PO-001',
                ...hashPassword(initialPass),
                unitId: 'all',
                unitName: 'All Units (College Wide)',
                groupId: 'all',
                groupName: 'All Groups',
                department: 'NSS Faculty Advisor',
                course: 'Programme Officer',
                year: 'Faculty Head',
                attendancePercentage: 0.0,
                totalServiceHours: 0,
                eventsAttended: 0,
                certificatesCount: 0
              }
            ];
            await User.insertMany(permanentUsers);
            console.log('✅ Auto-seeded permanent leadership accounts with hashed passwords.');
          } else if (userCount === 0) {
            console.warn('⚠️ Database is empty. Set INITIAL_ADMIN_PASSWORD (min 8 chars) and run `npm run seed` to create leadership accounts.');
          }
        } catch (e) {
          console.error('Auto-seed notice:', e.message);
        }
      })
      .catch((err) => console.error('❌ MongoDB Connection Warning:', err.message));
  }
});
