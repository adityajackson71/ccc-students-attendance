'use strict';

const express = require('express');
require('express-async-errors');

const cors = require('cors');
const helmet = require('helmet');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { rateLimit } = require('express-rate-limit');
const { Firestore, FieldValue } = require('@google-cloud/firestore');
const crypto = require('node:crypto');

// ======================================================
// ENVIRONMENT VALIDATION
// ======================================================

const required = [
  'JWT_SECRET',
  'TEACHER_PASSWORD_HASH',
  'ADMIN_SETUP_CODE',
  'FIREBASE_SERVICE_ACCOUNT'
];

for (const key of required) {
  if (!process.env[key]) {
    console.error(`Missing required environment variable: ${key}`);
    process.exit(1);
  }
}

if (process.env.JWT_SECRET.length < 32) {
  throw new Error('JWT_SECRET must be at least 32 characters.');
}

let serviceAccount;

try {
  serviceAccount = JSON.parse(process.env.FIREBASE_SERVICE_ACCOUNT);
} catch {
  throw new Error('FIREBASE_SERVICE_ACCOUNT must contain valid JSON.');
}

// ======================================================
// FIRESTORE
// ======================================================

const db = new Firestore({
  projectId: serviceAccount.project_id,
  credentials: {
    client_email: serviceAccount.client_email,
    private_key: serviceAccount.private_key
  }
});

const app = express();

app.disable('x-powered-by');
app.set('trust proxy', 1);

// ======================================================
// SECURITY HEADERS
// ======================================================

app.use(helmet({
  crossOriginResourcePolicy: {
    policy: 'cross-origin'
  }
}));

// ======================================================
// CORS
// ======================================================

const origins = (process.env.ALLOWED_ORIGINS || '')
  .split(',')
  .map(x => x.trim())
  .filter(Boolean);

console.log('Allowed origins:', origins);

app.use(cors({
  origin(origin, cb) {
    if (!origin) {
      return cb(null, true);
    }

    if (origins.length > 0 && origins.includes(origin)) {
      return cb(null, true);
    }

    return cb(new Error('Origin not allowed'));
  },
  methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
  allowedHeaders: [
    'Content-Type',
    'Authorization',
    'X-Device-Signature'
  ]
}));

app.use(express.json({
  limit: '300kb'
}));

// ======================================================
// RATE LIMITING
// ======================================================

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 8,
  standardHeaders: 'draft-7',
  legacyHeaders: false,
  message: {
    error: 'Too many login attempts. Try again in 15 minutes.'
  }
});

const apiLimiter = rateLimit({
  windowMs: 60 * 1000,
  limit: 120,
  standardHeaders: 'draft-7',
  legacyHeaders: false
});

app.use('/api', apiLimiter);

// ======================================================
// SECURITY DOCUMENT AND SHORT-LIVED CACHE
// ======================================================

const sysRef = db.collection('system').doc('security');

let securityCache = null;
let securityCacheExpiry = 0;

const SECURITY_CACHE_MS = 15000;

async function getSecurityData() {
  if (
    securityCache !== null &&
    Date.now() < securityCacheExpiry
  ) {
    return securityCache;
  }

  const snap = await sysRef.get();

  securityCache = snap.exists ? snap.data() : {};
  securityCacheExpiry = Date.now() + SECURITY_CACHE_MS;

  return securityCache;
}

function invalidateSecurityCache() {
  securityCache = null;
  securityCacheExpiry = 0;
}

// ======================================================
// TEMPORARY LOGIN CHALLENGES
// ======================================================

const challenges = new Map();
const MAX_CHALLENGES = 1000;

// ======================================================
// HELPERS
// ======================================================

const today = () =>
  new Date().toLocaleDateString('en-CA', {
    timeZone: 'Asia/Kolkata'
  });

const clean = (v, max = 100) =>
  typeof v === 'string'
    ? v.trim().replace(/[<>\u0000-\u001f]/g, '').slice(0, max)
    : '';

const validDate = s => {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(s)) {
    return false;
  }

  const parsed = new Date(`${s}T00:00:00Z`);

  if (
    Number.isNaN(parsed.getTime()) ||
    parsed.toISOString().slice(0, 10) !== s
  ) {
    return false;
  }

  const d = new Date();

  d.setDate(d.getDate() - 29);

  const earliest = d.toLocaleDateString('en-CA', {
    timeZone: 'Asia/Kolkata'
  });

  return s >= earliest && s <= today();
};

function tokenFor(role, name, deviceId = null) {
  const payload = { role, name };

  if (role === 'admin' && deviceId) {
    payload.deviceId = deviceId;
  }

  return jwt.sign(
    payload,
    process.env.JWT_SECRET,
    {
      expiresIn: role === 'admin' ? '2h' : '8h',
      issuer: 'ccc-attendance'
    }
  );
}

async function verifySharedPassword(password) {
  if (
    typeof password !== 'string' ||
    password.length < 8 ||
    password.length > 128
  ) {
    return false;
  }

  return bcrypt.compare(
    password,
    process.env.TEACHER_PASSWORD_HASH
  );
}

// ======================================================
// ADMIN DEVICE HELPERS
// ======================================================

function adminDeviceList(data) {
  if (Array.isArray(data?.adminDevices)) {
    return data.adminDevices;
  }

  if (data?.adminDevice?.publicJwk) {
    return [{
      id: 'legacy',
      publicJwk: data.adminDevice.publicJwk,
      deviceName: 'Previously enrolled device',
      enrolledAt: data.adminDevice.enrolledAt || null,
      enrolledBy: data.adminDevice.enrolledBy || null
    }];
  }

  return [];
}

function validPublicJwk(jwk) {
  if (
    !jwk ||
    jwk.kty !== 'EC' ||
    jwk.crv !== 'P-256' ||
    !jwk.x ||
    !jwk.y ||
    jwk.d
  ) {
    return false;
  }

  try {
    crypto.createPublicKey({
      key: jwk,
      format: 'jwk'
    });

    return true;
  } catch {
    return false;
  }
}

function hashInvite(code) {
  return crypto
    .createHash('sha256')
    .update(code)
    .digest('hex');
}

// ======================================================
// AUTHENTICATION
// ======================================================

async function auth(req, res, next) {
  const h = req.headers.authorization || '';

  if (!h.startsWith('Bearer ')) {
    return res.status(401).json({
      error: 'Please sign in again.'
    });
  }

  try {
    req.session = jwt.verify(
      h.slice(7),
      process.env.JWT_SECRET,
      {
        issuer: 'ccc-attendance'
      }
    );
  } catch {
    return res.status(401).json({
      error: 'Please sign in again.'
    });
  }

  if (req.session.role === 'admin') {
    if (!req.session.deviceId) {
      return res.status(401).json({
        error: 'Please sign in again.'
      });
    }

    const data = await getSecurityData();

    const stillRegistered = adminDeviceList(data)
      .some(device => device.id === req.session.deviceId);

    if (!stillRegistered) {
      return res.status(401).json({
        error: 'This admin device is no longer registered.'
      });
    }
  }

  return next();
}

const adminOnly = (req, res, next) =>
  req.session?.role === 'admin'
    ? next()
    : res.status(403).json({
        error: 'Admin permission required.'
      });

// ======================================================
// HEALTH CHECK
// ======================================================

app.get('/', (_req, res) => {
  res.json({
    status: 'ok',
    service: 'CCC Students Attendance secure API',
    version: '2.0.0'
  });
});

app.get('/health', (_req, res) => {
  res.json({
    ok: true
  });
});

// ======================================================
// TEACHER LOGIN
// ======================================================

app.post('/api/auth/teacher', loginLimiter, async (req, res) => {
  const name = clean(req.body?.name, 60);
  const password = req.body?.password;

  if (!name || !await verifySharedPassword(password)) {
    return res.status(401).json({
      error: 'Name or password is incorrect.'
    });
  }

  res.json({
    token: tokenFor('teacher', name),
    role: 'teacher',
    name,
    expiresIn: 28800
  });
});

// ======================================================
// ADMIN LOGIN CHALLENGE
// ======================================================

app.post('/api/auth/challenge', loginLimiter, async (_req, res) => {
  const challenge = crypto.randomBytes(32).toString('base64url');
  const id = crypto.randomBytes(18).toString('base64url');

  if (challenges.size >= MAX_CHALLENGES) {
    challenges.delete(challenges.keys().next().value);
  }

  challenges.set(id, {
    challenge,
    expires: Date.now() + 120000
  });

  res.json({
    challengeId: id,
    challenge
  });
});

// ======================================================
// ADMIN LOGIN
// ======================================================

app.post('/api/auth/admin', loginLimiter, async (req, res) => {
  const name = clean(req.body?.name, 60);
  const password = req.body?.password;

  const {
    challengeId,
    signature
  } = req.body || {};

  const deviceId =
    clean(req.body?.deviceId, 80) || 'legacy';

  if (!name || !await verifySharedPassword(password)) {
    return res.status(401).json({
      error: 'Name or password is incorrect.'
    });
  }

  const c = challenges.get(challengeId);
  challenges.delete(challengeId);

  if (
    !c ||
    c.expires < Date.now() ||
    typeof signature !== 'string'
  ) {
    return res.status(401).json({
      error: 'Device verification expired. Try again.'
    });
  }

  const data = await getSecurityData();

  const device = adminDeviceList(data)
    .find(d => d.id === deviceId);

  if (!device?.publicJwk) {
    return res.status(403).json({
      error: 'This device is not registered. Generate an invitation from an approved Admin device.'
    });
  }

  try {
    const pub = crypto.createPublicKey({
      key: device.publicJwk,
      format: 'jwk'
    });

    const ok = crypto.verify(
      'sha256',
      Buffer.from(c.challenge),
      {
        key: pub,
        dsaEncoding: 'ieee-p1363'
      },
      Buffer.from(signature, 'base64url')
    );

    if (!ok) {
      return res.status(403).json({
        error: 'This is not the approved admin device.'
      });
    }
  } catch {
    return res.status(400).json({
      error: 'Invalid device proof.'
    });
  }

  res.json({
    token: tokenFor('admin', name, deviceId),
    role: 'admin',
    name,
    expiresIn: 7200
  });
});

// ======================================================
// REGISTER ADMIN DEVICE
// ======================================================

app.post('/api/admin/enroll-device', loginLimiter, async (req, res) => {
  const name = clean(req.body?.name, 60);
  const password = req.body?.password;

  const setupCode = req.body?.setupCode;
  const inviteCode = req.body?.inviteCode;

  const publicJwk = req.body?.publicJwk;
  const deviceId = clean(req.body?.deviceId, 80);

  const deviceName =
    clean(req.body?.deviceName, 60) || 'Admin device';

  if (!name || !await verifySharedPassword(password)) {
    return res.status(401).json({
      error: 'Name or password is incorrect.'
    });
  }

  if (!deviceId || !validPublicJwk(publicJwk)) {
    return res.status(400).json({
      error: 'A valid device ID and public P-256 key are required.'
    });
  }

  if (
    typeof inviteCode === 'string' &&
    inviteCode.length >= 20 &&
    inviteCode.length <= 256 &&
    inviteCode !== process.env.ADMIN_SETUP_CODE
  ) {
    const wantedHash = hashInvite(inviteCode);
    let outcome = 'ok';

    await db.runTransaction(async tx => {
      const snap = await tx.get(sysRef);
      const data = snap.exists ? snap.data() : {};

      const devices = adminDeviceList(data);

      if (devices.length >= 10) {
        outcome = 'limit';
        return;
      }

      const invites = Array.isArray(data.adminInvites)
        ? data.adminInvites
        : [];

      const index = invites.findIndex(
        i =>
          i.hash === wantedHash &&
          Number(i.expiresAt) > Date.now()
      );

      if (index < 0) {
        outcome = 'invite';
        return;
      }

      if (devices.some(d => d.id === deviceId)) {
        outcome = 'duplicate';
        return;
      }

      const nextInvites = invites.filter(
        (_, i) => i !== index
      );

      const nextDevices = [
        ...devices,
        {
          id: deviceId,
          publicJwk,
          deviceName,
          enrolledAt: new Date().toISOString(),
          enrolledBy: name
        }
      ];

      tx.set(sysRef, {
        adminDevices: nextDevices,
        adminInvites: nextInvites,
        securityVersion: 2
      }, {
        merge: true
      });
    });

    invalidateSecurityCache();

    if (outcome === 'limit') {
      return res.status(409).json({
        error: 'The maximum of 10 admin devices is already registered.'
      });
    }

    if (outcome === 'invite') {
      return res.status(403).json({
        error: 'Invitation code is invalid or expired. Generate a new one on an approved device.'
      });
    }

    if (outcome === 'duplicate') {
      return res.status(409).json({
        error: 'This device is already registered.'
      });
    }

    return res.status(201).json({
      ok: true,
      message: 'Admin device registered.',
      deviceId
    });
  }

  const initialCode =
    typeof setupCode === 'string'
      ? setupCode
      : inviteCode;

  if (
    typeof initialCode !== 'string' ||
    initialCode.length < 20 ||
    initialCode.length > 256 ||
    initialCode.length !== process.env.ADMIN_SETUP_CODE.length ||
    !crypto.timingSafeEqual(
      Buffer.from(initialCode),
      Buffer.from(process.env.ADMIN_SETUP_CODE)
    )
  ) {
    return res.status(403).json({
      error: 'A valid invitation or owner recovery code is required.'
    });
  }

  let recovered = false;

  await db.runTransaction(async tx => {
    const snap = await tx.get(sysRef);
    const data = snap.exists ? snap.data() : {};
    const existingDevices = adminDeviceList(data);

    recovered =
      existingDevices.length > 0 ||
      data.setupCodeUsed === true;

    tx.set(sysRef, {
      adminDevices: [{
        id: deviceId,
        publicJwk,
        deviceName,
        enrolledAt: new Date().toISOString(),
        enrolledBy: name,
        isPrimary: true
      }],
      adminInvites: [],
      setupCodeUsed: true,
      securityVersion: 2,
      ...(recovered
        ? { adminRecoveryAt: new Date().toISOString() }
        : {})
    }, {
      merge: true
    });
  });

  invalidateSecurityCache();

  res.status(201).json({
    ok: true,
    recovered,
    message: recovered
      ? 'Admin recovery successful. Previous admin devices have been revoked.'
      : 'First admin device registered.',
    deviceId
  });
});

// ======================================================
// CREATE ADMIN DEVICE INVITATION
// ======================================================

app.post('/api/admin/device-invites', auth, adminOnly, async (_req, res) => {
  const code = crypto.randomBytes(32).toString('hex');

  const invite = {
    hash: hashInvite(code),
    expiresAt: Date.now() + 10 * 60 * 1000,
    createdAt: new Date().toISOString()
  };

  let outcome = 'ok';
  let remainingSlots = 0;

  await db.runTransaction(async tx => {
    const snap = await tx.get(sysRef);
    const data = snap.exists ? snap.data() : {};

    const devices = adminDeviceList(data);

    if (!devices.length) {
      outcome = 'none';
      return;
    }

    if (devices.length >= 10) {
      outcome = 'limit';
      return;
    }

    const active = (
      Array.isArray(data.adminInvites)
        ? data.adminInvites
        : []
    ).filter(i => Number(i.expiresAt) > Date.now());

    tx.set(sysRef, {
      adminDevices: devices,
      adminInvites: [...active, invite],
      securityVersion: 2
    }, {
      merge: true
    });

    remainingSlots = 10 - devices.length;
  });

  invalidateSecurityCache();

  if (outcome === 'none') {
    return res.status(409).json({
      error: 'No enrolled admin device found.'
    });
  }

  if (outcome === 'limit') {
    return res.status(409).json({
      error: 'All 10 admin device slots are in use. Remove a device first.'
    });
  }

  res.status(201).json({
    inviteCode: code,
    expiresIn: 600,
    remainingSlots
  });
});

// ======================================================
// LIST ADMIN DEVICES
// ======================================================

app.get('/api/admin/devices', auth, adminOnly, async (_req, res) => {
  const data = await getSecurityData();

  res.json({
    devices: adminDeviceList(data).map(({
      id,
      deviceName,
      enrolledAt,
      enrolledBy
    }) => ({
      id,
      deviceName: deviceName || 'Admin device',
      enrolledAt: enrolledAt || null,
      enrolledBy: enrolledBy || null
    }))
  });
});

// ======================================================
// REMOVE ADMIN DEVICE
// ======================================================

app.delete('/api/admin/devices/:id', auth, adminOnly, async (req, res) => {
  const id = clean(req.params.id, 80);

  const data = await getSecurityData();

  const currentId =
    clean(req.body?.currentDeviceId, 80) || 'legacy';

  if (id === currentId) {
    return res.status(400).json({
      error: 'You cannot remove the device you are currently using.'
    });
  }

  const devices = adminDeviceList(data);

  if (!devices.some(d => d.id === id)) {
    return res.status(404).json({
      error: 'Device not found.'
    });
  }

  await sysRef.set({
    adminDevices: devices.filter(d => d.id !== id),
    securityVersion: 2
  }, {
    merge: true
  });

  invalidateSecurityCache();

  res.json({
    ok: true
  });
});

// ======================================================
// CLASS ORDER
// ======================================================

const CLASS_ORDER = [
  'class 4',
  'class 5',
  'class 6',
  'class 7',
  '7 bseb',
  '8 cbse',
  '8 bseb'
];

const classRank = name => {
  const i = CLASS_ORDER.indexOf(
    String(name || '')
      .trim()
      .replace(/\s+/g, ' ')
      .toLowerCase()
  );

  return i < 0 ? 999 : i;
};

// ======================================================
// GET CLASSES
// ======================================================

app.get('/api/classes', auth, async (_req, res) => {
  const s = await db.collection('classes').get();

  const classes = s.docs.map(d => ({
    id: d.id,
    ...d.data()
  }));

  classes.sort((a, b) => {
    const ao = Number.isFinite(Number(a.order))
      ? Number(a.order)
      : null;

    const bo = Number.isFinite(Number(b.order))
      ? Number(b.order)
      : null;

    if (ao !== null && bo !== null) return ao - bo;
    if (ao !== null) return -1;
    if (bo !== null) return 1;

    return (
      classRank(a.name) - classRank(b.name) ||
      String(a.name).localeCompare(
        String(b.name),
        undefined,
        {
          numeric: true,
          sensitivity: 'base'
        }
      )
    );
  });

  res.json({
    classes
  });
});

// ======================================================
// GET STUDENTS
// ======================================================

app.get('/api/students', auth, async (req, res) => {
  let q = db.collection('students');

  if (req.query.classId) {
    q = q.where(
      'classId',
      '==',
      clean(req.query.classId, 128)
    );
  }

  const s = await q.get();

  const students = s.docs.map(d => ({
    id: d.id,
    ...d.data()
  }));

  students.sort((a, b) => {
    const ao = Number.isFinite(Number(a.order))
      ? Number(a.order)
      : null;

    const bo = Number.isFinite(Number(b.order))
      ? Number(b.order)
      : null;

    if (ao !== null && bo !== null) return ao - bo;
    if (ao !== null) return -1;
    if (bo !== null) return 1;

    return String(a.name).localeCompare(
      String(b.name),
      undefined,
      {
        sensitivity: 'base'
      }
    );
  });

  res.json({
    students
  });
});

// ======================================================
// SAVE MANUAL CLASS ORDER
// ======================================================

app.put('/api/admin/order/classes', auth, adminOnly, async (req, res) => {
  const ids = Array.isArray(req.body?.ids)
    ? req.body.ids.map(x => clean(x, 128))
    : [];

  const snap = await db.collection('classes').get();
  const actual = snap.docs.map(d => d.id);

  if (
    ids.length !== actual.length ||
    new Set(ids).size !== ids.length ||
    ids.some(id => !actual.includes(id))
  ) {
    return res.status(400).json({
      error: 'Class order is outdated. Refresh and try again.'
    });
  }

  for (let start = 0; start < ids.length; start += 400) {
    const batch = db.batch();

    ids.slice(start, start + 400).forEach((id, i) => {
      batch.update(
        db.collection('classes').doc(id),
        {
          order: start + i
        }
      );
    });

    await batch.commit();
  }

  res.json({
    ok: true
  });
});

// ======================================================
// SAVE MANUAL STUDENT ORDER
// ======================================================

app.put('/api/admin/order/students', auth, adminOnly, async (req, res) => {
  const classId = clean(req.body?.classId, 128);

  const ids = Array.isArray(req.body?.ids)
    ? req.body.ids.map(x => clean(x, 128))
    : [];

  if (!classId) {
    return res.status(400).json({
      error: 'Choose a class.'
    });
  }

  const snap = await db.collection('students')
    .where('classId', '==', classId)
    .get();

  const actual = snap.docs.map(d => d.id);

  if (
    ids.length !== actual.length ||
    new Set(ids).size !== ids.length ||
    ids.some(id => !actual.includes(id))
  ) {
    return res.status(400).json({
      error: 'Student order is outdated. Refresh and try again.'
    });
  }

  for (let start = 0; start < ids.length; start += 400) {
    const batch = db.batch();

    ids.slice(start, start + 400).forEach((id, i) => {
      batch.update(
        db.collection('students').doc(id),
        {
          order: start + i
        }
      );
    });

    await batch.commit();
  }

  res.json({
    ok: true
  });
});

// ======================================================
// UPLOAD STUDENT PHOTO
// ======================================================

app.put('/api/admin/students/:id/photo', auth, adminOnly, async (req, res) => {
  const id = clean(req.params.id, 128);
  const photoData = req.body?.photoData;

  if (
    typeof photoData !== 'string' ||
    !/^data:image\/jpeg;base64,[A-Za-z0-9+/=]+$/.test(photoData) ||
    photoData.length > 190000
  ) {
    return res.status(400).json({
      error: 'Choose a smaller JPG photo (maximum about 140 KB).'
    });
  }

  const ref = db.collection('students').doc(id);
  const snap = await ref.get();

  if (!snap.exists) {
    return res.status(404).json({
      error: 'Student not found.'
    });
  }

  await ref.update({
    photoData,
    photoUpdatedAt: new Date().toISOString()
  });

  res.json({
    ok: true
  });
});

// ======================================================
// DELETE STUDENT PHOTO
// ======================================================

app.delete('/api/admin/students/:id/photo', auth, adminOnly, async (req, res) => {
  const ref = db.collection('students')
    .doc(clean(req.params.id, 128));

  const snap = await ref.get();

  if (!snap.exists) {
    return res.status(404).json({
      error: 'Student not found.'
    });
  }

  await ref.update({
    photoData: FieldValue.delete(),
    photoUpdatedAt: new Date().toISOString()
  });

  res.json({
    ok: true
  });
});

// ======================================================
// GET ALL-CLASS ATTENDANCE FOR ONE DATE
// ======================================================

app.get('/api/attendance/all', auth, async (req, res) => {
  const date = clean(req.query.date, 10);

  if (!validDate(date)) {
    return res.status(400).json({
      error: 'Choose a date within the latest 30 days.'
    });
  }

  const snap = await db.collection('attendance')
    .where('date', '==', date)
    .get();

  res.json({
    records: snap.docs.map(d => ({
      id: d.id,
      ...d.data()
    }))
  });
});

// ======================================================
// GET ATTENDANCE FOR ONE CLASS AND DATE
// ======================================================

app.get('/api/attendance', auth, async (req, res) => {
  const classId = clean(req.query.classId, 128);
  const date = clean(req.query.date, 10);

  if (!classId || !validDate(date)) {
    return res.status(400).json({
      error: 'A class and date within the latest 30 days are required.'
    });
  }

  const s = await db.collection('attendance')
    .where('classId', '==', classId)
    .where('date', '==', date)
    .get();

  res.json({
    records: s.docs.map(d => ({
      id: d.id,
      ...d.data()
    }))
  });
});

// ======================================================
// MARK ATTENDANCE
// ======================================================

app.post('/api/attendance', auth, async (req, res) => {
  const classId = clean(req.body?.classId, 128);
  const studentId = clean(req.body?.studentId, 128);
  const date = clean(req.body?.date, 10);
  const status = req.body?.status;

  if (
    !classId ||
    !studentId ||
    !validDate(date) ||
    !['Present', 'Absent'].includes(status)
  ) {
    return res.status(400).json({
      error: 'Invalid attendance details.'
    });
  }

  const student = await db.collection('students')
    .doc(studentId)
    .get();

  if (
    !student.exists ||
    student.data().classId !== classId
  ) {
    return res.status(404).json({
      error: 'Student not found in this class.'
    });
  }

  const id = `${classId}_${date}_${studentId}`;

  await db.collection('attendance')
    .doc(id)
    .set({
      classId,
      studentId,
      studentName: student.data().name,
      date,
      status,
      updatedAt: new Date().toISOString(),
      updatedBy: req.session.name
    }, {
      merge: true
    });

  res.json({
    ok: true,
    id
  });
});

// ======================================================
// UNDO ATTENDANCE
// ======================================================

app.delete('/api/attendance/:id', auth, async (req, res) => {
  const id = clean(req.params.id, 300);
  const ref = db.collection('attendance').doc(id);
  const snap = await ref.get();

  if (!snap.exists) {
    return res.json({
      ok: true
    });
  }

  if (
    snap.data().updatedBy !== req.session.name &&
    req.session.role !== 'admin'
  ) {
    return res.status(403).json({
      error: 'You can only undo your own latest mark.'
    });
  }

  await ref.delete();

  res.json({
    ok: true
  });
});

// ======================================================
// CREATE CLASS
// ======================================================

app.post('/api/admin/classes', auth, adminOnly, async (req, res) => {
  const name = clean(req.body?.name, 60);

  if (!name) {
    return res.status(400).json({
      error: 'Class name required.'
    });
  }

  const all = await db.collection('classes').get();

  const allOrdered = all.docs.every(d =>
    Number.isFinite(Number(d.data().order)) &&
    d.data().order !== undefined
  );

  const order = allOrdered
    ? Math.max(-1, ...all.docs.map(d => Number(d.data().order))) + 1
    : null;

  const data = {
    name,
    studentCount: 0,
    createdAt: new Date().toISOString()
  };

  if (order !== null) {
    data.order = order;
  }

  const ref = await db.collection('classes').add(data);

  res.status(201).json({
    id: ref.id,
    name,
    order
  });
});

// ======================================================
// RENAME CLASS
// ======================================================

app.patch('/api/admin/classes/:id', auth, adminOnly, async (req, res) => {
  const id = clean(req.params.id, 128);
  const name = clean(req.body?.name, 60);

  if (!name) {
    return res.status(400).json({
      error: 'Class name is required.'
    });
  }

  const ref = db.collection('classes').doc(id);
  const snap = await ref.get();

  if (!snap.exists) {
    return res.status(404).json({
      error: 'Class not found.'
    });
  }

  await ref.update({
    name,
    updatedAt: new Date().toISOString()
  });

  // Historical attendance is intentionally preserved.
  // The current class name is available from the classes collection.

  res.json({
    ok: true,
    id,
    name,
    preservedAttendance: true
  });
});

// ======================================================
// DELETE CLASS
// ======================================================

app.delete('/api/admin/classes/:id', auth, adminOnly, async (req, res) => {
  const id = clean(req.params.id, 128);

  const classRef = db.collection('classes').doc(id);
  const classSnap = await classRef.get();

  if (!classSnap.exists) {
    return res.status(404).json({
      error: 'Class not found.'
    });
  }

  const students = await db.collection('students')
    .where('classId', '==', id)
    .get();

  const attendance = await db.collection('attendance')
    .where('classId', '==', id)
    .get();

  const className = classSnap.data().name || 'Deleted class';

  const refs = [
    ...students.docs.map(d => d.ref),
    classRef
  ];

  for (let start = 0; start < refs.length; start += 400) {
    const batch = db.batch();

    refs.slice(start, start + 400).forEach(ref => {
      batch.delete(ref);
    });

    await batch.commit();
  }

  for (let start = 0; start < attendance.docs.length; start += 400) {
    const batch = db.batch();

    attendance.docs.slice(start, start + 400).forEach(doc => {
      batch.set(doc.ref, {
        className,
        archivedClass: true
      }, {
        merge: true
      });
    });

    await batch.commit();
  }

  res.json({
    ok: true,
    deletedStudents: students.size,
    preservedAttendance: true
  });
});

// ======================================================
// ADD STUDENT
// ======================================================

app.post('/api/admin/students', auth, adminOnly, async (req, res) => {
  const name = clean(req.body?.name, 80);
  const classId = clean(req.body?.classId, 128);

  if (!name || !classId) {
    return res.status(400).json({
      error: 'Student name and class are required.'
    });
  }

  const c = db.collection('classes').doc(classId);
  const snap = await c.get();

  if (!snap.exists) {
    return res.status(404).json({
      error: 'Class not found.'
    });
  }

  const existing = await db.collection('students')
    .where('classId', '==', classId)
    .get();

  const allOrdered = existing.docs.every(d =>
    Number.isFinite(Number(d.data().order)) &&
    d.data().order !== undefined
  );

  const order = allOrdered
    ? Math.max(-1, ...existing.docs.map(d => Number(d.data().order))) + 1
    : null;

  const ref = db.collection('students').doc();

  const studentData = {
    name,
    classId,
    createdAt: new Date().toISOString()
  };

  if (order !== null) {
    studentData.order = order;
  }

  const batch = db.batch();

  batch.set(ref, studentData);

  batch.update(c, {
    studentCount:
      (Number(snap.data().studentCount) || 0) + 1
  });

  await batch.commit();

  res.status(201).json({
    id: ref.id,
    name,
    classId,
    order
  });
});

// ======================================================
// RENAME STUDENT
// ======================================================

app.patch('/api/admin/students/:id', auth, adminOnly, async (req, res) => {
  const id = clean(req.params.id, 128);
  const name = clean(req.body?.name, 80);

  if (!name) {
    return res.status(400).json({
      error: 'Student name is required.'
    });
  }

  const ref = db.collection('students').doc(id);
  const snap = await ref.get();

  if (!snap.exists) {
    return res.status(404).json({
      error: 'Student not found.'
    });
  }

  await ref.update({
    name,
    updatedAt: new Date().toISOString()
  });

  // Historical attendance snapshots are preserved.
  // New attendance marks use the updated student name.

  res.json({
    ok: true,
    id,
    name,
    preservedAttendance: true
  });
});

// ======================================================
// SAVE GUARDIAN WHATSAPP NUMBER
// ======================================================

app.put('/api/admin/students/:id/guardian-phone', auth, adminOnly, async (req, res) => {
  const id = clean(req.params.id, 128);

  if (typeof req.body?.guardianPhone !== 'string') {
    return res.status(400).json({
      error: 'Guardian WhatsApp number is required.'
    });
  }

  let phone = req.body.guardianPhone.trim();
  phone = phone.replace(/[\s()-]/g, '');

  if (phone === '') {
    const ref = db.collection('students').doc(id);
    const snap = await ref.get();

    if (!snap.exists) {
      return res.status(404).json({
        error: 'Student not found.'
      });
    }

    await ref.update({
      guardianPhone: '',
      guardianPhoneUpdatedAt: new Date().toISOString()
    });

    return res.json({
      ok: true,
      guardianPhone: ''
    });
  }

  if (!/^\+?[1-9]\d{7,14}$/.test(phone)) {
    return res.status(400).json({
      error: 'Enter a valid WhatsApp number with country code, for example +919876543210.'
    });
  }

  if (!phone.startsWith('+')) {
    phone = '+' + phone;
  }

  const ref = db.collection('students').doc(id);
  const snap = await ref.get();

  if (!snap.exists) {
    return res.status(404).json({
      error: 'Student not found.'
    });
  }

  await ref.update({
    guardianPhone: phone,
    guardianPhoneUpdatedAt: new Date().toISOString()
  });

  res.json({
    ok: true,
    guardianPhone: phone
  });
});

// ======================================================
// DELETE STUDENT
// ======================================================

app.delete('/api/admin/students/:id', auth, adminOnly, async (req, res) => {
  const id = clean(req.params.id, 128);

  const ref = db.collection('students').doc(id);
  const snap = await ref.get();

  if (!snap.exists) {
    return res.status(404).json({
      error: 'Student not found.'
    });
  }

  const data = snap.data();

  const batch = db.batch();

  batch.delete(ref);

  const c = db.collection('classes').doc(data.classId);
  const cs = await c.get();

  if (cs.exists) {
    batch.update(c, {
      studentCount: Math.max(
        0,
        (Number(cs.data().studentCount) || 1) - 1
      )
    });
  }

  await batch.commit();

  res.json({
    ok: true,
    preservedAttendance: true
  });
});

// ======================================================
// ADMIN SUMMARY - OPTIMIZED AGGREGATION COUNTS
// ======================================================

app.get('/api/admin/summary', auth, adminOnly, async (_req, res) => {
  const [classesCount, studentsCount, attendanceCount] =
    await Promise.all([
      db.collection('classes').count().get(),
      db.collection('students').count().get(),
      db.collection('attendance').count().get()
    ]);

  res.json({
    classes: classesCount.data().count,
    students: studentsCount.data().count,
    attendanceRecords: attendanceCount.data().count
  });
});

// ======================================================
// NOT FOUND
// ======================================================

app.use((req, res) => {
  res.status(404).json({
    error: 'API endpoint not found.'
  });
});

// ======================================================
// GLOBAL ERROR HANDLER
// ======================================================

app.use((err, _req, res, _next) => {
  console.error('API error:', {
    message: err.message,
    code: err.code || null
  });

  if (
    err.code === 8 ||
    err.code === 'RESOURCE_EXHAUSTED'
  ) {
    return res.status(503).json({
      error: 'Firebase Firestore read quota exceeded. Please try again after the quota resets.',
      code: 'FIRESTORE_QUOTA_EXCEEDED'
    });
  }

  if (err.message === 'Origin not allowed') {
    return res.status(403).json({
      error: 'This website origin is not allowed.'
    });
  }

  res.status(500).json({
    error: 'Server error. Please try again.'
  });
});

// ======================================================
// START SERVER
// ======================================================

const port = Number(process.env.PORT) || 10000;

app.listen(port, '0.0.0.0', () => {
  console.log(
    `CCC Students Attendance secure API listening on ${port}`
  );
});
