const crypto = require('crypto');
const mongoose = require('mongoose');
require('dotenv').config();

const User = require('./models/User');
const Event = require('./models/Event');
const AuditLog = require('./models/AuditLog');

const MONGODB_URI = process.env.MONGODB_URI;
const INITIAL_ADMIN_PASSWORD = process.env.INITIAL_ADMIN_PASSWORD;

if (!MONGODB_URI) {
  console.error('❌ MONGODB_URI environment variable is not set.');
  process.exit(1);
}

if (!INITIAL_ADMIN_PASSWORD || INITIAL_ADMIN_PASSWORD.length < 8) {
  console.error('❌ INITIAL_ADMIN_PASSWORD must be set (minimum 8 characters) in backend/.env before seeding.');
  process.exit(1);
}

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return { passwordHash: hash, passwordSalt: salt };
}

async function seedDatabase() {
  try {
    await mongoose.connect(MONGODB_URI);
    console.log('Connected to MongoDB for seeding leadership accounts...');

    await User.deleteMany({});
    await Event.deleteMany({});
    await AuditLog.deleteMany({});

    const permanentUsers = [
      {
        id: 'perm_sa_001',
        name: 'Alok Kumar',
        email: 'alok.kumar@nssindia.gov.in',
        phone: '+91 98765 00001',
        role: 'SUPER_ADMIN',
        nssId: 'NSS-SA-001',
        ...hashPassword(INITIAL_ADMIN_PASSWORD),
        unitId: 'all',
        unitName: 'Directorate Level',
        groupId: 'all',
        groupName: 'All Units & Colleges',
        department: 'State NSS Directorate',
        course: 'National Directorate',
        year: 'Campus Director',
        attendancePercentage: 100.0,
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
        ...hashPassword(INITIAL_ADMIN_PASSWORD),
        unitId: 'all',
        unitName: 'College Campus',
        groupId: 'all',
        groupName: 'All Groups',
        department: 'Dean of Student Affairs',
        course: 'Campus Leadership',
        year: 'Principal Admin',
        attendancePercentage: 100.0,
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
        ...hashPassword(INITIAL_ADMIN_PASSWORD),
        unitId: 'all',
        unitName: 'All Units (College Wide)',
        groupId: 'all',
        groupName: 'All Groups',
        department: 'NSS Faculty Advisor',
        course: 'Programme Officer',
        year: 'Faculty Head',
        attendancePercentage: 100.0,
        totalServiceHours: 0,
        eventsAttended: 0,
        certificatesCount: 0
      }
    ];

    await User.insertMany(permanentUsers);

    const initLog = new AuditLog({
      id: 'log_01',
      performedBy: 'Alok Kumar',
      role: 'Faculty Coordinator',
      action: 'MONGODB_LEADERSHIP_INITIALIZED',
      target: 'Permanent Leadership Accounts Stored in Database',
      previousValue: 'None',
      newValue: 'Faculty Coordinator, College Admin, PO Saved (hashed credentials)',
      timestamp: new Date().toISOString()
    });
    await initLog.save();

    console.log('✅ Permanent leadership accounts saved with hashed passwords.');
    process.exit(0);
  } catch (err) {
    console.error('❌ Seeding Error:', err.message);
    process.exit(1);
  }
}

seedDatabase();
