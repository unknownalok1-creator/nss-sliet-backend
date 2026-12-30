const mongoose = require('mongoose');

const AttendanceSessionSchema = new mongoose.Schema({
  id: { type: String, required: true, unique: true },
  eventId: { type: String, required: true, unique: true },
  eventTitle: { type: String, required: true },
  unitId: { type: String, default: 'unit_01' },
  serviceHours: { type: Number, default: 4 },
  status: {
    type: String,
    enum: ['UPCOMING', 'ACTIVE', 'PAUSED', 'CLOSED'],
    default: 'ACTIVE'
  },
  qrToken: { type: String, default: '' },
  tokenCreatedAt: { type: Number, default: () => Date.now() },
  tokenExpiresAt: { type: Number, default: () => Date.now() + 60000 },
  createdBy: { type: String, default: 'Student Coordinator' },
  createdByNssId: { type: String, default: 'NSS-SC-001' },
  confirmedCount: { type: Number, default: 0 },
  pendingCount: { type: Number, default: 0 },
  approvedCount: { type: Number, default: 0 },
  rejectedCount: { type: Number, default: 0 }
}, { timestamps: true });

module.exports = mongoose.models.AttendanceSession || mongoose.model('AttendanceSession', AttendanceSessionSchema);
