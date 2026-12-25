const mongoose = require('mongoose');

const PositionAssignmentSchema = new mongoose.Schema({
  id: { type: String, required: true, unique: true },
  userId: { type: String, required: true },
  userName: { type: String, required: true },
  nssId: { type: String, required: true },
  positionType: { type: String, required: true },
  organizationType: { type: String, enum: ['BRANCH', 'DOMAIN'], default: 'DOMAIN' },
  organizationId: { type: String, required: true },
  organizationName: { type: String, required: true },
  academicYear: { type: String, default: '2026-27' },
  startDate: { type: String, default: '' },
  endDate: { type: String, default: null },
  status: {
    type: String,
    enum: ['ACTIVE', 'RELEASED', 'REPLACED', 'EXPIRED'],
    default: 'ACTIVE'
  },
  assignedBy: { type: String, default: 'Student Coordinator' }
}, { timestamps: true });

module.exports = mongoose.models.PositionAssignment || mongoose.model('PositionAssignment', PositionAssignmentSchema);
