const mongoose = require('mongoose');

const AnnouncementSchema = new mongoose.Schema({
  id: { type: String, required: true, unique: true },
  title: { type: String, required: true },
  // Android client fields
  message: { type: String, default: '' },
  publishedBy: { type: String, default: 'NSS Leadership' },
  publishDate: { type: String, default: () => new Date().toISOString().split('T')[0] },
  expiryDate: { type: String, default: '' },
  isImportant: { type: Boolean, default: false },
  // Legacy backend fields (kept in sync for backwards compatibility)
  content: { type: String, default: '' },
  authorName: { type: String, default: 'NSS Leadership' },
  authorRole: { type: String, default: 'Coordinator' },
  targetAudience: { type: String, default: 'All Units' },
  date: { type: String, default: () => new Date().toISOString().split('T')[0] },
  unitId: { type: String, default: 'all' },
  priority: { type: String, default: 'NORMAL' }
}, { timestamps: true });

module.exports = mongoose.models.Announcement || mongoose.model('Announcement', AnnouncementSchema);
