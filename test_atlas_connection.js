require('dotenv').config();
const mongoose = require('mongoose');

const MONGODB_URI = process.env.MONGODB_URI;

if (!MONGODB_URI) {
  console.error('❌ MONGODB_URI environment variable is not set. Configure it in backend/.env before running this script.');
  process.exit(1);
}

async function testConnection() {
  console.log('⏳ Connecting to MongoDB Atlas Cloud Database...');
  try {
    await mongoose.connect(MONGODB_URI);
    console.log('✅ SUCCESSFULLY CONNECTED TO MONGODB ATLAS CLOUD!');

    const collection = mongoose.connection.db.collection('users');
    const userCount = await collection.countDocuments();
    console.log(`📊 Total Saved Users in MongoDB Cloud Database: ${userCount}`);

    process.exit(0);
  } catch (err) {
    console.error('❌ MongoDB Atlas Connection Error:', err.message);
    process.exit(1);
  }
}

testConnection();
