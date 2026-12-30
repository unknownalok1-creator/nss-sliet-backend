async function testAllEndpoints() {
  const baseUrl = 'https://nss-sliet-api.onrender.com/api';
  const endpoints = ['users', 'events', 'attendance', 'announcements', 'certificates', 'chats/messages', 'audit-logs'];

  console.log('🚀 TESTING ALL LIVE RENDER REST ENDPOINTS:\n');

  for (const ep of endpoints) {
    try {
      const res = await fetch(`${baseUrl}/${ep}`);
      if (res.ok) {
        const data = await res.json();
        console.log(`✅ GET /api/${ep} -> 200 OK | Records: ${data.length}`);
      } else {
        console.error(`❌ GET /api/${ep} -> Status ${res.status}`);
      }
    } catch (err) {
      console.error(`❌ GET /api/${ep} -> Exception: ${err.message}`);
    }
  }
}

testAllEndpoints();
