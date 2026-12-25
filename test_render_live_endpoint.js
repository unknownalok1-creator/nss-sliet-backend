async function testRenderLive() {
  console.log('⏳ Fetching detailed response from https://nss-sliet-api.onrender.com/api/users ...');
  try {
    const res = await fetch('https://nss-sliet-api.onrender.com/api/users');
    const text = await res.text();
    console.log(`HTTP STATUS: ${res.status}`);
    console.log(`RESPONSE BODY:\n${text}`);
  } catch (err) {
    console.error('Fetch Error:', err.message);
  }
}

testRenderLive();
