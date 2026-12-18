// Scans a page through a local proxy and checks the browser's requests went through it, plain HTTP
// and HTTPS (CONNECT) alike, that the proxy's password reached it, and that the report names the
// proxy without the password. Also checks --from maps regions to the right environment variables.
// Run: node test/proxy.mjs   (needs Google Chrome, about a minute)
import { createServer } from 'node:http';
import { proxyFor, scanWebsite } from '../engine.mjs';

let failed = 0;
const expect = (ok, what) => { if (!ok) failed++; console.log(`${ok ? 'ok  ' : 'FAIL'} ${what}`); };

const page = `<!doctype html><html lang="en"><head><title>Proxy test</title></head><body>
<header><nav><a href="/a">A</a> <a href="/b">B</a></nav></header><main><h1>Proxy test</h1>
<a href="/privacy">Privacy policy</a> <img alt="" src="https://pixel.proxytest.test/p.gif"></main></body></html>`;

// The proxy answers every plain-HTTP request itself, so nothing leaves the machine, and refuses HTTPS tunnels after logging them.
const seen = { get: [], connect: [], noAuth: 0 };
const auth = 'Basic ' + Buffer.from('scan:pa55').toString('base64');
const proxy = createServer((req, res) => {
  if (req.headers['proxy-authorization'] !== auth) { seen.noAuth++; res.writeHead(407, { 'proxy-authenticate': 'Basic realm="test"' }); return res.end(); }
  seen.get.push(req.url);
  res.writeHead(200, { 'content-type': 'text/html' });
  res.end(page);
});
proxy.on('connect', (req, socket) => {
  if (req.headers['proxy-authorization'] !== auth) { seen.noAuth++; return socket.end('HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm="test"\r\n\r\n'); }
  seen.connect.push(req.url);
  socket.end('HTTP/1.1 502 Bad Gateway\r\n\r\n');
});
await new Promise((ok) => proxy.listen(0, '127.0.0.1', ok));
const where = `127.0.0.1:${proxy.address().port}`;

try {
  const report = await scanWebsite('http://site.proxytest.test/', ['US'], undefined, { proxy: `http://scan:pa55@${where}`, from: 'UK' });
  expect(seen.get.some((u) => u.startsWith('http://site.proxytest.test/')), `the page was fetched through the proxy (${seen.get.length} plain requests)`);
  expect(seen.connect.includes('pixel.proxytest.test:443'), `the HTTPS image went through a CONNECT tunnel (${seen.connect.join(', ')})`);
  expect(seen.noAuth > 0 && seen.get.length > 0, 'Chrome answered the proxy\'s password challenge');
  expect(report.origin === where && report.from === 'UK', `the report names the proxy and region (${report.origin}, ${report.from})`);
  expect(!JSON.stringify(report).includes('pa55'), 'the report never repeats the proxy password');
  expect(!report.blocked, 'the scan was not reported as blocked');
} finally {
  proxy.close();
}

expect(proxyFor('uk', { LAUNCH_CHECK_PROXY_UK: 'http://uk.example:8080' }) === 'http://uk.example:8080', '--from uk reads LAUNCH_CHECK_PROXY_UK');
expect(proxyFor('CA', { LAUNCH_CHECK_PROXY_CA: 'socks5://ca.example:1080' }) === 'socks5://ca.example:1080', '--from CA reads LAUNCH_CHECK_PROXY_CA');
const throws = (fn) => { try { fn(); return false; } catch { return true; } };
expect(throws(() => proxyFor('EU', {})), '--from EU without LAUNCH_CHECK_PROXY_EU stops with a message');
expect(throws(() => proxyFor('mars', {})), '--from with an unknown region stops with a message');

console.log(failed ? `\n${failed} proxy expectation(s) failed` : '\nAll proxy expectations met');
process.exitCode = failed ? 1 : 0;
