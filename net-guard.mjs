// Hosted mode only (HOSTED=1): keeps website scans from reaching private networks (SSRF).
// Every connection the scanner makes, from Chrome or from Node, resolves the host name here,
// refuses private, loopback, link-local and cloud-metadata addresses, and then connects to the exact
// address it checked, so a name that changes its DNS answer between check and use still cannot get in.
//
// Chrome goes through startProxy(): a forward proxy on 127.0.0.1 that Chrome must use for every request,
// redirects, subresources, workers and WebSockets included. Node requests go through guardedFetch().
import { BlockList, connect, isIP } from 'node:net';
import { request as httpRequest, createServer } from 'node:http';
import { request as httpsRequest } from 'node:https';
import { lookup } from 'node:dns/promises';

export const HOSTED = process.env.HOSTED === '1';

const blocked = new BlockList();
for (const [net, bits] of [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16], ['172.16.0.0', 12],
  ['192.0.0.0', 24], ['192.0.2.0', 24], ['192.88.99.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15],
  ['198.51.100.0', 24], ['203.0.113.0', 24], ['224.0.0.0', 4], ['240.0.0.0', 4],
]) blocked.addSubnet(net, bits, 'ipv4');
// No ::ffff:0:0/96 rule: BlockList already checks IPv4-mapped IPv6 against the IPv4 rules, and that rule would match every IPv4 address.
for (const [net, bits] of [
  ['::', 96], ['64:ff9b::', 96], ['64:ff9b:1::', 48], ['100::', 64], ['2001::', 23], ['2001:db8::', 32],
  ['2002::', 16], ['fc00::', 7], ['fe80::', 10], ['fec0::', 10], ['ff00::', 8],
]) blocked.addSubnet(net, bits, 'ipv6');

// For the hosted-mode tests only: exact "ip:port" pairs the guard lets through, so a test page on this
// computer can stand in for a public site. Never set it on a real server.
const ALLOWED = new Set((process.env.UNSAFE_ALLOW_ADDRESSES ?? '').split(',').filter(Boolean));

export const REFUSED = 'Launch Check does not scan private or internal network addresses. Enter the public address of the site.';
const refusedError = (host) => Object.assign(new Error(`${REFUSED} (${host})`), { status: 400, refused: true });

const isBlocked = (ip, port) => !ALLOWED.has(`${ip}:${port}`) && blocked.check(ip, isIP(ip) === 6 ? 'ipv6' : 'ipv4');
const bare = (host) => host.replace(/^\[|\]$/g, '');

// The one address to connect to for host:port, or a refusal when any address the name resolves to is private.
export async function resolvePublic(host, port) {
  const name = bare(host);
  const addresses = isIP(name) ? [name] : (await lookup(name, { all: true, verbatim: true })).map((a) => a.address);
  if (!addresses.length || addresses.some((ip) => isBlocked(ip, port))) throw refusedError(name);
  return addresses[0];
}

const portOf = (url) => Number(url.port) || (url.protocol === 'https:' ? 443 : 80);

// Checks an address someone typed before a scan starts, so the answer comes at once.
export async function checkTarget(href) {
  const url = new URL(href);
  if (!/^https?:$/.test(url.protocol)) throw Object.assign(new Error('Only http and https addresses can be scanned.'), { status: 400 });
  try { await resolvePublic(url.hostname, portOf(url)); } catch (e) {
    if (e.refused) throw e;
    throw Object.assign(new Error(`Could not find ${url.hostname}. Check the address.`), { status: 400 });
  }
}

// net/http "lookup" option: the connection uses the address this returns, never a fresh DNS answer.
const pinnedLookup = (port) => (hostname, options, callback) => {
  resolvePublic(hostname, port).then(
    (ip) => (options?.all ? callback(null, [{ address: ip, family: isIP(ip) }]) : callback(null, ip, isIP(ip))),
    (e) => callback(e),
  );
};

async function connectionTarget(hostname, port) {
  const name = bare(hostname);
  if (isIP(name)) { if (isBlocked(name, port)) throw refusedError(name); return { host: name }; }
  return { host: name, lookup: pinnedLookup(port) };
}

// A fetch() for Node-side requests in hosted mode. Checks the address of every hop, redirects included.
export async function guardedFetch(href, { redirect = 'follow', signal, headers = {} } = {}) {
  let url = new URL(href);
  for (let hop = 0; hop <= 5; hop++) {
    if (!/^https?:$/.test(url.protocol)) throw refusedError(url.protocol);
    const port = portOf(url);
    const target = await connectionTarget(url.hostname, port);
    const res = await new Promise((ok, fail) => {
      const req = (url.protocol === 'https:' ? httpsRequest : httpRequest)({
        ...target, port, path: url.pathname + url.search, method: 'GET', signal,
        servername: isIP(bare(url.hostname)) ? undefined : bare(url.hostname), headers: { host: url.host, ...headers },
      }, ok);
      req.on('error', fail);
      req.end();
    });
    const location = res.headers.location;
    if (redirect === 'follow' && [301, 302, 303, 307, 308].includes(res.statusCode) && location) {
      res.resume();
      url = new URL(location, url);
      continue;
    }
    const chunks = []; let size = 0;
    for await (const c of res) { size += c.length; if (size > 5_000_000) { res.destroy(); break; } chunks.push(c); }
    const outHeaders = new Headers();
    for (const [k, v] of Object.entries(res.headers)) for (const one of [].concat(v)) outHeaders.append(k, one);
    const nullBody = [101, 204, 205, 304].includes(res.statusCode);
    return new Response(nullBody ? null : Buffer.concat(chunks), { status: res.statusCode, headers: outHeaders });
  }
  throw new Error('Too many redirects.');
}

export const netFetch = HOSTED ? guardedFetch : fetch;

// Hop-by-hop headers a proxy must not forward.
const HOP = ['connection', 'proxy-connection', 'proxy-authorization', 'keep-alive', 'te', 'trailer', 'transfer-encoding', 'upgrade'];

// A forward proxy for one scan's Chrome. Refused plain-http requests get a 403 marked with
// x-launch-check-refused; refused https tunnels fail. `refused` lists every host it turned away.
export async function startProxy() {
  const refused = [];
  const server = createServer(async (req, res) => {
    let url;
    try { url = new URL(req.url); } catch { res.writeHead(400).end(); return; }
    if (url.protocol !== 'http:') { res.writeHead(400).end(); return; }
    const port = portOf(url);
    try {
      const target = await connectionTarget(url.hostname, port);
      const headers = Object.fromEntries(Object.entries(req.headers).filter(([k]) => !HOP.includes(k)));
      const upstream = httpRequest({ ...target, port, path: url.pathname + url.search, method: req.method, headers }, (up) => {
        res.writeHead(up.statusCode, Object.fromEntries(Object.entries(up.headers).filter(([k]) => !HOP.includes(k))));
        up.pipe(res);
      });
      upstream.on('error', (e) => {
        if (e.refused) { refused.push(url.hostname); res.writeHead(403, { 'x-launch-check-refused': '1', 'content-type': 'text/plain' }).end(REFUSED); }
        else res.destroy();
      });
      req.pipe(upstream);
    } catch (e) {
      if (e.refused) refused.push(url.hostname);
      res.writeHead(403, { 'x-launch-check-refused': '1', 'content-type': 'text/plain' }).end(REFUSED);
    }
  });
  server.on('connect', async (req, client) => {
    client.on('error', () => {});
    const m = /^(\[[^\]]+\]|[^:]+):(\d+)$/.exec(req.url);
    if (!m) { client.end('HTTP/1.1 400 Bad Request\r\n\r\n'); return; }
    const port = Number(m[2]);
    try {
      const target = await connectionTarget(m[1], port);
      const upstream = connect({ ...target, port });
      upstream.on('connect', () => { client.write('HTTP/1.1 200 Connection Established\r\n\r\n'); upstream.pipe(client); client.pipe(upstream); });
      upstream.on('error', (e) => { if (e.refused) refused.push(bare(m[1])); client.end('HTTP/1.1 403 Forbidden\r\n\r\n'); });
      client.on('close', () => upstream.destroy());
    } catch {
      refused.push(bare(m[1]));
      client.end('HTTP/1.1 403 Forbidden\r\n\r\n');
    }
  });
  await new Promise((ok) => server.listen(0, '127.0.0.1', ok));
  const sockets = new Set();
  server.on('connection', (s) => { sockets.add(s); s.on('close', () => sockets.delete(s)); });
  return {
    url: `http://127.0.0.1:${server.address().port}`,
    refused,
    close: () => { for (const s of sockets) s.destroy(); return new Promise((ok) => server.close(ok)); },
  };
}

// Chrome launch options that force every request through the proxy. "<-loopback>" removes Chrome's
// built-in exception for localhost; the WebRTC flag stops UDP that would skip the proxy.
export const chromeProxyOptions = (proxy) => ({
  proxy: { server: proxy.url, bypass: '<-loopback>' },
  args: ['--force-webrtc-ip-handling-policy=disable_non_proxied_udp'],
});
