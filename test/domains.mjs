// Which site a cookie or link belongs to decides whether it counts as third-party tracking.
// Run: node test/domains.mjs
import { sameSite, siteOf } from '../domains.mjs';
import { checks } from '../checks.mjs';

let failed = 0;
const expect = (ok, what) => { if (!ok) failed++; console.log(`${ok ? 'ok  ' : 'FAIL'} ${what}`); };

expect(siteOf('www.shop.co.uk') === 'shop.co.uk', 'www.shop.co.uk belongs to shop.co.uk, not co.uk');
expect(!sameSite('.tracker.co.uk', 'www.shop.co.uk'), 'a cookie from tracker.co.uk is third-party on shop.co.uk');
expect(!sameSite('notexample.com', 'www.example.com'), 'notexample.com is not example.com');
expect(sameSite('.example.com', 'www.example.com'), 'a .example.com cookie is first-party on www.example.com');
expect(siteOf('127.0.0.1') === '127.0.0.1', 'an IP address is its own site');

// Through the check itself: a third-party cookie on a .co.uk site must not pass.
const before = checks.find((c) => c.id === 'trackers-before-consent');
const ev = { siteHost: 'www.shop.co.uk', requests: [], cookies: [{ name: 'uid', domain: '.tracker.co.uk' }] };
expect(before.run(ev).status === 'fail', 'trackers-before-consent fails on a .tracker.co.uk cookie set on www.shop.co.uk');
const lookalike = { siteHost: 'www.example.com', requests: [], cookies: [{ name: 'uid', domain: 'notexample.com' }] };
expect(before.run(lookalike).status === 'fail', 'trackers-before-consent fails on a cookie from a look-alike domain');

console.log(failed ? `\n${failed} domain expectation(s) failed` : 'All domain expectations met');
process.exitCode = failed ? 1 : 0;
