// scripts/poc_inline_handler_xss_4n32.js — Mission 4N.32
// Chứng minh: HTML-escape (esc) KHÔNG bảo vệ giá trị nội suy vào chuỗi JS bên trong thuộc tính on*="..."
// vì trình duyệt giải mã entity của thuộc tính TRƯỚC khi chạy JS. jsArg() (JSON.stringify + esc) thì an toàn.
// Chạy: node scripts/poc_inline_handler_xss_4n32.js
'use strict';

const esc = (s) => (s == null ? '' : String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;')
  .replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;'));
const jsArg = (s) => esc(JSON.stringify(s == null ? '' : String(s)));
// Mô phỏng bước trình duyệt giải mã entity trong giá trị thuộc tính.
const decodeAttr = (a) => a.replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&lt;/g, '<')
  .replace(/&gt;/g, '>').replace(/&amp;/g, '&');

const payloads = [
  "');globalThis.pwned=1;//",
  '");globalThis.pwned=1;//',
  "\\');globalThis.pwned=1;//",
  '</script><img src=x onerror=globalThis.pwned=1>',
  'normal-10.0.0.1',
];

let received = [];
globalThis.copyToClipboard = (v) => received.push(v);
let failures = 0;
for (const p of payloads) {
  globalThis.pwned = 0;
  try { eval(decodeAttr("copyToClipboard('" + esc(p) + "')")); } catch (e) { /* cú pháp hỏng cũng là dấu hiệu phá chuỗi */ }
  const oldPwned = globalThis.pwned;

  globalThis.pwned = 0; received = [];
  eval(decodeAttr('copyToClipboard(' + jsArg(p) + ')'));
  const newPwned = globalThis.pwned;
  const roundTrip = received[0] === p;
  if (newPwned || !roundTrip) failures++;
  console.log(`${JSON.stringify(p).padEnd(54)} OLD(esc) pwned=${oldPwned} | NEW(jsArg) pwned=${newPwned} arg_roundtrip=${roundTrip}`);
}
console.log(failures ? `FAIL: ${failures}` : 'jsArg: no injection, all arguments round-trip exactly');
process.exit(failures ? 1 : 0);
