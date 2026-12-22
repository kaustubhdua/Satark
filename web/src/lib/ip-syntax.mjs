// Browser-safe IP address syntax check with the same results as `net.isIP` from Node, so the message and QR checks can run
// in the browser (node:net does not exist there). Equivalence with Node is pinned by tests/ip-syntax.test.mjs.
const v4Seg = '(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9][0-9]|[0-9])';
const v4Str = `(?:${v4Seg}\\.){3}${v4Seg}`;
const IPv4Reg = new RegExp(`^${v4Str}$`);
const v6Seg = '(?:[0-9a-fA-F]{1,4})';
const IPv6Reg = new RegExp('^(?:'
  + `(?:${v6Seg}:){7}(?:${v6Seg}|:)|`
  + `(?:${v6Seg}:){6}(?:${v4Str}|:${v6Seg}|:)|`
  + `(?:${v6Seg}:){5}(?::${v4Str}|(?::${v6Seg}){1,2}|:)|`
  + `(?:${v6Seg}:){4}(?:(?::${v6Seg}){0,1}:${v4Str}|(?::${v6Seg}){1,3}|:)|`
  + `(?:${v6Seg}:){3}(?:(?::${v6Seg}){0,2}:${v4Str}|(?::${v6Seg}){1,4}|:)|`
  + `(?:${v6Seg}:){2}(?:(?::${v6Seg}){0,3}:${v4Str}|(?::${v6Seg}){1,5}|:)|`
  + `(?:${v6Seg}:){1}(?:(?::${v6Seg}){0,4}:${v4Str}|(?::${v6Seg}){1,6}|:)|`
  + `(?::(?:(?::${v6Seg}){0,5}:${v4Str}|(?::${v6Seg}){1,7}|:))`
  + ')(?:%[0-9a-zA-Z-.:]{1,})?$');

/** 4 for IPv4, 6 for IPv6, 0 for anything else (the same contract as `net.isIP`). */
export function isIP(value) {
  const text = String(value);
  if (IPv4Reg.test(text)) return 4;
  if (IPv6Reg.test(text)) return 6;
  return 0;
}
