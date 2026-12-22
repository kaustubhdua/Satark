// Static analysis for the live link survey. No network and no script execution: it reads
// the HTML text a survey fetched (or a test fixture) and reports what the page asks for,
// where it sends it, and whom it pretends to be. The verdict never claims a link is safe.
import { PAGE_BRANDS as BRANDS, isPageBrandDomain as isBrandDomain, registrableDomain } from './link-identity.mjs';
import { inspectUrl } from './url-inspection.mjs';
import { scoreHost, scoreUrl, VERY_HIGH_WHOLE_LINK } from './learned-models.mjs';
import { displayUrl } from './link-survey-guard.mjs';

const MAX_HTML_CHARS = 2 * 1024 * 1024;
const MAX_TAGS = 50_000;
const MAX_SCRIPTS = 400;

// Multi-word names pages use for brands in BRANDS.
const BRAND_ALIASES = [
  ['state bank of india', 'sbi'], ['onlinesbi', 'sbi'], ['yono', 'sbi'], ['hdfc bank', 'hdfc'], ['icici bank', 'icici'],
  ['axis bank', 'axisbank'], ['kotak mahindra', 'kotak'], ['punjab national bank', 'pnb'], ['income tax', 'incometax'],
  ['india post', 'indiapost'], ['amazon pay', 'amazonpay'], ['phonepe', 'phonepe'], ['paytm', 'paytm'],
  ['wells fargo', 'wellsfargo'], ['bank of america', 'bankofamerica'], ['capital one', 'capitalone'], ['citi bank', 'citibank'],
  ['jpmorgan chase', 'chase'], ['chase bank', 'chase'], ['chase online', 'chase'], ['united parcel service', 'ups'], ['zoom video', 'zoom'],
  ['steam community', 'steam'], ['steam guard', 'steam'], ['we transfer', 'wetransfer'], ['microsoft sharepoint', 'sharepoint'],
  ['microsoft onedrive', 'onedrive'], ['yahoo mail', 'yahoo'], ['google mail', 'gmail'],
];

// Names that are also everyday English words. A page that says "chase" or "zoom" three times is not claiming to be
// that company, so these count only through the multi-word names above (or a logo, favicon or hotlinked asset).
const AMBIGUOUS_NAMES = new Set(['ups', 'zoom', 'steam', 'chase', 'adobe']);

const URGENCY = [
  /verify your (?:account|identity|details)/i, /confirm your (?:account|identity|details)/i,
  /account (?:has been |will be |is )?(?:suspended|blocked|locked|disabled|deactivated|closed)/i,
  /(?:update|complete) (?:your )?(?:kyc|pan|aadhaa?r)/i, /\bkyc\b.{0,40}\b(?:expired|pending|update|blocked)/i,
  /unusual (?:activity|sign[- ]?in)/i, /within (?:24|48|12) ?(?:hours|hrs)/i, /immediately|urgent(?:ly)?/i,
  /(?:reward|redeem) (?:points|now)/i, /claim (?:your )?(?:refund|reward|prize|cashback)/i,
  /electricity (?:bill|connection).{0,40}(?:disconnect|cut)/i, /(?:parcel|package|shipment).{0,40}(?:held|on hold|undeliver)/i,
  /last (?:warning|chance|reminder)/i,
];

const KIT_MARKERS = [
  [/api\.telegram\.org\/bot/i, 'sends data to a Telegram bot'],
  [/discord(?:app)?\.com\/api\/webhooks/i, 'sends data to a Discord webhook'],
  [/\b16shop\b|\bz118\b|\bkr3pt[o0]\b|scam ?page|\bex-robotos\b/i, 'names a known phishing kit'],
  [/anti[-_ ]?bot(?:s)?\.php|blocker\.php|\bnetcraft\b.{0,60}\b(?:block|deny)/i, 'includes phishing-kit bot blocking'],
];

const ANTI_INSPECTION = [
  /oncontextmenu\s*=\s*["']?\s*return\s+false/i, /keyCode\s*={2,3}\s*123\b/, /\bdebugger\b.{0,40}setInterval|setInterval.{0,80}\bdebugger\b/,
  /devtools-?detect|disable-?devtool/i,
];

const IGNORED_HIDDEN_FRAME_HOSTS = new Set(['googletagmanager.com', 'doubleclick.net', 'google.com', 'youtube.com', 'facebook.com']);

const severityRank = { high: 3, medium: 2, low: 1, info: 0 };

function decodeEntities(text) {
  return text
    .replace(/&#x([0-9a-f]{1,6});/gi, (_, hex) => safeChar(parseInt(hex, 16)))
    .replace(/&#(\d{1,7});/g, (_, dec) => safeChar(Number(dec)))
    .replace(/&nbsp;/gi, ' ').replace(/&quot;/gi, '"').replace(/&apos;|&#39;/gi, "'")
    .replace(/&lt;/gi, '<').replace(/&gt;/gi, '>').replace(/&amp;/gi, '&');
}

function safeChar(code) {
  try { return code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : ' '; } catch { return ' '; }
}

function parseAttributes(text) {
  const attrs = {};
  const re = /([^\s"'=<>\/]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;
  let match;
  let count = 0;
  while ((match = re.exec(text)) && count < 60) {
    count += 1;
    const name = match[1].toLowerCase();
    if (!(name in attrs)) attrs[name] = decodeEntities(match[2] ?? match[3] ?? match[4] ?? '');
  }
  return attrs;
}

/**
 * Replace every `open ... close` block with replacer(openMatch, body). With `isRegex` the opener and closer are
 * global regexes, otherwise plain strings. The closer is searched once, forward, from the end of the opener; when
 * there is none, no later opener can have one either, so the remainder is left untouched. Linear in the input.
 */
function mapBlocks(source, open, close, isRegex, replacer) {
  let out = '';
  let last = 0;
  if (isRegex) {
    open.lastIndex = 0;
    let match;
    while ((match = open.exec(source))) {
      close.lastIndex = open.lastIndex;
      const end = close.exec(source);
      if (!end) break;
      out += source.slice(last, match.index) + replacer(match, source.slice(open.lastIndex, end.index));
      last = close.lastIndex;
      open.lastIndex = last;
    }
    return out + source.slice(last);
  }
  let from = 0;
  for (;;) {
    const start = source.indexOf(open, from);
    if (start < 0) break;
    const end = source.indexOf(close, start + open.length);
    if (end < 0) break;
    out += source.slice(last, start) + replacer(null, source.slice(start + open.length, end));
    last = from = end + close.length;
  }
  return out + source.slice(last);
}

function resolveUrl(value, base) {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  if (!trimmed) return null;
  try { return new URL(trimmed, base); } catch { return null; }
}

function hostOf(url) {
  return url ? url.hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '') : '';
}

function siteOf(host) {
  return host ? registrableDomain(host) : '';
}

/** Which brand (from BRANDS) is this registrable domain officially part of, if any. */
function officialBrandOf(site) {
  for (const brand of Object.keys(BRANDS)) if (isBrandDomain(site, brand)) return brand;
  return null;
}

function classifyField(attrs) {
  const type = (attrs.type || 'text').toLowerCase();
  if (['hidden', 'submit', 'button', 'image', 'reset', 'checkbox', 'radio', 'file', 'color', 'range'].includes(type)) return null;
  const label = [attrs.name, attrs.id, attrs.autocomplete, attrs.placeholder, attrs['aria-label']].filter(Boolean).join(' ').toLowerCase();
  if (type === 'password') return /\b(?:m-?pin|upi ?pin|atm ?pin)\b|mpin|upipin/.test(label) ? 'pin' : 'password';
  if (/cc-number|card.?(?:no|num)|cardnumber|debit ?card|credit ?card|\bccn\b/.test(label)) return 'card';
  if (/\bcvv\b|\bcvc\b|cvv2|cc-csc|security ?code/.test(label)) return 'card';
  if (/cc-exp|expiry|exp(?:iry)?.?(?:date|month|year)/.test(label)) return 'card';
  if (/\botp\b|one-time-code|one.?time|verification ?code|\bsms ?code/.test(label)) return 'otp';
  if (/m-?pin|upi ?pin|atm ?pin|\bpin\b/.test(label)) return 'pin';
  if (/aadhaa?r|\bpan\b|pan ?(?:no|number|card)/.test(label)) return 'identity';
  if (/net ?banking|user ?id|login ?id|customer ?id/.test(label)) return 'login';
  return null;
}

const SENSITIVE_LABELS = { password: 'password', pin: 'PIN or MPIN', card: 'card number, CVV or expiry', otp: 'one-time code (OTP)', identity: 'Aadhaar or PAN', login: 'bank login ID' };

function brandsInText(text) {
  const lower = ' ' + text.toLowerCase().replace(/[^a-z0-9]+/g, ' ') + ' ';
  const found = new Map();
  for (const brand of Object.keys(BRANDS)) {
    if (AMBIGUOUS_NAMES.has(brand)) continue;
    const needle = ' ' + brand + ' ';
    let index = lower.indexOf(needle);
    let count = 0;
    while (index >= 0 && count < 50) { count += 1; index = lower.indexOf(needle, index + 1); }
    if (count) found.set(brand, count);
  }
  for (const [alias, brand] of BRAND_ALIASES) {
    if (lower.includes(' ' + alias + ' ')) found.set(brand, (found.get(brand) || 0) + 1);
  }
  return found;
}

/**
 * Pull the facts out of one HTML document.
 * @param {string} html
 * @param {string} pageUrl final URL the HTML was served from
 */
export function extractPageFacts(html, pageUrl) {
  const source = String(html || '').slice(0, MAX_HTML_CHARS);
  const base = resolveUrl(pageUrl, undefined);
  const scripts = [];
  const comments = [];
  // Block removal uses a bounded opener plus ONE forward search for the closer. A lazy `[\s\S]*?` behind every
  // opener is quadratic on a page that opens thousands of <script>, <style> or <!-- and never closes them, and
  // this text is attacker-controlled and analysed inside the server process.
  let text = mapBlocks(source, '<!--', '-->', false, (_, body) => { if (comments.length < 200) comments.push(body.slice(0, 2000)); return ' '; });
  text = mapBlocks(text, /<script\b([^<>]{0,4000})>/gi, /<\/script\s*>/gi, true, (match, body) => {
    if (scripts.length < MAX_SCRIPTS) scripts.push({ attrs: parseAttributes(match[1]), body: body.slice(0, 400_000) });
    return '<script' + match[1] + '></script>';
  });
  text = mapBlocks(text, /<style\b[^<>]{0,4000}>/gi, /<\/style\s*>/gi, true, () => ' ');

  const titleMatch = /<title\b[^<>]{0,400}>([^<]{0,2000})<\/title/i.exec(text);
  const title = titleMatch ? decodeEntities(titleMatch[1]).replace(/\s+/g, ' ').trim().slice(0, 160) : '';

  const forms = [];
  const looseFields = [];
  const iframes = [];
  const links = [];
  const assets = [];
  const icons = [];
  const metaRefresh = [];
  const dataDocuments = [];
  let baseHref = base;
  let currentForm = null;
  let tags = 0;
  const tagRe = /<(\/?)([a-zA-Z][a-zA-Z0-9:-]{0,30})([^<>]{0,8000})>/g;
  let match;
  while ((match = tagRe.exec(text)) && tags < MAX_TAGS) {
    tags += 1;
    const closing = match[1] === '/';
    const name = match[2].toLowerCase();
    if (closing) {
      if (name === 'form') currentForm = null;
      continue;
    }
    const attrs = parseAttributes(match[3]);
    if (name === 'base' && attrs.href) baseHref = resolveUrl(attrs.href, base) || baseHref;
    else if (name === 'form') {
      const actionRaw = attrs.action || '';
      currentForm = { actionRaw, action: actionRaw ? resolveUrl(actionRaw, baseHref) : base, method: (attrs.method || 'get').toLowerCase(), fields: new Set() };
      forms.push(currentForm);
    } else if (name === 'input' || name === 'select' || name === 'textarea') {
      const kind = classifyField(attrs);
      if (kind) { if (currentForm) currentForm.fields.add(kind); else looseFields.push(kind); }
    } else if (name === 'iframe' || name === 'frame' || name === 'object' || name === 'embed') {
      const src = attrs.src || attrs.data || '';
      const style = (attrs.style || '').toLowerCase().replace(/\s+/g, '');
      const hidden = 'hidden' in attrs || /display:none|visibility:hidden|opacity:0(?:[;.]|$)/.test(style)
        || ['0', '1', '0px', '1px'].includes(String(attrs.width || '').trim()) || ['0', '1', '0px', '1px'].includes(String(attrs.height || '').trim())
        || /(?:^|;)(?:width|height):[01](?:px)?(?:;|$)/.test(style);
      if (/^\s*data:(?:text\/html|application\/)/i.test(src)) dataDocuments.push(name);
      iframes.push({ url: resolveUrl(src, baseHref), hidden });
    } else if (name === 'a' || name === 'area') {
      if (/^\s*data:(?:text\/html|application\/)/i.test(attrs.href || '')) dataDocuments.push(name);
      const url = resolveUrl(attrs.href, baseHref);
      if (url && (url.protocol === 'http:' || url.protocol === 'https:')) links.push(url);
    } else if (name === 'img' || name === 'link' || name === 'source') {
      const ref = name === 'link' ? attrs.href : attrs.src;
      const url = resolveUrl(ref, baseHref);
      const rel = (attrs.rel || '').toLowerCase();
      const alt = (attrs.alt || '').toLowerCase();
      if (url && (url.protocol === 'http:' || url.protocol === 'https:')) {
        if (name === 'link' && /\bicon\b|apple-touch-icon/.test(rel)) icons.push(url);
        else if (name !== 'link' || /stylesheet|preload/.test(rel)) assets.push({ url, alt });
      } else if (name === 'img' && alt) {
        assets.push({ url: null, alt });
      }
    } else if (name === 'meta' && (attrs['http-equiv'] || '').toLowerCase() === 'refresh') {
      const target = /url\s*=\s*['"]?([^'";]+)/i.exec(attrs.content || '');
      if (target) metaRefresh.push(resolveUrl(target[1], baseHref));
    }
  }

  const visible = decodeEntities(text.replace(/<[^<>]{0,8000}>/g, ' ')).replace(/\s+/g, ' ').trim().slice(0, 200_000);

  const scriptHosts = new Set();
  const scriptRedirects = [];
  let evalCount = 0; let atobCount = 0; let fromCharCode = 0; let unescapeCount = 0; let docWrite = 0; let longBlobs = 0; let hexEscapes = 0;
  let scriptText = '';
  for (const script of scripts) {
    const src = resolveUrl(script.attrs.src, baseHref);
    if (src && (src.protocol === 'http:' || src.protocol === 'https:')) scriptHosts.add(hostOf(src));
    const body = script.body;
    if (!body) continue;
    if (scriptText.length < 600_000) scriptText += '\n' + body.slice(0, 200_000);
    evalCount += (body.match(/\beval\s*\(|new\s+Function\s*\(/g) || []).length;
    atobCount += (body.match(/\batob\s*\(/g) || []).length;
    fromCharCode += (body.match(/fromCharCode/g) || []).length;
    unescapeCount += (body.match(/\bunescape\s*\(|decodeURIComponent\s*\(\s*escape/g) || []).length;
    docWrite += (body.match(/document\.write\s*\(/g) || []).length;
    longBlobs += (body.match(/[A-Za-z0-9+/=]{1200,}/g) || []).length;
    hexEscapes += (body.match(/\\x[0-9a-fA-F]{2}/g) || []).length;
    const redirectRe = /(?:(?:window|document|top|self)\.)?location(?:\.href)?\s*=\s*["']([^"']{1,500})["']|location\.(?:replace|assign)\s*\(\s*["']([^"']{1,500})["']/g;
    let redirect;
    while ((redirect = redirectRe.exec(body)) && scriptRedirects.length < 10) {
      scriptRedirects.push(resolveUrl(redirect[1] ?? redirect[2], baseHref));
    }
    if (/^\s*data:(?:text\/html|application\/)/im.test(body) || /location[^;]{0,40}["']data:text\/html/i.test(body)) dataDocuments.push('script');
  }
  const obfuscationMarkers = [evalCount > 0, atobCount > 2, fromCharCode > 2, unescapeCount > 0, docWrite > 1 && (atobCount || unescapeCount || fromCharCode), longBlobs > 0, hexEscapes > 200]
    .filter(Boolean).length;

  const haystack = source.slice(0, 1_000_000) + '\n' + comments.join('\n');
  const kitMarkers = KIT_MARKERS.filter(([re]) => re.test(haystack)).map(([, label]) => label);
  const antiInspection = ANTI_INSPECTION.some(re => re.test(haystack));
  const urgency = URGENCY.filter(re => re.test(visible) || re.test(title)).length;

  return {
    title, visibleText: visible, forms: forms.map(form => ({ ...form, fields: [...form.fields] })), looseFields: [...new Set(looseFields)],
    iframes, links, assets, icons, scriptHosts: [...scriptHosts].filter(Boolean),
    clientRedirects: [
      ...metaRefresh.filter(Boolean).map(url => ({ kind: 'meta-refresh', url })),
      ...scriptRedirects.filter(Boolean).map(url => ({ kind: 'script', url })),
    ],
    dataDocuments: [...new Set(dataDocuments)],
    obfuscation: { markers: obfuscationMarkers, evalCount, atobCount, fromCharCode, unescapeCount, longBlobs, hexEscapes },
    kitMarkers, antiInspection, urgency, scriptText,
  };
}

/**
 * Turn page facts into findings. `pageUrl` is the final address the HTML came from.
 * @param {string} html
 * @param {string} pageUrl
 */
export function analyzePageHtml(html, pageUrl) {
  const facts = extractPageFacts(html, pageUrl);
  const page = resolveUrl(pageUrl, undefined);
  const pageHost = hostOf(page);
  const pageSite = siteOf(pageHost);
  const pageBrand = officialBrandOf(pageSite);
  const findings = [];
  const add = (code, severity, title, detail) => findings.push({ code, severity, title, detail });

  // What the page asks for.
  const sensitive = new Set([...facts.looseFields, ...facts.forms.flatMap(form => form.fields)]);
  const asksForSecrets = [...sensitive].some(kind => ['password', 'pin', 'card', 'otp'].includes(kind));
  if (sensitive.size) {
    add('SENSITIVE_FIELDS', 'low', 'The page asks for ' + [...sensitive].map(kind => SENSITIVE_LABELS[kind]).join(', '),
      'Genuine sign-in and payment pages ask for these too. It matters most together with the other signs below.');
  }

  // Where it sends what it asks for.
  for (const form of facts.forms) {
    if (!form.fields.length) continue;
    const actionRaw = form.actionRaw.trim().toLowerCase();
    if (actionRaw.startsWith('mailto:')) {
      add('CRED_FORM_MAILTO', 'high', 'The form emails what you type to someone', 'Its answers go to an email address, not to a bank or shop. Real services never collect passwords or card details by email.');
      continue;
    }
    if (actionRaw.startsWith('javascript:') || actionRaw.startsWith('data:')) {
      add('CRED_FORM_SCRIPTED', 'medium', 'The form is sent by hidden script', 'Where the details go is decided by script code, not shown in the page. Phishing kits often do this to hide the collection server.');
      continue;
    }
    const target = form.action;
    if (!target || (target.protocol !== 'http:' && target.protocol !== 'https:')) continue;
    const targetSite = siteOf(hostOf(target));
    if (targetSite && pageSite && targetSite !== pageSite) {
      add('CRED_FORM_CROSS_DOMAIN', 'high', 'Your details would be sent to a different website',
        `The form on ${pageSite} sends what you type to ${targetSite}. Some genuine sign-in services work this way, but it is a classic sign of a copied login page.`);
    }
    const secret = form.fields.some(kind => ['password', 'pin', 'card', 'otp'].includes(kind));
    if (secret && (target.protocol === 'http:' || page?.protocol === 'http:')) {
      add('CRED_FORM_INSECURE', 'high', 'Passwords or card details would travel unencrypted', 'The form uses plain HTTP. No genuine bank, wallet or shop collects these over an unencrypted connection.');
    }
  }

  // Whom it pretends to be.
  const titleBrands = brandsInText(facts.title);
  const textBrands = brandsInText(facts.visibleText.slice(0, 50_000));
  const altBrands = brandsInText(facts.assets.map(asset => asset.alt).join(' '));
  const claimed = new Map();
  const note = (brand, why) => { if (brand !== pageBrand && !isBrandDomain(pageSite, brand)) claimed.set(brand, [...(claimed.get(brand) || []), why]); };
  for (const brand of titleBrands.keys()) note(brand, 'title');
  for (const [brand, count] of textBrands) if (count >= 3) note(brand, 'text');
  for (const brand of altBrands.keys()) note(brand, 'logo');

  const hotlinked = new Map();
  for (const url of [...facts.icons, ...facts.assets.map(asset => asset.url).filter(Boolean)]) {
    const site = siteOf(hostOf(url));
    if (!site || site === pageSite) continue;
    const brand = officialBrandOf(site);
    if (brand && brand !== pageBrand) hotlinked.set(brand, [...(hotlinked.get(brand) || []), facts.icons.includes(url) ? 'icon' : 'asset']);
  }
  for (const [brand, kinds] of hotlinked) note(brand, kinds.includes('icon') ? 'favicon' : 'asset');

  const linkBrands = new Map();
  for (const url of facts.links) {
    const brand = officialBrandOf(siteOf(hostOf(url)));
    if (brand) linkBrands.set(brand, (linkBrands.get(brand) || 0) + 1);
  }
  for (const [brand, count] of linkBrands) {
    if (brand === pageBrand || isBrandDomain(pageSite, brand)) continue;
    if (facts.links.length >= 5 && count / facts.links.length >= 0.5) {
      note(brand, 'links');
      add('LINKS_MOSTLY_TO_BRAND', 'medium', 'Most links lead to ' + brand.toUpperCase() + '’s real website',
        `${count} of ${facts.links.length} links on this page go to ${brand.toUpperCase()}’s own site, but the page itself is on ${pageSite}. Copied phishing pages keep the original links so they look real.`);
    }
  }

  for (const [brand, kinds] of hotlinked) {
    const favicon = kinds.includes('icon');
    add('BRAND_ASSETS_HOTLINKED', favicon && asksForSecrets ? 'high' : 'medium',
      (favicon ? 'Uses ' : 'Loads images or styles from ') + brand.toUpperCase() + (favicon ? '’s own site icon' : '’s real website'),
      `The page on ${pageSite} borrows ${favicon ? 'its tab icon' : 'pictures or styling'} straight from ${brand.toUpperCase()}’s website (${BRANDS[brand].join(', ')}). Imitation pages do this to look official.`);
  }

  const strongClaims = [...claimed];
  if (strongClaims.length) {
    const [brand, why] = strongClaims[0];
    const where = [...new Set(why)].map(reason => ({ title: 'its title', text: 'its wording', logo: 'logo text', favicon: 'the tab icon', asset: 'borrowed images', links: 'its links' }[reason])).join(', ');
    if (asksForSecrets) {
      add('BRAND_CLAIM_WITH_CREDENTIALS', 'high', 'Looks like ' + brand.toUpperCase() + ' and asks for secrets, but is not ' + brand.toUpperCase(),
        `The page presents itself as ${brand.toUpperCase()} (${where}) and asks for a password, PIN, OTP or card details, yet it is on ${pageSite}. ${brand.toUpperCase()} uses ${BRANDS[brand].join(', ')}.`);
    } else if (why.includes('title') || why.includes('logo') || why.includes('favicon')) {
      add('BRAND_CLAIM', 'medium', 'Presents itself as ' + brand.toUpperCase() + ' on another website',
        `The page names ${brand.toUpperCase()} (${where}) but is on ${pageSite}. Resellers, news and help sites do this honestly too; check before typing anything.`);
    } else {
      add('BRAND_MENTION', 'low', 'Talks a lot about ' + brand.toUpperCase(), `The page mentions ${brand.toUpperCase()} several times but is on ${pageSite}.`);
    }
  }

  // How it behaves.
  const hiddenFrames = facts.iframes.filter(frame => frame.hidden && frame.url && (frame.url.protocol === 'http:' || frame.url.protocol === 'https:'))
    .map(frame => siteOf(hostOf(frame.url))).filter(site => site && site !== pageSite && !IGNORED_HIDDEN_FRAME_HOSTS.has(site));
  if (hiddenFrames.length) {
    add('HIDDEN_IFRAME', 'medium', 'Loads another website in a hidden frame', `Invisible frames load ${[...new Set(hiddenFrames)].slice(0, 4).join(', ')}. Hidden frames are used to run things you cannot see.`);
  }
  if (facts.dataDocuments.length) {
    add('DATA_URL_DOCUMENT', 'medium', 'Builds a page out of an embedded data: address', 'The page carries a whole document inside a data: address, a trick used to hide a phishing page from scanners and address bars.');
  }
  if (facts.obfuscation.markers >= 2) {
    add('OBFUSCATED_SCRIPT', facts.obfuscation.markers >= 3 ? 'medium' : 'low', 'Scrambled script code',
      'The page’s scripts decode hidden text before running it (eval, atob, fromCharCode or long encoded blobs). Some sites do this to protect code, phishing kits do it to hide from scanners. SATARK did not run it.');
  }
  if (facts.kitMarkers.length) {
    add('PHISHING_KIT_MARKERS', 'high', 'Contains traces of a phishing kit', 'The page ' + [...new Set(facts.kitMarkers)].join('; ') + '. These come from ready-made phishing kits.');
  }
  if (facts.antiInspection) {
    add('ANTI_INSPECTION', 'medium', 'Tries to stop people inspecting it', 'The page blocks right-click or the developer tools key. Phishing pages do this to slow down people checking them.');
  }
  if (facts.urgency >= 2) {
    add('URGENCY_WORDING', asksForSecrets ? 'medium' : 'low', 'Pressure wording', 'The page uses phrases like “verify your account”, “account blocked” or “within 24 hours”. Scams rush people so they do not stop to check.');
  }
  for (const redirect of facts.clientRedirects.slice(0, 3)) {
    const site = siteOf(hostOf(redirect.url));
    const other = site && site !== pageSite;
    add(redirect.kind === 'script' ? 'SCRIPT_REDIRECT' : 'META_REFRESH', other ? 'medium' : 'info',
      (redirect.kind === 'script' ? 'Script sends you on to ' : 'Page refreshes to ') + (site || 'another page'),
      `The page itself would move your browser to ${displayUrl(redirect.url) || 'another address'}. SATARK recorded this but did not follow it.`);
  }
  const externalScripts = facts.scriptHosts.filter(host => siteOf(host) !== pageSite);

  return {
    title: facts.title,
    findings,
    facts: {
      forms: facts.forms.length,
      sensitiveFields: [...sensitive],
      formTargets: [...new Set(facts.forms.map(form => siteOf(hostOf(form.action))).filter(Boolean))].slice(0, 8),
      externalScriptHosts: [...new Set(externalScripts)].slice(0, 12),
      links: facts.links.length,
      iframes: facts.iframes.length,
      clientRedirects: facts.clientRedirects.slice(0, 5).map(redirect => ({ kind: redirect.kind, target: displayUrl(redirect.url) })),
      claimedBrands: [...claimed.keys()].slice(0, 5),
    },
  };
}

/** Learned link models on one URL, phrased like the URL page. */
export function modelFindings(url) {
  const findings = [];
  let host = '';
  try { host = new URL(url).hostname.toLowerCase(); } catch { return findings; }
  if (/^[\d.]+$/.test(host) || host.includes(':')) return findings;
  const whole = scoreUrl(url) ?? scoreHost(host);
  const hostScore = scoreHost(host);
  if (!whole || whole.model === 'popular_domain' || whole.band === 'low') return findings;
  const both = whole.model === 'url_full' && whole.band === 'high' && hostScore?.band === 'high';
  const cutoff = VERY_HIGH_WHOLE_LINK[whole.version];
  const veryHigh = !both && whole.model === 'url_full' && cutoff !== undefined && whole.score >= cutoff;
  findings.push({ code: 'MODEL_LINK', severity: whole.band === 'high' ? (both || veryHigh ? 'high' : 'medium') : 'low',
    title: whole.band === 'high' ? 'Final address looks like known phishing links' : 'Final address partly resembles phishing links',
    detail: 'A model trained on public phishing lists scored the address the link finally led to. It can be wrong either way.' });
  return findings;
}

function addressFindings(url, label) {
  const inspected = inspectUrl(url);
  if (!inspected.ok) return [];
  return inspected.findings
    .filter(finding => finding.severity !== 'info' && !/^Non-standard port|HTTP without transport/.test(finding.title))
    .map(finding => ({ code: 'ADDRESS', severity: finding.severity, title: label + finding.title, detail: finding.detail }));
}

/**
 * Combine findings into a verdict. Never returns "safe".
 * @param {Array<{ severity: string, code: string }>} findings
 */
export function combineVerdict(findings) {
  const high = findings.filter(f => f.severity === 'high').length;
  const medium = findings.filter(f => f.severity === 'medium').length;
  const low = Math.min(2, findings.filter(f => f.severity === 'low').length);
  const codes = new Set(findings.map(f => f.code));
  const decisive = codes.has('BRAND_CLAIM_WITH_CREDENTIALS') || codes.has('PHISHING_KIT_MARKERS') || codes.has('CRED_FORM_MAILTO')
    || (codes.has('CRED_FORM_CROSS_DOMAIN') && (codes.has('BRAND_CLAIM') || codes.has('BRAND_ASSETS_HOTLINKED') || codes.has('LINKS_MOSTLY_TO_BRAND')));
  const points = high * 3 + medium * 2 + low;
  if (decisive || high >= 2 || points >= 7) {
    return { verdict: 'likely_phishing', risk: 'high', label: 'Likely phishing', summary: 'Several strong warning signs were found. Do not enter anything on this page. Open the real service through its app or by typing its address yourself.' };
  }
  if (high >= 1 || points >= 3) {
    return { verdict: 'suspicious', risk: 'medium', label: 'Suspicious', summary: 'Some warning signs were found. Do not enter passwords, OTPs or card details here unless you have checked the site another way.' };
  }
  return { verdict: 'no_warning_signs', risk: 'low', label: 'No clear warning signs found', summary: 'SATARK did not find clear warning signs in what it could check. That does not make the link safe: scam pages can hide from automated visits or change later.' };
}

const NOT_CHECKED = [
  'JavaScript was not run, so content a page builds with scripts may be missing.',
  'The page was visited once, from SATARK’s server. Scam sites can show different content to different visitors, phones or countries.',
  'No blocklist or threat-intelligence lookup was made.',
  'Logos and screenshots were not compared visually; only text, links and file names were read.',
  'No forms were submitted, no cookies were kept and nothing was downloaded to your device or run.',
];

/**
 * Build the full survey report from a surveyFetch() result. No network.
 * @param {string} originalUrl the URL the user asked about
 * @param {any} fetched result of surveyFetch
 * @param {{ scanFile?: (buffer: ArrayBuffer, name: string) => Promise<any> }} [options]
 */
export async function buildSurveyReport(originalUrl, fetched, { scanFile } = {}) {
  const findings = [];
  const checked = [];
  const chain = fetched.chain || [];
  const original = resolveUrl(originalUrl, undefined);
  const originalSite = siteOf(hostOf(original));
  findings.push(...addressFindings(originalUrl, 'Link: '));

  const page = { opened: false, status: null, contentType: null, bytesRead: 0, truncated: false, title: '', finalUrl: '', https: null, certificate: null };
  let pageFacts = null;

  if (!fetched.ok) {
    const verdictFromAddress = combineVerdict(findings);
    return {
      ok: true, opened: false, error: fetched.error, errorCode: fetched.code,
      ...verdictFromAddress,
      summary: 'SATARK could not open the page: ' + fetched.error + ' The verdict below uses only the link text. ' + (verdictFromAddress.verdict === 'no_warning_signs' ? 'That is not a safety check.' : ''),
      findings: sortFindings(fetched.code === 'tls' ? [...findings, { code: 'TLS_FAILED', severity: 'medium', title: 'HTTPS certificate could not be verified', detail: 'The site’s certificate is invalid, expired, self-signed or for another name. Genuine banks and shops have valid certificates.' }] : findings),
      chain, page, facts: null, checked: chain.length ? ['Followed ' + chain.length + ' step(s) before stopping.'] : [], notChecked: NOT_CHECKED,
      notice: 'SATARK’s server tried to open the link; your browser did not.',
    };
  }

  const finalUrl = fetched.finalUrl;
  const final = new URL(finalUrl);
  const finalSite = siteOf(hostOf(final));
  const response = fetched.response;
  const contentType = String(response.headers['content-type'] || '').split(';')[0].trim().toLowerCase();
  page.finalUrl = displayUrl(final);
  page.status = response.status;
  page.contentType = contentType || 'not stated';
  page.bytesRead = response.body.byteLength;
  page.truncated = Boolean(response.truncated);
  page.https = final.protocol === 'https:';
  page.certificate = response.tls?.certificate || null;
  checked.push(chain.length > 1 ? `Followed ${chain.length - 1} redirect(s), checking every address before connecting.` : 'Opened the link directly; it did not redirect.');

  const hosts = [...new Set(chain.map(step => siteOf(step.host)))];
  if (finalSite && originalSite && finalSite !== originalSite) {
    findings.push({ code: 'REDIRECT_CROSS_DOMAIN', severity: hosts.length >= 4 ? 'medium' : 'low', title: 'The link ends up on a different website',
      detail: `It starts at ${originalSite} and ends at ${finalSite}${hosts.length > 2 ? ', passing through ' + (hosts.length - 2) + ' other site(s)' : ''}. Short links and ads do this honestly too; judge the final site.` });
    findings.push(...addressFindings(finalUrl, 'Final address: '));
  }
  if (fetched.stoppedReason === 'too_many_redirects') {
    findings.push({ code: 'REDIRECT_LIMIT', severity: 'medium', title: 'Too many redirects', detail: `The link kept redirecting after ${chain.length} steps. SATARK stopped following it. Long redirect chains are used to shake off scanners.` });
  } else if (fetched.stoppedReason === 'redirect_refused') {
    const toPrivate = fetched.stoppedCode === 'private_address' || fetched.stoppedCode === 'private_name';
    findings.push({ code: 'REDIRECT_REFUSED', severity: toPrivate ? 'medium' : 'low', title: 'SATARK stopped at a redirect',
      detail: (fetched.stoppedDetail || 'The next address was not allowed.') + (toPrivate ? ' A public link that redirects into a private network is not normal.' : '') });
  }
  if (!page.https) {
    findings.push({ code: 'HTTP_ONLY', severity: 'low', title: 'The page is not encrypted (HTTP)', detail: 'Anything typed here can be read on the way. HTTPS alone does not prove a site is genuine.' });
  } else {
    checked.push('Checked the HTTPS certificate against trusted authorities.');
    const issued = page.certificate?.validFrom ? Date.parse(page.certificate.validFrom) : NaN;
    if (Number.isFinite(issued) && Date.now() - issued < 7 * 86_400_000) {
      findings.push({ code: 'CERT_NEW', severity: 'low', title: 'Brand-new certificate', detail: 'The site’s HTTPS certificate was issued in the last week. Scam sites are usually days old; many genuine sites renew often too.' });
    }
  }
  findings.push(...modelFindings(finalUrl));
  checked.push('Scored the final address with SATARK’s link models.');

  const status = response.status;
  const htmlish = /^(?:text\/html|application\/xhtml\+xml)$/.test(contentType) || (!contentType && /^\s*<(?:!doctype|html|head|body)/i.test(new TextDecoder('latin1').decode(response.body.subarray(0, 512))));
  if (status >= 300 && status < 400) {
    checked.push('The last step was a redirect that was not followed, so no page content was read.');
  } else if (htmlish) {
    page.opened = true;
    const charset = /charset=([\w-]+)/i.exec(String(response.headers['content-type'] || ''))?.[1] || 'utf-8';
    let html;
    try { html = new TextDecoder(charset, { fatal: false }).decode(response.body); } catch { html = new TextDecoder('utf-8').decode(response.body); }
    const analysed = analyzePageHtml(html, finalUrl);
    page.title = analysed.title;
    pageFacts = analysed.facts;
    findings.push(...analysed.findings);
    checked.push(`Read ${Math.round(page.bytesRead / 1024)} KB of the page’s HTML${page.truncated ? ' (the rest was skipped at the 2 MB limit)' : ''}: forms, fields, links, frames, scripts, wording and brand names.`);
    if (status >= 400) {
      findings.push({ code: 'HTTP_ERROR', severity: 'info', title: `The site answered with error ${status}`, detail: 'Phishing pages are often taken down quickly. An error page now does not make the link safe.' });
    }
  } else {
    page.opened = true;
    const rawName = final.pathname.split('/').filter(Boolean).pop() || 'download';
    let name;
    try { name = decodeURIComponent(rawName).slice(0, 120); } catch { name = rawName.slice(0, 120); }
    const disposition = /attachment/i.test(String(response.headers['content-disposition'] || ''));
    const risky = /\.(?:apk|exe|msi|bat|cmd|scr|js|vbs|ps1|jar|dll|xapk|apks)$/i.test(name) || /android\.package-archive|x-msdownload|x-msdos-program|java-archive/.test(contentType);
    if (!/^text\//.test(contentType) || disposition) {
      findings.push({ code: 'DOWNLOAD', severity: risky ? 'high' : 'medium', title: risky ? 'The link downloads an app or program' : 'The link downloads a file instead of opening a page',
        detail: `It serves ${contentType || 'an unnamed file type'}${disposition ? ' as a download' : ''}. ${risky ? 'Scam links often push fake banking or delivery apps. Install apps only from the official store.' : 'Open files only if you expected them.'}` });
    }
    if (scanFile && response.body.byteLength && !/^text\//.test(contentType)) {
      try {
        const buffer = response.body.buffer.slice(response.body.byteOffset, response.body.byteOffset + response.body.byteLength);
        const scan = await scanFile(buffer, name);
        checked.push(`Checked the first ${Math.round(page.bytesRead / 1024)} KB of the file with File Guard (type: ${scan.detected_type}).${page.truncated ? ' The file was larger; the rest was not read.' : ''}`);
        pageFacts = { fileType: scan.detected_type, fileVerdict: scan.verdict, fileSignals: scan.signals.slice(0, 6).map(signal => signal.detail) };
        if (scan.risk_level === 'high' || scan.risk_level === 'critical') {
          findings.push({ code: 'FILE_GUARD', severity: 'high', title: 'File Guard: ' + scan.verdict, detail: scan.signals.filter(s => s.severity === 'high' || s.severity === 'critical').map(s => s.detail).slice(0, 3).join(' ') || 'The file has strong warning signs.' });
        } else if (scan.risk_level === 'medium') {
          findings.push({ code: 'FILE_GUARD', severity: 'medium', title: 'File Guard: ' + scan.verdict, detail: scan.signals.slice(0, 3).map(s => s.detail).join(' ') });
        }
      } catch {
        checked.push('The downloaded bytes could not be checked by File Guard.');
      }
    } else {
      checked.push(`Recorded the content type (${contentType || 'not stated'}); the content was not analysed.`);
    }
  }

  const sorted = sortFindings(dedupe(findings));
  const verdict = combineVerdict(sorted);
  return {
    ok: true, opened: page.opened, ...verdict, findings: sorted, chain, page, facts: pageFacts, checked, notChecked: NOT_CHECKED,
    notice: 'SATARK’s server opened the link; your browser did not. The page’s content is not shown or stored, only what was found in it.',
  };
}

function dedupe(findings) {
  const seen = new Set();
  return findings.filter(finding => { const key = finding.code + '|' + finding.title; if (seen.has(key)) return false; seen.add(key); return true; });
}

function sortFindings(findings) {
  return [...findings].sort((a, b) => (severityRank[b.severity] ?? 0) - (severityRank[a.severity] ?? 0));
}

