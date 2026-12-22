// Who a link claims to be versus where it actually goes. Used by the message
// check (server) and the link inspector (browser), so it has no Node imports.

// Two-part public suffixes seen in the links SATARK users receive. Anything not
// listed is treated as a one-part suffix (.com, .in, .xyz ...).
const MULTI_PART_SUFFIXES = new Set([
  'co.in', 'net.in', 'org.in', 'gov.in', 'nic.in', 'ac.in', 'edu.in', 'res.in', 'bank.in', 'firm.in', 'gen.in', 'ind.in',
  'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'com.au', 'net.au', 'org.au', 'co.nz', 'com.br', 'com.sg', 'co.jp', 'com.cn',
  'co.za', 'com.mx',
]);

// Brands that scammers impersonate most often, keyed by the word that appears
// in fake hosts, with the registrable domains the brand really uses.
export const BRANDS = {
  sbi: ['sbi.co.in', 'onlinesbi.sbi', 'sbi.bank.in', 'onlinesbi.com', 'sbicard.com'],
  hdfc: ['hdfcbank.com', 'hdfc.com', 'hdfcbank.bank.in'],
  hdfcbank: ['hdfcbank.com', 'hdfcbank.bank.in'],
  icici: ['icicibank.com', 'icicidirect.com', 'icicibank.bank.in'],
  icicibank: ['icicibank.com', 'icicibank.bank.in'],
  axisbank: ['axisbank.com', 'axisbank.bank.in'],
  kotak: ['kotak.com', 'kotaksecurities.com', 'kotak.bank.in'],
  pnb: ['pnbindia.in', 'pnb.bank.in'],
  paytm: ['paytm.com', 'paytm.in', 'paytmbank.com'],
  phonepe: ['phonepe.com'],
  bhim: ['bhimupi.org.in', 'npci.org.in'],
  npci: ['npci.org.in'],
  amazon: ['amazon.com', 'amazon.in', 'amazon.co.uk', 'amazon.de', 'amazon.co.jp', 'amazon-adsystem.com'],
  amazonpay: ['amazonpay.in', 'amazon.in'],
  flipkart: ['flipkart.com'],
  paypal: ['paypal.com', 'paypal.me'],
  apple: ['apple.com', 'icloud.com'],
  icloud: ['icloud.com', 'apple.com'],
  microsoft: ['microsoft.com', 'microsoftonline.com', 'live.com', 'office.com', 'office365.com'],
  outlook: ['outlook.com', 'live.com', 'microsoft.com', 'office365.com', 'office.com'],
  netflix: ['netflix.com'],
  google: ['google.com', 'google.co.in', 'google-analytics.com'],
  whatsapp: ['whatsapp.com', 'whatsapp.net', 'wa.me'],
  facebook: ['facebook.com', 'fb.com'],
  instagram: ['instagram.com'],
  irctc: ['irctc.co.in'],
  incometax: ['incometax.gov.in'],
  epfo: ['epfindia.gov.in'],
  uidai: ['uidai.gov.in'],
  aadhaar: ['uidai.gov.in'],
  aadhar: ['uidai.gov.in'],
  indiapost: ['indiapost.gov.in'],
};

// Brands that phishing kits on hacked websites imitate, beyond the link-level list above. Only the page survey uses
// these (it reads the page's own title, wording and logos), so link scoring and lookalike checks are unchanged.
// Each entry lists every domain the company really uses for sign-in and file or parcel links.
const PAGE_ONLY_BRANDS = {
  docusign: ['docusign.com', 'docusign.net'],
  dropbox: ['dropbox.com', 'dropboxusercontent.com', 'dropboxstatic.com'],
  adobe: ['adobe.com', 'adobe.io', 'adobelogin.com'],
  dhl: ['dhl.com', 'dhl.de'],
  fedex: ['fedex.com'],
  ups: ['ups.com'],
  usps: ['usps.com'],
  wetransfer: ['wetransfer.com', 'we.tl'],
  sharepoint: ['sharepoint.com', 'microsoft.com', 'microsoftonline.com', 'office.com', 'live.com'],
  onedrive: ['onedrive.com', 'onedrive.live.com', 'microsoft.com', 'microsoftonline.com', 'live.com', 'office.com'],
  yahoo: ['yahoo.com', 'yimg.com'],
  linkedin: ['linkedin.com', 'licdn.com'],
  chase: ['chase.com', 'jpmorgan.com', 'jpmorganchase.com'],
  wellsfargo: ['wellsfargo.com'],
  bankofamerica: ['bankofamerica.com', 'bofa.com'],
  citibank: ['citi.com', 'citibank.com'],
  capitalone: ['capitalone.com'],
  coinbase: ['coinbase.com'],
  binance: ['binance.com'],
  telegram: ['telegram.org', 't.me'],
  steam: ['steampowered.com', 'steamcommunity.com'],
  zoom: ['zoom.us'],
  gmail: ['gmail.com', 'google.com'],
};

/** Brands the page survey knows: the link-level list plus the page-only list. */
export const PAGE_BRANDS = { ...BRANDS, ...PAGE_ONLY_BRANDS };

/** True when the registrable domain is one the page-survey brand really uses. */
export function isPageBrandDomain(registrable, brand) {
  const domains = PAGE_BRANDS[brand];
  return Boolean(domains) && isOfficial(String(registrable).toLowerCase(), domains, brand);
}

// Domain endings that are cheap to register and heavily used by throwaway scam
// sites. Plenty of honest sites use them too, so this is only ever a weak signal.
const ABUSED_TLDS = new Set([
  'xyz', 'top', 'click', 'buzz', 'cfd', 'sbs', 'icu', 'cyou', 'rest', 'monster', 'quest', 'lol', 'mom', 'bond',
  'tk', 'ml', 'ga', 'cf', 'gq',
]);

const REDIRECT_PARAMS = new Set(['redirect', 'redirect_uri', 'redirect_url', 'url', 'next', 'return', 'returnurl', 'return_to',
  'continue', 'dest', 'destination', 'goto', 'target', 'r', 'u']);

export function registrableDomain(hostname) {
  const labels = String(hostname).toLowerCase().replace(/\.$/, '').split('.').filter(Boolean);
  if (labels.length <= 2) return labels.join('.');
  const lastTwo = labels.slice(-2).join('.');
  return MULTI_PART_SUFFIXES.has(lastTwo) ? labels.slice(-3).join('.') : lastTwo;
}

// Global brands run a site per country (amazon.fr, google.com.au). For them, the
// brand's own name on a country ending counts as official. Indian brands do not
// get this allowance: sbi.co or hdfc.in would be exactly the kind of fake to flag.
const COUNTRY_SITES = new Set(['amazon', 'google', 'apple', 'microsoft', 'paypal', 'netflix', 'facebook', 'instagram', 'whatsapp',
  'dhl', 'yahoo', 'ups', 'fedex', 'linkedin']);

function isCountrySite(registrable, domains) {
  const [name, ...suffix] = registrable.split('.');
  const ending = suffix.join('.');
  const country = /^[a-z]{2}$/.test(ending) || /^(?:co|com)\.[a-z]{2}$/.test(ending);
  return country && domains.some(domain => domain.split('.')[0] === name);
}

function isOfficial(registrable, domains, brand) {
  return domains.includes(registrable) || (COUNTRY_SITES.has(brand) && isCountrySite(registrable, domains));
}

/**
 * A brand the host borrows without belonging to it, or null.
 * kind 'domain' means a brand's real domain is used as a prefix (paypal.com.evil.xyz);
 * kind 'word' means the brand name is a whole word in the host (sbi-kyc-update.xyz).
 */
export function borrowedBrand(hostname) {
  const host = String(hostname).toLowerCase().replace(/\.$/, '');
  const registrable = registrableDomain(host);
  for (const [brand, domains] of Object.entries(BRANDS)) {
    if (isOfficial(registrable, domains, brand)) continue;
    const prefix = domains.find(domain => host.startsWith(domain + '.') || host.includes('.' + domain + '.'));
    if (prefix) return { brand, kind: 'domain', official: domains, borrowed: prefix };
  }
  const words = host.split('.').flatMap(label => label.split(/[-_]/)).filter(Boolean);
  for (const word of words) {
    const domains = BRANDS[word];
    if (domains && !isOfficial(registrable, domains, word)) return { brand: word, kind: 'word', official: domains, borrowed: word };
  }
  return null;
}

export function hasAbusedTld(hostname) {
  const labels = String(hostname).toLowerCase().replace(/\.$/, '').split('.');
  return labels.length > 1 && ABUSED_TLDS.has(labels[labels.length - 1]);
}

/** Names of query parameters that carry another web address (a common open-redirect trick). */
export function embeddedAddressParams(url) {
  const names = [];
  for (const [name, value] of url.searchParams) {
    const carriesUrl = /^(?:https?:)?\/\/[^/\s]/i.test(value.trim());
    if (carriesUrl && (REDIRECT_PARAMS.has(name.toLowerCase()) || /^https?:/i.test(value.trim()))) names.push(name);
  }
  return [...new Set(names)].slice(0, 10);
}

export function brandExplanation(found) {
  return found.kind === 'domain'
    ? `The link starts with ${found.borrowed}, but that is only a prefix: the site it really goes to is a different domain. ${found.brand.toUpperCase()} uses ${found.official.join(', ')}.`
    : `The link uses the name “${found.brand}” but does not belong to it. Its real sites are ${found.official.join(', ')}.`;
}

/** The brand list, for checks that compare a host with each brand's real domains. */
export function knownBrands() {
  return Object.entries(BRANDS).map(([brand, domains]) => ({ brand, domains: [...domains] }));
}

/** True when the registrable domain is one the brand really uses (country sites included for global brands). */
export function isBrandDomain(registrable, brand) {
  const domains = BRANDS[brand];
  return Boolean(domains) && isOfficial(String(registrable).toLowerCase(), domains, brand);
}
