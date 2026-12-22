'use strict';
/* 234 QR Code Security — offline text/URL risk analysis. No camera, no network. */

var SHORTENERS = ['bit.ly','tinyurl.com','t.co','goo.gl','rb.gy','cutt.ly','is.gd','ow.ly','buff.ly','rebrand.ly','shorturl.at','s.id','tiny.cc','bl.ink','short.io','v.gd','qr.ae','lnkd.in','amzn.to','youtu.be'];
var RISKY_TLDS = ['zip','mov','xyz','top','click','loan','work','gq','tk','ml','cf','buzz','rest','quest','country','kim','science','party','review','trade','win','bid','date','faith','racing'];
var KEYWORDS = ['login','verify','secure','account','update','password','wallet','claim','free','prize','bonus','bank','signin','sign-in','confirm','suspended','unlock','gift','reward','otp','kyc','refund'];
var BRANDS = [
  { name: 'paypal', domains: ['paypal.com'] },
  { name: 'google', domains: ['google.com','google.co.in','youtube.com','youtu.be'] },
  { name: 'amazon', domains: ['amazon.com','amazon.in','amzn.to'] },
  { name: 'apple', domains: ['apple.com','icloud.com'] },
  { name: 'microsoft', domains: ['microsoft.com','live.com','outlook.com','office.com'] },
  { name: 'netflix', domains: ['netflix.com'] },
  { name: 'instagram', domains: ['instagram.com'] },
  { name: 'facebook', domains: ['facebook.com','fb.com'] },
  { name: 'whatsapp', domains: ['whatsapp.com','wa.me'] },
  { name: 'paytm', domains: ['paytm.com','paytmbank.com'] },
  { name: 'phonepe', domains: ['phonepe.com'] },
  { name: 'sbi', domains: ['sbi.co.in','onlinesbi.sbi'] },
  { name: 'hdfc', domains: ['hdfcbank.com'] },
  { name: 'icici', domains: ['icicibank.com'] }
];

function isIpHost(host) {
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
    return host.split('.').every(function (p) { return Number(p) <= 255; });
  }
  return host.indexOf(':') !== -1; // IPv6 literal (URL parser strips brackets)
}
function hostEndsWith(host, domain) {
  return host === domain || host.slice(-(domain.length + 1)) === '.' + domain;
}

/* Analyse decoded QR text. Returns {score, verdict, type, reasons:[{level,points,text}]} */
function analyzeQR(raw) {
  var text = String(raw == null ? '' : raw).trim();
  var reasons = [];
  function add(level, points, msg) { reasons.push({ level: level, points: points, text: msg }); }
  if (!text) return { score: 0, verdict: 'Empty', type: 'empty', reasons: [] };

  var lower = text.toLowerCase();

  /* --- Special QR payload types --- */
  if (lower.indexOf('wifi:') === 0) {
    var ssid = (text.match(/S:([^;]*)/i) || [])[1] || '(unknown)';
    var sec = ((text.match(/T:([^;]*)/i) || [])[1] || '').toUpperCase();
    add('info', 0, 'This is a WiFi join code for network "' + ssid + '" (security: ' + (sec || 'not stated') + ').');
    if (!sec || sec === 'NOPASS') add('danger', 45, 'The network has no password. Anyone nearby can join and watch unencrypted traffic.');
    else if (sec === 'WEP') add('danger', 40, 'WEP encryption is broken and can be cracked in minutes.');
    else add('warn', 15, 'Joining connects you to whoever printed this code. Confirm the network name with staff first; an attacker hotspot can intercept traffic.');
    return finish(reasons, 'WiFi join code');
  }
  if (/^(upi|payto):/i.test(text)) {
    add('warn', 30, 'This is a payment code. A swapped or stickered QR sends your money to a stranger.');
    var pa = (text.match(/[?&]pa=([^&]+)/i) || [])[1];
    var pn = (text.match(/[?&]pn=([^&]+)/i) || [])[1];
    var am = (text.match(/[?&]am=([^&]+)/i) || [])[1];
    if (pa) add('info', 0, 'Payee address in the code: ' + decodeSafe(pa) + (pn ? ' (name: ' + decodeSafe(pn) + ')' : '') + '. Check it matches the shop/person you intend to pay.');
    if (am) add('warn', 10, 'An amount (' + decodeSafe(am) + ') is pre-filled. Confirm it before entering your PIN.');
    add('info', 0, 'Remember: receiving money never requires scanning a code or entering a PIN.');
    return finish(reasons, 'Payment code');
  }
  if (/^(mailto|tel|sms|smsto|geo|begin:vcard)/i.test(text)) {
    var kind = lower.split(':')[0].toUpperCase();
    add('info', 5, 'This is a ' + kind + ' action code, not a website. Your phone will offer to ' +
      (kind === 'TEL' ? 'call a number' : kind === 'MAILTO' ? 'compose an email' : kind === 'GEO' ? 'open a location' : 'perform an action') +
      '. Check the details before confirming — premium-rate numbers and pre-filled messages are common tricks.');
    return finish(reasons, kind + ' action code');
  }
  if (/^(javascript|data|file|vbscript):/i.test(text)) {
    add('danger', 90, 'This code uses the "' + lower.split(':')[0] + ':" scheme, which can run script or open local files. Legitimate printed QR codes never do this. Do not open it.');
    return finish(reasons, 'Dangerous scheme');
  }

  /* --- URL analysis --- */
  var url = null;
  var hasScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(text);
  try { url = new URL(hasScheme ? text : 'https://' + text); } catch (e) { url = null; }
  var looksLikeUrl = hasScheme || /^[^\s]+\.[a-z]{2,}([/?#]\S*)?$/i.test(text);
  if (!url || !looksLikeUrl) {
    add('info', 0, 'This looks like plain text, not a link or action code. Plain text cannot run anything by itself.');
    if (/https?:\/\//i.test(text)) add('warn', 15, 'The text contains a web address inside it. Treat that address with the same caution as a scanned link.');
    return finish(reasons, 'Plain text');
  }

  var host = url.hostname.toLowerCase();
  var scheme = url.protocol.replace(':', '');

  if (scheme === 'https') add('good', 0, 'Uses HTTPS, so the connection to this exact domain is encrypted.');
  else if (scheme === 'http') add('danger', 30, 'Uses plain HTTP. Anything you type (passwords, OTPs, card numbers) can be read or changed in transit.');
  else add('warn', 25, 'Unusual scheme "' + scheme + '://" — your phone may open another app. Be sure you trust it.');

  if (!hasScheme) add('warn', 10, 'No scheme in the code, so the destination was guessed as a website. Verify the domain carefully.');

  // @ trick: everything before @ is userinfo, real host comes after
  var authority = text.replace(/^[a-z][a-z0-9+.-]*:\/\//i, '').split(/[/?#]/)[0];
  if (authority.indexOf('@') !== -1) {
    add('danger', 40, 'The address contains "@". Everything before it is decoration — the real destination is "' + host + '", not what appears first.');
  }
  if (url.username || url.password) add('warn', 15, 'The URL embeds a username/password, a classic disguise and credential-leak trick.');

  if (isIpHost(host)) {
    add('danger', 35, 'The host is a raw IP address (' + host + ') instead of a domain name. Real businesses almost never do this; phishing kits do.');
  }
  if (host.indexOf('xn--') !== -1) {
    add('danger', 35, 'Punycode domain ("xn--..."): the displayed name may use lookalike foreign characters to imitate a trusted brand (homograph attack).');
  } else if (/[^\x00-\x7F]/.test(host)) {
    add('danger', 35, 'The domain contains non-English characters that can visually imitate Latin letters (homograph attack).');
  }

  var isShortener = SHORTENERS.some(function (s) { return hostEndsWith(host, s); });
  if (isShortener) add('warn', 30, '"' + host + '" is a link shortener. The real destination is hidden until you open it — a favourite for QR phishing.');

  var tld = host.split('.').pop();
  if (RISKY_TLDS.indexOf(tld) !== -1) add('warn', 20, 'The ".' + tld + '" ending is cheap and heavily abused for phishing and scams.');

  var labels = host.split('.');
  if (labels.length >= 4) add('warn', 15, 'Many subdomains (' + host + '). Attackers bury the real domain at the end, e.g. "bank.example.com.evil-site.com" belongs to evil-site.com.');
  var hyphens = (host.match(/-/g) || []).length;
  if (hyphens >= 2) add('warn', 10, 'The domain has ' + hyphens + ' hyphens — common in throwaway lookalike domains.');
  if (/\d/.test(labels.slice(0, -1).join('.')) && !isIpHost(host)) add('warn', 8, 'Digits inside the domain name (like "paypa1" or "bank123") are a lookalike sign.');

  BRANDS.forEach(function (b) {
    var squashed = host.replace(/[^a-z0-9]/g, '');
    if (squashed.indexOf(b.name) !== -1 && !b.domains.some(function (d) { return hostEndsWith(host, d); })) {
      add('danger', 45, 'The domain mentions "' + b.name + '" but is not an official ' + b.name + ' domain (' + b.domains.join(', ') + '). This is a strong impersonation signal.');
    }
  });

  var pathAndQuery = (url.pathname + url.search).toLowerCase();
  var foundKw = KEYWORDS.filter(function (k) { return host.indexOf(k) !== -1 || pathAndQuery.indexOf(k) !== -1; });
  if (foundKw.length) {
    add(foundKw.length >= 2 ? 'danger' : 'warn', Math.min(30, foundKw.length * 12),
      'Suspicious word(s) in the address: ' + foundKw.join(', ') + '. Urgency words like verify/login/claim are phishing staples.');
  }
  if (text.length > 75) add('warn', 8, 'Very long address (' + text.length + ' characters) — extra length often hides the real destination.');
  if (/%[0-9a-f]{2}/i.test(url.pathname)) add('warn', 8, 'Percent-encoded characters in the path can disguise where the link really goes.');
  if (url.port && url.port !== '80' && url.port !== '443') add('warn', 15, 'Non-standard port ' + url.port + ' — unusual for a public website, common for hastily set-up phishing servers.');
  if (/\.(apk|exe|msi|dmg|scr|bat|jar)(\?|#|$)/i.test(url.pathname)) {
    add('danger', 50, 'The link downloads an executable/app file directly. Installing from a QR code is a top malware route.');
  }

  if (reasons.every(function (r) { return r.level === 'good'; })) {
    add('good', 0, 'No known risk signals found in the text. Still confirm the domain is the one you expected.');
  }
  return finish(reasons, 'Web link');
}

function decodeSafe(s) { try { return decodeURIComponent(s.replace(/\+/g, ' ')); } catch (e) { return s; } }

function finish(reasons, type) {
  var score = reasons.reduce(function (sum, r) { return sum + r.points; }, 0);
  score = Math.max(0, Math.min(100, score));
  var verdict = score >= 60 ? 'High risk — do not open'
    : score >= 30 ? 'Caution — verify before opening'
    : score >= 12 ? 'Some risk signals'
    : 'Looks low risk';
  return { score: score, verdict: verdict, type: type, reasons: reasons };
}

/* ---------- UI ---------- */
var SAMPLES = {
  safe: 'https://www.example-restaurant.com/menu',
  short: 'https://bit.ly/3xK9free-prize',
  phish: 'http://paypal-secure-login.verify-account.xyz/signin',
  wifi: 'WIFI:T:WPA;S:CafeGuestWiFi;P:coffee123;;',
  pay: 'upi://pay?pa=shopkeeper@okhdfcbank&pn=City%20Store&am=250&cu=INR'
};

function esc(s) {
  return String(s).replace(/[&<>"']/g, function (c) {
    return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
  });
}
function $(id) { return document.getElementById(id); }

function runCheck() {
  var text = $('qrInput').value.trim();
  if (!text) {
    $('error').textContent = 'Paste the decoded QR text first.';
    $('resultCard').hidden = true;
    return;
  }
  $('error').textContent = '';
  var r = analyzeQR(text);
  $('resultCard').hidden = false;
  $('scoreNum').textContent = String(r.score);
  $('scoreCircle').className = 'scoreCircle' + (r.score >= 60 ? ' high' : r.score >= 30 ? ' mid' : '');
  $('verdict').textContent = r.verdict;
  $('verdictText').textContent = r.score >= 60
    ? 'Multiple strong phishing/malware signals. Do not open, pay, or join based on this code.'
    : r.score >= 30 ? 'Real risk signals are present. Verify the destination through an official app or website you open yourself.'
    : r.score >= 12 ? 'A few signals worth a second look before you proceed.'
    : 'Nothing suspicious in the text itself. A quick domain check is still good habit.';
  $('contentType').textContent = r.type;
  $('reasons').innerHTML = r.reasons.map(function (reason) {
    var tag = reason.level === 'danger' ? 'Danger' : reason.level === 'warn' ? 'Caution' : reason.level === 'good' ? 'Good' : 'Info';
    return '<li class="' + esc(reason.level) + '"><span class="tag">' + esc(tag) + '</span>' + esc(reason.text) + '</li>';
  }).join('');
}

function init() {
  $('btnCheck').addEventListener('click', runCheck);
  $('btnClear').addEventListener('click', function () {
    $('qrInput').value = '';
    $('error').textContent = '';
    $('resultCard').hidden = true;
    $('qrInput').focus();
  });
  $('samples').addEventListener('click', function (ev) {
    var key = ev.target && ev.target.getAttribute && ev.target.getAttribute('data-sample');
    if (key && SAMPLES[key]) { $('qrInput').value = SAMPLES[key]; runCheck(); }
  });
  $('qrInput').addEventListener('keydown', function (ev) {
    if (ev.key === 'Enter' && (ev.ctrlKey || ev.metaKey)) runCheck();
  });
}
if (typeof document !== 'undefined' && document.getElementById && document.getElementById('btnCheck')) init();

if (typeof window !== 'undefined') window.__test234 = { analyzeQR: analyzeQR, SAMPLES: SAMPLES };
