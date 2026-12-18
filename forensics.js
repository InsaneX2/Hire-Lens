/**
 * 4-Layer Deterministic Forensic Audit Engine (Node.js)
 * Adaptive Real-Time Link & Domain Forensics (RDAP, DNS, Live HTTP/TLS Probe,
 * Structural/Entropy Heuristics) + CIN/GSTIN + Fee/UPI Trap Scanner.
 * Zero LLM calls.
 */

const dns = require("dns/promises");
const { CACHED_DOMAIN_INTEL } = require("./demoData");

const FREE_WEBMAIL_PROVIDERS = new Set([
  "gmail.com",
  "yahoo.com",
  "yahoo.co.in",
  "outlook.com",
  "proton.me",
  "protonmail.com",
  "hotmail.com",
  "live.com",
  "icloud.com",
]);

const URL_SHORTENERS = new Set([
  "bit.ly",
  "tinyurl.com",
  "t.co",
  "rb.gy",
  "cutt.ly",
  "is.gd",
  "shorturl.at",
  "goo.gl",
  "ow.ly",
  "tiny.cc",
]);

const HIGH_RISK_TLDS = new Set([".xyz", ".top", ".click", ".tk", ".buzz", ".gq", ".ml", ".cf"]);
const RESERVED_TEST_TLDS = new Set([".test", ".example", ".invalid", ".localhost", ".local"]);

const CIN_REGEX = /\b([LU][0-9]{5}[A-Z]{2}[0-9]{4}[A-Z]{3}[0-9]{6})\b/;
const GSTIN_REGEX = /\b([0-9]{2}[A-Z]{5}[0-9]{4}[A-Z]{1}[1-9A-Z]{1}Z[0-9A-Z]{1})\b/;

const LABELED_CIN_REGEX = /\bCIN\s*[:#\-]?\s*([A-Za-z0-9]{8,30})\b/gi;
const LABELED_GSTIN_REGEX = /\bGST(?:IN)?\s*[:#\-]?\s*([A-Za-z0-9]{8,25})\b/gi;

const EMAIL_REGEX = /\b([a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,})\b/g;
const URL_REGEX = /\bhttps?:\/\/[^\s<>"'()]+/gi;
const BARE_DOMAIN_URL_REGEX = /\b(?:www\.)?[a-zA-Z0-9\-]+\.[a-zA-Z]{2,}(?:\/[^\s<>"'()]*)?/gi;
const UPI_REGEX = /\b([a-zA-Z0-9.\-_]{2,}@(?:ybl|okaxis|okicici|okhdfcbank|paytm|ibl|axl))\b/gi;

const FEE_PATTERNS = [
  /\b(registration\s+fee)\b/gi,
  /\b(training\s+(?:fee|certificate\s+charge|charge))\b/gi,
  /\b(security\s+deposit)\b/gi,
  /\b(certificate\s+(?:fee|charge))\b/gi,
  /\b(laptop\s+deposit)\b/gi,
  /\b(onboarding\s+fee)\b/gi,
  /\b(processing\s+fee)\b/gi,
  /(pay\s*(?:₹|rs\.?|inr)\s*[1-9][\d,]*)/gi,
  /((?:₹|rs\.?|inr)\s*[1-9][\d,]*\s*(?:registration|training|security|certificate|deposit|fee))/gi,
];

const FEE_NEGATION_PREFIX = /(?:no|zero|without\s+any|never\s+charges?(?:\s+any)?|not\s+require[sd]?|free\s+of)\s+[^.\n]{0,35}$/i;
const FEE_ZERO_SUFFIX = /^\s*(?::|-)?\s*(?:₹\s*0\b|rs\.?\s*0\b|inr\s*0\b|0\b|not\s+required|waived|none)/i;

const URGENCY_PATTERNS = [
  /\b(pay\s+within\s+\d+\s*(?:hours?|hrs?))\b/gi,
  /\b(slot\s+will\s+be\s+cancelled)\b/gi,
  /\b(whatsapp\s+only)\b/gi,
  /\b(within\s+24\s*(?:hours?|hrs?))\b/gi,
  /\b(immediate\s+payment)\b/gi,
  /\b(limited\s+slots?\s+(?:left|remaining))\b/gi,
];

function normalizeDomain(raw) {
  if (!raw) return null;
  let cleaned = String(raw).trim().toLowerCase();
  if (cleaned.includes("@") && !cleaned.includes("://")) {
    cleaned = cleaned.split("@")[1];
  } else if (cleaned.includes("://")) {
    try {
      cleaned = new URL(cleaned).hostname;
    } catch {
      return null;
    }
  } else {
    cleaned = cleaned.split("/")[0];
  }
  cleaned = cleaned.split(":")[0].replace(/^\.+|\.+$/g, "");
  if (cleaned.startsWith("www.")) {
    cleaned = cleaned.slice(4);
  }
  return cleaned || null;
}

function normalizeUrlInput(rawUrl) {
  if (!rawUrl) return null;
  const trimmed = String(rawUrl).trim();
  if (!trimmed) return null;
  if (/^https?:\/\//i.test(trimmed)) return trimmed;
  return `https://${trimmed}`;
}

function shannonEntropy(str) {
  if (!str) return 0;
  const freq = {};
  for (const ch of str) {
    freq[ch] = (freq[ch] || 0) + 1;
  }
  let entropy = 0;
  const len = str.length;
  for (const count of Object.values(freq)) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

function extractEntities(text, senderEmail = null, companyUrl = null, offerUrl = null) {
  const safeText = text || "";
  const emails = safeText.match(EMAIL_REGEX) || [];
  const resolvedEmail = (senderEmail && senderEmail.trim()) || (emails.length > 0 ? emails[0] : null);

  const textUrls = safeText.match(URL_REGEX) || [];
  const normalizedOfferUrl = normalizeUrlInput(offerUrl);
  const normalizedCompanyUrl = normalizeUrlInput(companyUrl);

  const allUrls = [];
  for (const candidate of [normalizedOfferUrl, ...textUrls, normalizedCompanyUrl]) {
    if (candidate && !allUrls.includes(candidate)) {
      allUrls.push(candidate);
    }
  }

  let resolvedDomain =
    normalizeDomain(normalizedOfferUrl) ||
    normalizeDomain(resolvedEmail) ||
    normalizeDomain(normalizedCompanyUrl) ||
    (allUrls.length > 0 ? normalizeDomain(allUrls[0]) : null);

  if (!resolvedDomain && safeText) {
    const bare = safeText.match(BARE_DOMAIN_URL_REGEX) || [];
    if (bare.length > 0) {
      resolvedDomain = normalizeDomain(bare[0]);
    }
  }

  const cinMatch = safeText.match(CIN_REGEX);
  const gstinMatch = safeText.match(GSTIN_REGEX);

  const validCin = cinMatch ? cinMatch[1] : null;
  let validGstin = null;
  const malformedIds = [];

  if (gstinMatch) {
    const candidate = gstinMatch[1];
    const stateCode = parseInt(candidate.slice(0, 2), 10);
    if (stateCode >= 1 && stateCode <= 38) {
      validGstin = candidate;
    } else {
      malformedIds.push(`GSTIN '${candidate}' (invalid state code '${candidate.slice(0, 2)}')`);
    }
  }

  for (const m of safeText.matchAll(LABELED_CIN_REGEX)) {
    const token = m[1].toUpperCase();
    if (token !== (validCin || "") && !new RegExp(`^${CIN_REGEX.source}$`).test(token)) {
      malformedIds.push(`CIN '${token}'`);
    }
  }

  for (const m of safeText.matchAll(LABELED_GSTIN_REGEX)) {
    const token = m[1].toUpperCase();
    if (token !== (validGstin || "")) {
      if (!new RegExp(`^${GSTIN_REGEX.source}$`).test(token)) {
        malformedIds.push(`GSTIN '${token}'`);
      } else {
        const sc = parseInt(token.slice(0, 2), 10);
        if (sc < 1 || sc > 38) {
          malformedIds.push(`GSTIN '${token}' (invalid state code)`);
        }
      }
    }
  }

  const rawUpis = safeText.match(UPI_REGEX) || [];
  const upiIds = [...new Set(rawUpis.map((u) => u.toLowerCase()))];

  return {
    domain: resolvedDomain,
    email: resolvedEmail,
    cin: validCin,
    gstin: validGstin,
    upi_ids: upiIds,
    urls: allUrls,
    _malformedIds: malformedIds,
  };
}

/**
 * Adaptive structural & statistical link analysis (word-agnostic).
 * Evaluates protocol, host entropy, subdomain depth, hyphen/digit patterns,
 * punycode, non-standard ports, query complexity, and cross-domain mismatches.
 */
function analyzeLinkStructure(urls, senderDomain) {
  if (!urls || urls.length === 0) {
    return { penalty: 0, notes: [], highlights: [] };
  }

  let penalty = 0;
  const notes = [];
  const highlights = [];

  for (const rawUrl of urls) {
    let parsed;
    try {
      parsed = new URL(rawUrl);
    } catch {
      penalty += 20;
      notes.push("malformed URL syntax");
      continue;
    }

    const host = parsed.hostname.toLowerCase().replace(/^www\./, "");
    const labels = host.split(".").filter(Boolean);
    const tld = labels.length > 1 ? `.${labels[labels.length - 1]}` : "";
    const primaryLabel = labels.length >= 2 ? labels[labels.length - 2] : host;

    // 1. Reserved / non-production test TLDs
    if (RESERVED_TEST_TLDS.has(tld) || host.endsWith(".example.com") || host.endsWith(".example.org")) {
      penalty += 40;
      notes.push(`reserved/non-production test domain (${tld || host})`);
      highlights.push(host);
    }

    // 2. URL shortener / obfuscation
    if (URL_SHORTENERS.has(host)) {
      penalty += 25;
      notes.push(`URL shortener '${host}' hides final destination`);
      highlights.push(host);
    }

    // 3. Raw IP address host
    if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host) || host.includes(":")) {
      penalty += 30;
      notes.push(`direct IP host '${host}' instead of a registered domain`);
      highlights.push(host);
    }

    // 4. Punycode / IDN homograph risk
    if (host.includes("xn--")) {
      penalty += 25;
      notes.push(`punycode/IDN homograph domain ('${host}')`);
      highlights.push(host);
    }

    // 5. Structural hostname anomalies (hyphen density, subdomain depth, length, entropy)
    const hyphenCount = (host.match(/-/g) || []).length;
    if (hyphenCount >= 2) {
      penalty += 20;
      notes.push(`multi-hyphenated hostname (${hyphenCount} hyphens in '${host}')`);
      highlights.push(host);
    }

    if (labels.length >= 4) {
      penalty += 15;
      notes.push(`deep subdomain nesting (${labels.length} levels in '${host}')`);
      highlights.push(host);
    }

    const alphaNumLabel = primaryLabel.replace(/[^a-z0-9]/g, "");
    const entropy = shannonEntropy(alphaNumLabel);
    if (alphaNumLabel.length >= 14 && entropy >= 3.7) {
      penalty += 20;
      notes.push(`high-entropy/auto-generated domain label ('${primaryLabel}')`);
      highlights.push(primaryLabel);
    }

    // 6. @ userinfo spoofing & non-standard port
    if (parsed.username || parsed.password || rawUrl.includes("@")) {
      penalty += 30;
      notes.push("URL contains '@' credential/domain spoofing syntax");
      highlights.push("@");
    }

    if (parsed.port && parsed.port !== "80" && parsed.port !== "443") {
      penalty += 20;
      notes.push(`non-standard port (:${parsed.port})`);
      highlights.push(`:${parsed.port}`);
    }

    // 7. Unencrypted HTTP
    if (parsed.protocol === "http:") {
      penalty += 15;
      notes.push(`unencrypted http:// transport (${host})`);
      highlights.push("http://");
    }

    // 8. Query parameter complexity / token-bearing links on unverified or HTTP hosts
    const paramEntries = Array.from(parsed.searchParams.entries());
    if (paramEntries.length >= 2 && (parsed.protocol === "http:" || hyphenCount >= 1 || labels.length >= 3)) {
      penalty += 20;
      notes.push(`parameterized link (${paramEntries.length} query params) on unencrypted/complex host`);
      highlights.push(parsed.search);
    } else if (paramEntries.some(([, v]) => v.length >= 16 && /^[a-zA-Z0-9_\-=]+$/.test(v))) {
      penalty += 10;
      notes.push("opaque token/session parameter in URL");
    }

    // 9. Sender email domain vs link host mismatch
    if (senderDomain && !FREE_WEBMAIL_PROVIDERS.has(senderDomain) && host !== senderDomain && !host.endsWith(`.${senderDomain}`)) {
      penalty += 15;
      notes.push(`link host '${host}' differs from sender domain '${senderDomain}'`);
      highlights.push(host);
    }
  }

  return {
    penalty: Math.min(85, penalty),
    notes: [...new Set(notes)],
    highlights: [...new Set(highlights)],
  };
}

function isPrivateOrReservedHost(host) {
  if (!host) return true;
  const h = host.toLowerCase().replace(/^\[|\]$/g, "");
  if (h === "localhost" || h.endsWith(".localhost") || h.endsWith(".local") || h.endsWith(".internal")) {
    return true;
  }
  // IPv6 loopback / link-local / unique-local
  if (h === "::1" || h.startsWith("fe80:") || h.startsWith("fc") || h.startsWith("fd") || h.includes(":")) {
    return true;
  }
  // IPv4 private, loopback, link-local, CGNAT, or 0.0.0.0
  const m = h.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (m) {
    const [a, b] = [Number(m[1]), Number(m[2])];
    if (
      a === 0 ||
      a === 10 ||
      a === 127 ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 100 && b >= 64 && b <= 127)
    ) {
      return true;
    }
  }
  return false;
}

/**
 * Real-time HTTP/TLS probe of the primary link (2.5s timeout, manual redirects).
 * Blocks private/loopback/metadata hosts to prevent SSRF.
 */
async function probeLinkLive(rawUrl) {
  if (!rawUrl) return null;
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return null;
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return null;
  }

  const originHost = parsed.hostname.toLowerCase().replace(/^www\./, "");
  if (isPrivateOrReservedHost(originHost)) {
    return { reachable: false, status: null, crossDomainRedirect: null, error: "BLOCKED_PRIVATE_HOST" };
  }
  if (CACHED_DOMAIN_INTEL[originHost]) {
    return null; // Keep stage demo presets deterministic offline
  }

  try {
    const resp = await fetch(rawUrl, {
      method: "GET",
      redirect: "manual",
      signal: AbortSignal.timeout(2500),
      headers: { "User-Agent": "Innovexa-Forensic-Verifier/1.0" },
    });

    if (resp.status >= 300 && resp.status < 400) {
      const loc = resp.headers.get("location");
      if (loc) {
        try {
          const targetUrl = new URL(loc, rawUrl);
          const targetHost = targetUrl.hostname.toLowerCase().replace(/^www\./, "");
          if (targetHost !== originHost && !targetHost.endsWith(`.${originHost}`)) {
            return {
              reachable: true,
              status: resp.status,
              crossDomainRedirect: targetHost,
              error: null,
            };
          }
        } catch {
          // ignore malformed redirect header
        }
      }
    }

    return {
      reachable: true,
      status: resp.status,
      crossDomainRedirect: null,
      error: null,
    };
  } catch (err) {
    const code = err?.cause?.code || err?.code || err?.name || "NETWORK_ERROR";
    return {
      reachable: false,
      status: null,
      crossDomainRedirect: null,
      error: String(code),
    };
  }
}

function withTimeout(promise, ms) {
  return Promise.race([
    promise,
    new Promise((_, reject) => setTimeout(() => reject(new Error("timeout")), ms)),
  ]);
}

async function lookupDns(domain) {
  let mxRecords = [];
  let hasA = false;

  try {
    const mx = await withTimeout(dns.resolveMx(domain), 2500);
    mxRecords = mx.map((r) => r.exchange);
  } catch {
    mxRecords = [];
  }

  try {
    const a = await withTimeout(dns.resolve4(domain), 2500);
    hasA = Array.isArray(a) && a.length > 0;
  } catch {
    hasA = false;
  }

  return { has_mx: mxRecords.length > 0, has_a: hasA, mx_records: mxRecords };
}

async function lookupRdap(domain) {
  try {
    const resp = await fetch(`https://rdap.org/domain/${encodeURIComponent(domain)}`, {
      signal: AbortSignal.timeout(3000),
      headers: { Accept: "application/rdap+json, application/json" },
    });
    if (!resp.ok) return null;
    const data = await resp.json();
    const events = Array.isArray(data.events) ? data.events : [];
    const reg = events.find((e) => e.eventAction === "registration" && e.eventDate);
    if (!reg) return null;
    const created = new Date(reg.eventDate);
    if (Number.isNaN(created.getTime())) return null;
    const ageDays = Math.max(0, Math.floor((Date.now() - created.getTime()) / (1000 * 60 * 60 * 24)));
    return {
      age_days: ageDays,
      created_date: created.toISOString().slice(0, 10),
    };
  } catch {
    return null;
  }
}

async function inspectDomainAndLinks(domain, urls, linkSignals) {
  if (!domain) {
    return {
      check: {
        layer: "Domain & Link Forensics",
        status: "warn",
        title: "No Recruiter Domain or Link Provided",
        evidence: "Could not extract a sender email, domain, or offer URL.",
        highlights: [],
      },
      penalty: 15,
      offlineFallback: false,
      cachedSnapshot: false,
    };
  }

  if (FREE_WEBMAIL_PROVIDERS.has(domain)) {
    const combinedPenalty = 20 + linkSignals.penalty;
    const extraNotes = linkSignals.notes.length > 0 ? ` Link signals: ${linkSignals.notes.join("; ")}.` : "";
    return {
      check: {
        layer: "Domain & Link Forensics",
        status: combinedPenalty >= 35 ? "fail" : "warn",
        title: `Free Webmail Provider (${domain})`,
        evidence: `Offer uses free webmail '${domain}' instead of a verified corporate domain.${extraNotes}`,
        highlights: [domain, ...linkSignals.highlights],
      },
      penalty: combinedPenalty,
      offlineFallback: false,
      cachedSnapshot: false,
    };
  }

  const primaryUrl = urls && urls.length > 0 ? urls[0] : null;
  let [rdapRes, dnsRes, liveProbe] = await Promise.all([
    lookupRdap(domain),
    lookupDns(domain),
    probeLinkLive(primaryUrl),
  ]);

  let offlineFallback = false;
  let cachedSnapshot = false;

  // Apply real-time HTTP/TLS probe findings
  let livePenalty = 0;
  const liveNotes = [];
  const liveHighlights = [];

  if (liveProbe) {
    if (liveProbe.crossDomainRedirect) {
      livePenalty += 25;
      liveNotes.push(`redirects cross-domain to '${liveProbe.crossDomainRedirect}'`);
      liveHighlights.push(liveProbe.crossDomainRedirect);
    } else if (liveProbe.reachable && liveProbe.status >= 400) {
      livePenalty += 15;
      liveNotes.push(`live HTTP probe returned status ${liveProbe.status}`);
    } else if (liveProbe.reachable) {
      liveNotes.push(`live HTTP ${liveProbe.status} reachable`);
    } else if (liveProbe.error && /CERT|SSL|TLS/i.test(liveProbe.error)) {
      livePenalty += 30;
      liveNotes.push(`TLS/SSL certificate error (${liveProbe.error})`);
      liveHighlights.push(liveProbe.error);
    }
  }

  if (rdapRes === null || (!dnsRes.has_mx && !dnsRes.has_a)) {
    if (CACHED_DOMAIN_INTEL[domain]) {
      const cached = CACHED_DOMAIN_INTEL[domain];
      rdapRes = { age_days: cached.age_days, created_date: cached.created_date };
      dnsRes = { has_mx: cached.has_mx, has_a: cached.has_a, mx_records: cached.mx_records };
      offlineFallback = true;
      cachedSnapshot = true;
    } else if (rdapRes === null && !dnsRes.has_mx && !dnsRes.has_a) {
      const totalPenalty = 25 + linkSignals.penalty + livePenalty;
      const allNotes = [...linkSignals.notes, ...liveNotes];
      const extraNotes = allNotes.length > 0 ? ` Signals: ${allNotes.join("; ")}.` : "";
      return {
        check: {
          layer: "Domain & Link Forensics",
          status: totalPenalty >= 35 ? "fail" : "warn",
          title: totalPenalty >= 35
            ? "Unverified Domain & Suspicious Link Signals"
            : "Unverified Domain — Real-Time Check Could Not Resolve",
          evidence: `Live RDAP/DNS lookup for '${domain}' could not verify an active domain.${extraNotes}`,
          highlights: [domain, ...linkSignals.highlights, ...liveHighlights],
        },
        penalty: totalPenalty,
        offlineFallback: true,
        cachedSnapshot: false,
      };
    }
  }

  let penalty = linkSignals.penalty + livePenalty;
  const issues = [];
  const highlights = [...linkSignals.highlights, ...liveHighlights];
  const tld = domain.includes(".") ? `.${domain.split(".").pop()}` : "";

  if (rdapRes && rdapRes.age_days < 90) {
    penalty += 40;
    const agePhrase = `${rdapRes.age_days} days old`;
    issues.push(`Domain ${domain} is ${agePhrase} (RDAP)`);
    highlights.push(domain, agePhrase);
  } else if (rdapRes && rdapRes.age_days > 365) {
    issues.push(`Domain ${domain} is established (${rdapRes.age_days.toLocaleString()} days old, created ${rdapRes.created_date})`);
    highlights.push(domain);
  } else if (rdapRes) {
    issues.push(`Domain ${domain} is ${rdapRes.age_days} days old`);
    highlights.push(domain);
  } else {
    issues.push(`RDAP age unavailable for ${domain}`);
  }

  if (!dnsRes.has_mx && !dnsRes.has_a) {
    penalty += 35;
    issues.push("no valid MX or A DNS records found");
    highlights.push("no valid MX or A DNS records");
  } else if (!dnsRes.has_mx) {
    penalty += 15;
    issues.push("no MX mail-server records found");
    highlights.push("no MX mail-server records");
  } else {
    issues.push(`valid MX records (${dnsRes.mx_records[0]})`);
  }

  if (HIGH_RISK_TLDS.has(tld)) {
    issues.push(`uses high-risk TLD (${tld})`);
    highlights.push(tld);
  }

  if (linkSignals.notes.length > 0) issues.push(...linkSignals.notes);
  if (liveNotes.length > 0) issues.push(...liveNotes);

  let status = "pass";
  let title = "Established Corporate Domain & Safe Link";
  if (penalty >= 35) {
    status = "fail";
    title = "Newly Registered / Suspicious Domain or Link";
  } else if (penalty > 0) {
    status = "warn";
    title = "Domain / Link Verification Warning";
  }

  return {
    check: {
      layer: "Domain & Link Forensics",
      status,
      title,
      evidence: `${issues.join("; ")}.`,
      highlights: [...new Set(highlights)],
    },
    penalty,
    offlineFallback,
    cachedSnapshot,
  };
}

function inspectCompanyIdentity(extracted) {
  const { _malformedIds: malformed, cin, gstin, domain } = extracted;

  if (malformed.length > 0) {
    return {
      check: {
        layer: "Company Identity",
        status: "fail",
        title: "Malformed or Invalid Corporate ID",
        evidence: `Detected invalid registration format: ${malformed.join(", ")}.`,
        highlights: malformed,
      },
      penalty: 30,
    };
  }

  if (cin || gstin) {
    const parts = [];
    const highlights = [];
    if (cin) {
      parts.push(`CIN ${cin}`);
      highlights.push(cin);
    }
    if (gstin) {
      parts.push(`GSTIN ${gstin} (valid state code ${gstin.slice(0, 2)})`);
      highlights.push(gstin);
    }
    return {
      check: {
        layer: "Company Identity",
        status: "pass",
        title: "Valid Corporate Registration Format",
        evidence: `Verified structural format for ${parts.join(" and ")}.`,
        highlights,
      },
      penalty: 0,
    };
  }

  if (FREE_WEBMAIL_PROVIDERS.has(domain)) {
    return {
      check: {
        layer: "Company Identity",
        status: "warn",
        title: "No CIN/GSTIN on Webmail Offer",
        evidence: "No verifiable Indian CIN or GSTIN found alongside free webmail sender.",
        highlights: ["No verifiable Indian CIN or GSTIN"],
      },
      penalty: 10,
    };
  }

  return {
    check: {
      layer: "Company Identity",
      status: "info",
      title: "No CIN or GSTIN Detected",
      evidence: "No Indian Corporate Identification Number (CIN) or GSTIN included in input.",
      highlights: [],
    },
    penalty: 0,
  };
}

function inspectFeesAndUpi(text, upiIds) {
  const safeText = text || "";
  const matchedFees = [];

  for (const pat of FEE_PATTERNS) {
    for (const m of safeText.matchAll(pat)) {
      const start = m.index ?? 0;
      const end = start + m[0].length;
      const prefix = safeText.slice(Math.max(0, start - 45), start);
      const suffix = safeText.slice(end, Math.min(safeText.length, end + 25));
      if (FEE_NEGATION_PREFIX.test(prefix) || FEE_ZERO_SUFFIX.test(suffix)) {
        continue;
      }
      const phrase = m[1].trim();
      if (!matchedFees.some((f) => f.toLowerCase() === phrase.toLowerCase())) {
        matchedFees.push(phrase);
      }
    }
  }

  const matchedUrgency = [];
  for (const pat of URGENCY_PATTERNS) {
    for (const m of safeText.matchAll(pat)) {
      const phrase = m[1].trim();
      if (!matchedUrgency.some((u) => u.toLowerCase() === phrase.toLowerCase())) {
        matchedUrgency.push(phrase);
      }
    }
  }

  let penalty = 0;
  const signals = [];
  const highlights = [];

  if (matchedFees.length > 0) {
    penalty += 45;
    signals.push(`fee demand ('${matchedFees[0]}')`);
    highlights.push(matchedFees[0]);
  }
  if (upiIds.length > 0) {
    penalty += 35;
    signals.push(`personal UPI handle ('${upiIds[0]}')`);
    highlights.push(upiIds[0]);
  }
  if (matchedUrgency.length > 0) {
    penalty += 15;
    signals.push(`urgency coercion ('${matchedUrgency[0]}')`);
    highlights.push(matchedUrgency[0]);
  }

  if (signals.length === 0) {
    return {
      check: {
        layer: "Fee & UPI Trap Scanner",
        status: "pass",
        title: "Zero Upfront Fee or UPI Traps",
        evidence: "No registration/training fees, personal UPI handles, or 24-hour payment coercion detected.",
        highlights: [],
      },
      penalty: 0,
    };
  }

  let title = "Urgency Pressure Tactics Detected";
  let status = "warn";
  if (matchedFees.length > 0 && upiIds.length > 0) {
    title = "Upfront Fee + Personal UPI Handle Detected";
    status = "fail";
  } else if (matchedFees.length > 0 || upiIds.length > 0) {
    title = "Upfront Payment / Personal UPI Signal";
    status = "fail";
  }

  return {
    check: {
      layer: "Fee & UPI Trap Scanner",
      status,
      title,
      evidence: `Matched ${signals.join(", ")}.`,
      highlights,
    },
    penalty,
  };
}

async function runForensicAudit({ text = "", sender_email = null, company_url = null, offer_url = null }) {
  const started = performance.now();

  const extracted = extractEntities(text, sender_email, company_url, offer_url);
  const senderDomain = normalizeDomain(extracted.email);
  const linkSignals = analyzeLinkStructure(extracted.urls, senderDomain);

  const domainRes = await inspectDomainAndLinks(extracted.domain, extracted.urls, linkSignals);
  const identityRes = inspectCompanyIdentity(extracted);
  const feeRes = inspectFeesAndUpi(text, extracted.upi_ids);

  const totalPenalty = domainRes.penalty + identityRes.penalty + feeRes.penalty;
  const score = Math.max(0, Math.min(100, 100 - totalPenalty));

  let verdict = "HIGH-RISK SCAM";
  let verdictStatus = "fail";
  let recommendedAction =
    "Do not pay any fee, click unverified payment links, or share Aadhaar/PAN details.";

  if (score >= 80) {
    verdict = "VERIFIED";
    verdictStatus = "pass";
    recommendedAction =
      "Offer passes deterministic domain, link, identity, and fee checks. Confirm directly via official company channels.";
  } else if (score >= 45) {
    verdict = "SUSPICIOUS — VERIFY MANUALLY";
    verdictStatus = "warn";
    recommendedAction =
      "Do not share sensitive documents or click unverified links yet. Verify the company on MCA/LinkedIn.";
  }

  const verdictCheck = {
    layer: "Plain Trust Score Verdict",
    status: verdictStatus,
    title: `Score ${score}/100 — ${verdict}`,
    evidence: `Base 100 minus ${totalPenalty} penalty pts (Domain/Link -${domainRes.penalty}, Identity -${identityRes.penalty}, Fee/UPI -${feeRes.penalty}).`,
    highlights: [`${score}/100`, verdict],
  };

  const auditTimeMs = Math.max(1, Math.round(performance.now() - started));

  return {
    score,
    verdict,
    audit_time_ms: auditTimeMs,
    offline_fallback: domainRes.offlineFallback,
    cached_snapshot: domainRes.cachedSnapshot,
    extracted: {
      domain: extracted.domain,
      email: extracted.email,
      cin: extracted.cin,
      gstin: extracted.gstin,
      upi_ids: extracted.upi_ids,
      urls: extracted.urls,
    },
    checks: [domainRes.check, identityRes.check, feeRes.check, verdictCheck],
    recommended_action: recommendedAction,
  };
}

module.exports = { runForensicAudit };
