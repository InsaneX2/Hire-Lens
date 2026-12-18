/**
 * Express server for Fake Internship & Job Verifier (Team Innovexa).
 * Serves /public and exposes /api/audit, /api/audit-pdf, /api/demos, /api/health.
 * Hardened for Vercel serverless deployment (4 MB upload limit, security headers, input caps).
 */

const path = require("path");
const express = require("express");
const multer = require("multer");
const pdfParse = require("pdf-parse");

const { DEMO_PRESETS } = require("./demoData");
const { runForensicAudit } = require("./forensics");

const PORT = process.env.PORT || 3000;
const MAX_PDF_BYTES = 4 * 1024 * 1024; // 4 MB (under Vercel Hobby 4.5 MB body limit)
const MAX_TEXT_CHARS = 50000;
const MAX_RATE_LIMIT_ENTRIES = 10000;
const MAX_CONCURRENT_PDF_PER_IP = 2;

const app = express();
app.disable("x-powered-by");
app.set("trust proxy", 1);

function getClientIp(req) {
  return req.ip || req.socket?.remoteAddress || "unknown";
}

function createRateLimiter({ windowMs, maxRequests, message }) {
  const buckets = new Map();

  // Periodically prune expired entries so memory stays bounded
  const cleanupTimer = setInterval(() => {
    const now = Date.now();
    for (const [ip, entry] of buckets) {
      if (now >= entry.resetAt) buckets.delete(ip);
    }
  }, windowMs);
  if (typeof cleanupTimer.unref === "function") cleanupTimer.unref();

  return (req, res, next) => {
    const now = Date.now();
    const ip = getClientIp(req);
    let entry = buckets.get(ip);

    if (!entry || now >= entry.resetAt) {
      if (buckets.size >= MAX_RATE_LIMIT_ENTRIES) {
        for (const [key, val] of buckets) {
          if (now >= val.resetAt) buckets.delete(key);
        }
        if (buckets.size >= MAX_RATE_LIMIT_ENTRIES) {
          const oldestKey = buckets.keys().next().value;
          if (oldestKey !== undefined) buckets.delete(oldestKey);
        }
      }
      entry = { count: 0, resetAt: now + windowMs };
      buckets.set(ip, entry);
    }

    entry.count += 1;
    const remaining = Math.max(0, maxRequests - entry.count);
    const retryAfterSec = Math.max(1, Math.ceil((entry.resetAt - now) / 1000));

    res.setHeader("X-RateLimit-Limit", String(maxRequests));
    res.setHeader("X-RateLimit-Remaining", String(remaining));
    res.setHeader("X-RateLimit-Reset", String(Math.ceil(entry.resetAt / 1000)));

    if (entry.count > maxRequests) {
      res.setHeader("Retry-After", String(retryAfterSec));
      return res.status(429).json({ detail: message });
    }

    return next();
  };
}

const generalApiLimiter = createRateLimiter({
  windowMs: 60 * 1000,
  maxRequests: 60,
  message: "Too many API requests. Please wait a minute before trying again.",
});

const auditLimiter = createRateLimiter({
  windowMs: 60 * 1000,
  maxRequests: 20,
  message: "Rate limit exceeded (max 20 audits per minute). Please wait and try again.",
});

const pdfUploadLimiter = createRateLimiter({
  windowMs: 60 * 1000,
  maxRequests: 5,
  message: "PDF upload limit exceeded (max 5 PDFs per minute). Please wait and try again.",
});

const activePdfUploads = new Map();

function pdfConcurrencyGuard(req, res, next) {
  const ip = getClientIp(req);
  const active = activePdfUploads.get(ip) || 0;
  if (active >= MAX_CONCURRENT_PDF_PER_IP) {
    res.setHeader("Retry-After", "5");
    return res.status(429).json({
      detail: "Too many simultaneous PDF uploads. Please wait for your current upload to finish.",
    });
  }

  activePdfUploads.set(ip, active + 1);
  let released = false;
  const release = () => {
    if (released) return;
    released = true;
    const current = (activePdfUploads.get(ip) || 1) - 1;
    if (current <= 0) activePdfUploads.delete(ip);
    else activePdfUploads.set(ip, current);
  };
  res.on("finish", release);
  res.on("close", release);
  return next();
}

// Security headers middleware
app.use((_req, res, next) => {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
  res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
  res.setHeader(
    "Content-Security-Policy",
    [
      "default-src 'self'",
      "script-src 'self'",
      "style-src 'self' https://fonts.googleapis.com",
      "font-src 'self' https://fonts.gstatic.com",
      "img-src 'self' data:",
      "connect-src 'self'",
      "frame-ancestors 'none'",
      "base-uri 'self'",
      "form-action 'self'",
    ].join("; ")
  );
  next();
});

app.use(express.json({ limit: "256kb" }));

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: MAX_PDF_BYTES },
  fileFilter: (_req, file, cb) => {
    const isPdf =
      file.mimetype === "application/pdf" ||
      (file.originalname && file.originalname.toLowerCase().endsWith(".pdf"));
    if (!isPdf) {
      return cb(new Error("Only .pdf files are supported."));
    }
    return cb(null, true);
  },
});

app.use("/api", generalApiLimiter);

app.get("/api/health", (_req, res) => {
  res.json({ status: "ok", mode: "deterministic" });
});

app.get("/api/demos", (_req, res) => {
  res.json({ demos: Object.values(DEMO_PRESETS) });
});

app.post("/api/audit", auditLimiter, async (req, res) => {
  try {
    const rawText = typeof req.body?.text === "string" ? req.body.text.trim() : "";
    const offerUrl = typeof req.body?.offer_url === "string" ? req.body.offer_url.trim().slice(0, 2048) : "";

    if (!rawText && !offerUrl) {
      return res.status(400).json({ detail: "Please provide offer text or an offer link/URL." });
    }
    if (rawText.length > MAX_TEXT_CHARS) {
      return res.status(413).json({ detail: "Offer text exceeds 50,000 character limit." });
    }

    const result = await runForensicAudit({
      text: rawText,
      offer_url: offerUrl || null,
      sender_email: typeof req.body?.sender_email === "string" ? req.body.sender_email.slice(0, 320) : null,
      company_url: typeof req.body?.company_url === "string" ? req.body.company_url.slice(0, 2048) : null,
    });
    return res.json(result);
  } catch {
    return res.status(500).json({ detail: "Audit failed. Please check your input and try again." });
  }
});

app.post("/api/audit-pdf", pdfUploadLimiter, pdfConcurrencyGuard, (req, res) => {
  upload.single("file")(req, res, async (uploadErr) => {
    if (uploadErr) {
      const status = uploadErr.code === "LIMIT_FILE_SIZE" ? 413 : 400;
      return res.status(status).json({
        detail:
          uploadErr.code === "LIMIT_FILE_SIZE"
            ? "PDF exceeds 4 MB maximum limit."
            : "Invalid PDF upload.",
      });
    }

    if (!req.file || !req.file.buffer) {
      return res.status(400).json({ detail: "Please attach a .pdf file." });
    }

    try {
      const parsed = await pdfParse(req.file.buffer);
      const extractedText = (parsed.text || "").trim().slice(0, MAX_TEXT_CHARS);
      if (!extractedText) {
        return res.status(422).json({
          detail: "No selectable text found in PDF. Please paste the offer text directly.",
        });
      }

      const result = await runForensicAudit({
        text: extractedText,
        sender_email: typeof req.body?.sender_email === "string" ? req.body.sender_email.slice(0, 320) : null,
        company_url: typeof req.body?.company_url === "string" ? req.body.company_url.slice(0, 2048) : null,
      });
      result.pdf_meta = {
        filename: path.basename(req.file.originalname || "offer.pdf"),
        pages: parsed.numpages || 1,
        characters: extractedText.length,
      };
      return res.json(result);
    } catch {
      return res.status(400).json({ detail: "Unable to parse PDF. Ensure it is a valid, unencrypted PDF." });
    }
  });
});

app.use(express.static(path.join(__dirname, "public")));

if (require.main === module) {
  app.listen(PORT, () => {
    console.log(`Team Innovexa Verifier running at http://localhost:${PORT}`);
  });
}

module.exports = app;
