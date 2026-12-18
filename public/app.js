/* Fake Internship & Job Verifier — Vanilla JS Client (Black & White Editorial + Link Verification) */

const OFFLINE_DEMOS = {
  legit: {
    sender_email: "campus.careers@infosys.com",
    company_url: "https://www.infosys.com",
    text:
      "Subject: Official Offer of Internship — Software Engineering Intern (Summer 2026)\n\n" +
      "Dear Candidate,\n\n" +
      "Congratulations! Following your technical interviews with our engineering panel, " +
      "Infosys Limited (CIN: L85110KA1981PLC013115 | GSTIN: 29AAACI4798L1Z9) is pleased to " +
      "offer you the position of Software Engineering Intern at our Bengaluru Development Center.\n\n" +
      "Compensation & Terms:\n" +
      "- Monthly Stipend: ₹25,000 per month\n" +
      "- Duration: 12 Weeks (May 2026 – July 2026)\n" +
      "- Onboarding & Training Fee: ₹0 (Infosys never charges any registration, training, or deposit fee)\n\n" +
      "Please review the attached formal agreement and accept via our official careers portal " +
      "at https://www.infosys.com/careers within 7 business days.\n\n" +
      "Regards,\nTalent Acquisition Team\nInfosys Limited | campus.careers@infosys.com",
    fallbackResult: {
      score: 100,
      verdict: "VERIFIED",
      audit_time_ms: 14,
      offline_fallback: true,
      cached_snapshot: true,
      extracted: {
        domain: "infosys.com",
        email: "campus.careers@infosys.com",
        cin: "L85110KA1981PLC013115",
        gstin: "29AAACI4798L1Z9",
        upi_ids: [],
        urls: ["https://www.infosys.com/careers"],
      },
      checks: [
        {
          layer: "Domain & Link Forensics",
          status: "pass",
          title: "Established Corporate Domain & Safe Link",
          evidence: "Domain infosys.com is established (12,410 days old, created 1992-07-02); valid MX records (mxa-002e2301.gslb.pphosted.com).",
          highlights: ["infosys.com"],
        },
        {
          layer: "Company Identity",
          status: "pass",
          title: "Valid Corporate Registration Format",
          evidence: "Verified structural format for CIN L85110KA1981PLC013115 and GSTIN 29AAACI4798L1Z9 (valid state code 29).",
          highlights: ["L85110KA1981PLC013115", "29AAACI4798L1Z9"],
        },
        {
          layer: "Fee & UPI Trap Scanner",
          status: "pass",
          title: "Zero Upfront Fee or UPI Traps",
          evidence: "No registration/training fees, personal UPI handles, or 24-hour payment coercion detected.",
          highlights: [],
        },
        {
          layer: "Plain Trust Score Verdict",
          status: "pass",
          title: "Score 100/100 — VERIFIED",
          evidence: "Base 100 minus 0 penalty pts (Domain/Link -0, Identity -0, Fee/UPI -0).",
          highlights: ["100/100", "VERIFIED"],
        },
      ],
      recommended_action: "Offer passes deterministic domain, link, identity, and fee checks. Confirm directly via official company channels.",
    },
  },
  suspicious: {
    sender_email: "hiring.nexatech@gmail.com",
    company_url: "",
    text:
      "Subject: Internship Selection — Frontend Developer Intern at NexaTech Labs\n\n" +
      "Hi there,\n\n" +
      "Thanks for submitting your portfolio and completing the take-home assignment. " +
      "We would love to bring you on board as a Frontend Developer Intern at NexaTech Labs.\n\n" +
      "Details:\n" +
      "- Role: Frontend Developer Intern (Remote)\n" +
      "- Stipend: ₹8,000/month\n" +
      "- Duration: 2 Months\n" +
      "- Note: No fees or deposits are required to join.\n\n" +
      "Reply to this email with your preferred start date and GitHub handle so we can " +
      "schedule an introductory call with the founders.\n\n" +
      "Best,\nRohan Verma\nCo-Founder, NexaTech Labs\nhiring.nexatech@gmail.com",
    fallbackResult: {
      score: 70,
      verdict: "SUSPICIOUS — VERIFY MANUALLY",
      audit_time_ms: 9,
      offline_fallback: true,
      cached_snapshot: true,
      extracted: {
        domain: "gmail.com",
        email: "hiring.nexatech@gmail.com",
        cin: null,
        gstin: null,
        upi_ids: [],
        urls: [],
      },
      checks: [
        {
          layer: "Domain & Link Forensics",
          status: "warn",
          title: "Free Webmail Provider (gmail.com)",
          evidence: "Offer uses free webmail 'gmail.com' instead of a verified corporate domain.",
          highlights: ["gmail.com"],
        },
        {
          layer: "Company Identity",
          status: "warn",
          title: "No CIN/GSTIN on Webmail Offer",
          evidence: "No verifiable Indian CIN or GSTIN found alongside free webmail sender.",
          highlights: ["No verifiable Indian CIN or GSTIN"],
        },
        {
          layer: "Fee & UPI Trap Scanner",
          status: "pass",
          title: "Zero Upfront Fee or UPI Traps",
          evidence: "No registration/training fees, personal UPI handles, or 24-hour payment coercion detected.",
          highlights: [],
        },
        {
          layer: "Plain Trust Score Verdict",
          status: "warn",
          title: "Score 70/100 — SUSPICIOUS — VERIFY MANUALLY",
          evidence: "Base 100 minus 30 penalty pts (Domain/Link -20, Identity -10, Fee/UPI -0).",
          highlights: ["70/100", "SUSPICIOUS — VERIFY MANUALLY"],
        },
      ],
      recommended_action: "Do not share sensitive documents or click unverified links yet. Verify the company on MCA/LinkedIn.",
    },
  },
  scam: {
    sender_email: "hr@tcs-intern-portal.xyz",
    company_url: "https://tcs-intern-portal.xyz",
    text:
      "URGENT: FINAL SELECTION LETTER — TCS REMOTE DATA SCIENCE INTERNSHIP 2026\n\n" +
      "Dear Student,\n\n" +
      "You have been shortlisted for the Remote Data Science Internship Program. " +
      "Stipend offered is ₹35,000/month with Work From Home laptop provided.\n\n" +
      "MANDATORY STEP TO CONFIRM SEAT:\n" +
      "Pay ₹1,499 registration fee and training certificate charge to confirm your " +
      "onboarding slot. Send payment via UPI to internpay2026@ybl and share the " +
      "screenshot on WhatsApp only.\n\n" +
      "WARNING: You must pay within 24 hours or your slot will be cancelled automatically.\n\n" +
      "Regards,\nHR Desk — hr@tcs-intern-portal.xyz\nPortal: https://tcs-intern-portal.xyz",
    fallbackResult: {
      score: 0,
      verdict: "HIGH-RISK SCAM",
      audit_time_ms: 12,
      offline_fallback: true,
      cached_snapshot: true,
      extracted: {
        domain: "tcs-intern-portal.xyz",
        email: "hr@tcs-intern-portal.xyz",
        cin: null,
        gstin: null,
        upi_ids: ["internpay2026@ybl"],
        urls: ["https://tcs-intern-portal.xyz"],
      },
      checks: [
        {
          layer: "Domain & Link Forensics",
          status: "fail",
          title: "Newly Registered / Suspicious Domain or Link",
          evidence: "Domain tcs-intern-portal.xyz is 9 days old (RDAP); no valid MX mail-server records found; uses high-risk TLD (.xyz).",
          highlights: ["tcs-intern-portal.xyz", "9 days old", ".xyz"],
        },
        {
          layer: "Company Identity",
          status: "info",
          title: "No CIN or GSTIN Detected",
          evidence: "No Indian Corporate Identification Number (CIN) or GSTIN included in input.",
          highlights: [],
        },
        {
          layer: "Fee & UPI Trap Scanner",
          status: "fail",
          title: "Upfront Fee + Personal UPI Handle Detected",
          evidence: "Matched fee demand ('registration fee'), personal UPI handle ('internpay2026@ybl'), urgency coercion ('pay within 24 hours').",
          highlights: ["registration fee", "internpay2026@ybl", "pay within 24 hours"],
        },
        {
          layer: "Plain Trust Score Verdict",
          status: "fail",
          title: "Score 0/100 — HIGH-RISK SCAM",
          evidence: "Base 100 minus 150 penalty pts (Domain/Link -55, Identity -0, Fee/UPI -95).",
          highlights: ["0/100", "HIGH-RISK SCAM"],
        },
      ],
      recommended_action: "Do not pay any fee, click unverified payment links, or share Aadhaar/PAN details.",
    },
  },
};

const MAX_PDF_BYTES = 4 * 1024 * 1024;

// Views & Navigation
const homeView = document.getElementById("home-view");
const scannerView = document.getElementById("scanner-view");
const homeNav = document.getElementById("home-nav");
const backHomeBtn = document.getElementById("back-home-btn");
const navGetStartedBtn = document.getElementById("nav-get-started-btn");
const heroGetStartedBtn = document.getElementById("hero-get-started-btn");
const heroDemoBtn = document.getElementById("hero-demo-btn");
const bottomGetStartedBtn = document.getElementById("bottom-get-started-btn");
const brandHomeBtn = document.getElementById("brand-home-btn");
const themeToggleBtn = document.getElementById("theme-toggle-btn");
const themeIconMoon = document.getElementById("theme-icon-moon");
const themeIconSun = document.getElementById("theme-icon-sun");

// Light / Dark Theme Toggle (icon-only in top-right corner; in-memory only)
function applyTheme(isDark) {
  document.documentElement.setAttribute("data-theme", isDark ? "dark" : "light");
  if (themeToggleBtn) {
    themeToggleBtn.setAttribute("aria-pressed", String(isDark));
    themeToggleBtn.setAttribute("aria-label", isDark ? "Switch to light mode" : "Switch to dark mode");
  }
  if (themeIconMoon) themeIconMoon.classList.toggle("hidden", isDark);
  if (themeIconSun) themeIconSun.classList.toggle("hidden", !isDark);
}

themeToggleBtn?.addEventListener("click", () => {
  const isCurrentlyDark = document.documentElement.getAttribute("data-theme") === "dark";
  applyTheme(!isCurrentlyDark);
});

// Scanner Tabs & Inputs
const tabText = document.getElementById("tab-text");
const tabLink = document.getElementById("tab-link");
const tabPdf = document.getElementById("tab-pdf");
const panelText = document.getElementById("panel-text");
const panelLink = document.getElementById("panel-link");
const panelPdf = document.getElementById("panel-pdf");

const offerTextEl = document.getElementById("offer-text");
const offerUrlEl = document.getElementById("offer-url");
const linkContextEl = document.getElementById("link-context");
const senderEmailEl = document.getElementById("sender-email");
const companyUrlEl = document.getElementById("company-url");
const pdfDropZone = document.getElementById("pdf-drop-zone");
const pdfInput = document.getElementById("pdf-file-input");
const pdfFileLabel = document.getElementById("pdf-file-label");
const formConsentEl = document.getElementById("form-consent");

const auditForm = document.getElementById("audit-form");
const runAuditBtn = document.getElementById("run-audit-btn");
const clearBtn = document.getElementById("clear-btn");
const inputError = document.getElementById("input-error");

// Report Elements
const statusDot = document.getElementById("status-dot");
const statusText = document.getElementById("status-text");
const snapshotBadge = document.getElementById("snapshot-badge");
const auditTimeBadge = document.getElementById("audit-time-badge");
const scanningIndicator = document.getElementById("scanning-indicator");
const reportEmpty = document.getElementById("report-empty");
const reportContent = document.getElementById("report-content");

const verdictBanner = document.getElementById("verdict-banner");
const scoreDivider = document.getElementById("score-divider");
const scoreCaption = document.getElementById("score-caption");
const scoreValue = document.getElementById("score-value");
const scoreDenom = document.getElementById("score-denom");
const scoreProgressBar = document.getElementById("score-progressbar");
const scoreMeterFill = document.getElementById("score-meter-fill");
const verdictPill = document.getElementById("verdict-pill");

const entDomain = document.getElementById("ent-domain");
const entEmail = document.getElementById("ent-email");
const entCorpId = document.getElementById("ent-corp-id");
const entUpi = document.getElementById("ent-upi");
const entLinks = document.getElementById("ent-links");
const checksList = document.getElementById("checks-list");
const recommendedAction = document.getElementById("recommended-action");

let activeMode = "text"; // "text" | "link" | "pdf"
let selectedPdfFile = null;
let activePresetKey = null;
let currentView = "home";

function showView(viewName, updateHash = true, shouldScrollTop = true) {
  const isScanner = viewName === "scanner";
  const viewChanged = currentView !== viewName;
  currentView = viewName;

  homeView.classList.toggle("hidden", isScanner);
  scannerView.classList.toggle("hidden", !isScanner);
  scannerView.classList.toggle("grid", isScanner);

  homeNav.classList.toggle("hidden", isScanner);
  homeNav.classList.toggle("md:flex", !isScanner);
  navGetStartedBtn?.classList.toggle("hidden", isScanner);
  backHomeBtn.classList.toggle("hidden", !isScanner);

  if (updateHash) {
    window.location.hash = isScanner ? "#scanner" : "#home";
  }
  if (shouldScrollTop && viewChanged) {
    window.scrollTo({ top: 0, behavior: "smooth" });
  }
}

function syncViewFromHash() {
  const hash = window.location.hash;
  if (hash === "#scanner") {
    showView("scanner", false, true);
  } else {
    const isSectionAnchor = hash === "#engine-section" || hash === "#resources-section" || hash === "#faq-section";
    showView("home", false, !isSectionAnchor);
  }
}

window.addEventListener("hashchange", syncViewFromHash);
syncViewFromHash();

[navGetStartedBtn, heroGetStartedBtn, bottomGetStartedBtn].forEach((btn) => {
  btn?.addEventListener("click", () => showView("scanner"));
});

[backHomeBtn, brandHomeBtn].forEach((btn) => {
  btn?.addEventListener("click", () => showView("home"));
});

heroDemoBtn?.addEventListener("click", () => {
  showView("scanner");
  loadAndRunPreset("scam");
});

function setError(message) {
  if (!message) {
    inputError.textContent = "";
    inputError.classList.add("hidden");
    return;
  }
  inputError.textContent = message;
  inputError.classList.remove("hidden");
}

const ACTIVE_TAB_CLASS =
  "tab-btn inline-flex items-center gap-1.5 px-3 py-2 text-[13px] font-semibold text-ink bg-white border border-ink border-b-white rounded-t-sm -mb-px focus-visible:outline-2 focus-visible:outline-ink focus-visible:outline-offset-2 transition-colors";
const INACTIVE_TAB_CLASS =
  "tab-btn inline-flex items-center gap-1.5 px-3 py-2 text-[13px] font-medium text-slateMuted bg-transparent border border-transparent rounded-t-sm -mb-px hover:text-ink focus-visible:outline-2 focus-visible:outline-ink focus-visible:outline-offset-2 transition-colors";

function switchTab(mode) {
  activeMode = mode;
  setError("");

  const tabs = [
    { key: "text", btn: tabText, panel: panelText },
    { key: "link", btn: tabLink, panel: panelLink },
    { key: "pdf", btn: tabPdf, panel: panelPdf },
  ];

  tabs.forEach(({ key, btn, panel }) => {
    const isActive = key === mode;
    btn.setAttribute("aria-selected", String(isActive));
    btn.tabIndex = isActive ? 0 : -1;
    btn.className = isActive ? ACTIVE_TAB_CLASS : INACTIVE_TAB_CLASS;
    panel.classList.toggle("hidden", !isActive);
  });
}

tabText.addEventListener("click", () => switchTab("text"));
tabLink.addEventListener("click", () => switchTab("link"));
tabPdf.addEventListener("click", () => switchTab("pdf"));

const tabOrder = ["text", "link", "pdf"];
const tabMap = { text: tabText, link: tabLink, pdf: tabPdf };
[tabText, tabLink, tabPdf].forEach((tab) => {
  tab.addEventListener("keydown", (e) => {
    if (e.key === "ArrowRight" || e.key === "ArrowLeft") {
      e.preventDefault();
      const idx = tabOrder.indexOf(activeMode);
      const nextIdx = e.key === "ArrowRight" ? (idx + 1) % tabOrder.length : (idx - 1 + tabOrder.length) % tabOrder.length;
      const nextMode = tabOrder[nextIdx];
      switchTab(nextMode);
      tabMap[nextMode].focus();
    }
  });
});

function handlePdfSelection(file) {
  setError("");
  if (!file) return;
  if (!file.name.toLowerCase().endsWith(".pdf")) {
    setError("Only .pdf offer letters are supported.");
    return;
  }
  if (file.size > MAX_PDF_BYTES) {
    setError("Selected PDF exceeds the 4 MB limit.");
    return;
  }
  selectedPdfFile = file;
  const sizeKb = Math.max(1, Math.round(file.size / 1024));
  pdfFileLabel.textContent = `${file.name} (${sizeKb} KB) — ready to audit`;
}

pdfDropZone.addEventListener("click", () => pdfInput.click());
pdfDropZone.addEventListener("keydown", (e) => {
  if (e.key === "Enter" || e.key === " ") {
    e.preventDefault();
    pdfInput.click();
  }
});

pdfInput.addEventListener("change", (e) => {
  if (e.target.files && e.target.files[0]) {
    handlePdfSelection(e.target.files[0]);
  }
});

pdfDropZone.addEventListener("dragover", (e) => {
  e.preventDefault();
  pdfDropZone.classList.add("bg-neutral-200");
});

pdfDropZone.addEventListener("dragleave", () => {
  pdfDropZone.classList.remove("bg-neutral-200");
});

pdfDropZone.addEventListener("drop", (e) => {
  e.preventDefault();
  pdfDropZone.classList.remove("bg-neutral-200");
  if (e.dataTransfer.files && e.dataTransfer.files[0]) {
    handlePdfSelection(e.dataTransfer.files[0]);
  }
});

function createStatusIcon(status) {
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("fill", "none");
  svg.setAttribute("stroke", "currentColor");
  svg.setAttribute("stroke-width", "1.75");
  svg.setAttribute("class", "w-3.5 h-3.5");
  svg.setAttribute("aria-hidden", "true");

  if (status === "pass") {
    const poly = document.createElementNS("http://www.w3.org/2000/svg", "polyline");
    poly.setAttribute("points", "20 6 9 17 4 12");
    svg.appendChild(poly);
  } else if (status === "warn") {
    const path = document.createElementNS("http://www.w3.org/2000/svg", "path");
    path.setAttribute("d", "M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z");
    const l1 = document.createElementNS("http://www.w3.org/2000/svg", "line");
    l1.setAttribute("x1", "12"); l1.setAttribute("y1", "9"); l1.setAttribute("x2", "12"); l1.setAttribute("y2", "13");
    const l2 = document.createElementNS("http://www.w3.org/2000/svg", "line");
    l2.setAttribute("x1", "12"); l2.setAttribute("y1", "17"); l2.setAttribute("x2", "12.01"); l2.setAttribute("y2", "17");
    svg.append(path, l1, l2);
  } else if (status === "fail") {
    const c = document.createElementNS("http://www.w3.org/2000/svg", "circle");
    c.setAttribute("cx", "12"); c.setAttribute("cy", "12"); c.setAttribute("r", "10");
    const l1 = document.createElementNS("http://www.w3.org/2000/svg", "line");
    l1.setAttribute("x1", "15"); l1.setAttribute("y1", "9"); l1.setAttribute("x2", "9"); l1.setAttribute("y2", "15");
    const l2 = document.createElementNS("http://www.w3.org/2000/svg", "line");
    l2.setAttribute("x1", "9"); l2.setAttribute("y1", "9"); l2.setAttribute("x2", "15"); l2.setAttribute("y2", "15");
    svg.append(c, l1, l2);
  } else {
    const c = document.createElementNS("http://www.w3.org/2000/svg", "circle");
    c.setAttribute("cx", "12"); c.setAttribute("cy", "12"); c.setAttribute("r", "10");
    const l1 = document.createElementNS("http://www.w3.org/2000/svg", "line");
    l1.setAttribute("x1", "12"); l1.setAttribute("y1", "16"); l1.setAttribute("x2", "12"); l1.setAttribute("y2", "12");
    const l2 = document.createElementNS("http://www.w3.org/2000/svg", "line");
    l2.setAttribute("x1", "12"); l2.setAttribute("y1", "8"); l2.setAttribute("x2", "12.01"); l2.setAttribute("y2", "8");
    svg.append(c, l1, l2);
  }
  return svg;
}

function appendHighlightedEvidence(container, text, highlights, status) {
  if (!highlights || highlights.length === 0) {
    container.textContent = text;
    return;
  }

  const escaped = highlights
    .filter(Boolean)
    .map((h) => h.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"));

  if (escaped.length === 0) {
    container.textContent = text;
    return;
  }

  const regex = new RegExp(`(${escaped.join("|")})`, "gi");
  const parts = text.split(regex);
  const hlClass =
    status === "pass"
      ? "evidence-highlight evidence-highlight--pass"
      : status === "warn"
      ? "evidence-highlight evidence-highlight--warn"
      : "evidence-highlight";

  parts.forEach((part) => {
    if (!part) return;
    const isMatch = highlights.some((h) => h.toLowerCase() === part.toLowerCase());
    if (isMatch) {
      const mark = document.createElement("mark");
      mark.className = hlClass;
      mark.textContent = part;
      container.appendChild(mark);
    } else {
      container.appendChild(document.createTextNode(part));
    }
  });
}

function animateScore(targetScore) {
  const duration = 450;
  const startTime = performance.now();

  scoreMeterFill.style.width = "0%";
  requestAnimationFrame(() => {
    scoreMeterFill.style.width = `${targetScore}%`;
  });

  function step(now) {
    const progress = Math.min(1, (now - startTime) / duration);
    scoreValue.textContent = String(Math.round(targetScore * progress));
    if (progress < 1) {
      requestAnimationFrame(step);
    }
  }
  requestAnimationFrame(step);
}

function renderReport(data) {
  reportEmpty.classList.add("hidden");
  reportContent.classList.remove("hidden");

  const score = Number(data.score ?? 0);
  let tier = "fail";
  if (score >= 80) tier = "pass";
  else if (score >= 45) tier = "warn";

  // Tricolor Verdict Styles (India Green Verified / Saffron Suspicious / Crimson Scam)
  if (tier === "fail") {
    verdictBanner.className = "flex flex-col sm:flex-row sm:items-center gap-6 p-5 border border-scam-border rounded-sm bg-scam-tint";
    scoreDivider.className = "sm:pr-6 sm:border-r border-scam-border shrink-0";
    scoreCaption.className = "block font-mono text-[11px] uppercase tracking-wider text-slateMuted";
    scoreValue.className = "text-[40px] font-semibold leading-none text-scam";
    scoreDenom.className = "text-sm text-slateMuted";
    verdictPill.className = "font-mono text-[13px] font-semibold tracking-wider uppercase text-scam";
    scoreProgressBar.className = "w-full h-2.5 bg-neutral-200 rounded-sm overflow-hidden";
    scoreMeterFill.className = "h-full w-0 bg-scam rounded-sm transition-all duration-500 ease-out";
  } else if (tier === "warn") {
    verdictBanner.className = "flex flex-col sm:flex-row sm:items-center gap-6 p-5 border border-saffron-border rounded-sm bg-saffron-tint";
    scoreDivider.className = "sm:pr-6 sm:border-r border-saffron-border shrink-0";
    scoreCaption.className = "block font-mono text-[11px] uppercase tracking-wider text-slateMuted";
    scoreValue.className = "text-[40px] font-semibold leading-none text-saffron-dark";
    scoreDenom.className = "text-sm text-slateMuted";
    verdictPill.className = "font-mono text-[13px] font-semibold tracking-wider uppercase text-saffron-dark";
    scoreProgressBar.className = "w-full h-2.5 bg-neutral-200 rounded-sm overflow-hidden";
    scoreMeterFill.className = "h-full w-0 bg-[#FF9933] rounded-sm transition-all duration-500 ease-out";
  } else {
    verdictBanner.className = "flex flex-col sm:flex-row sm:items-center gap-6 p-5 border border-indiaGreen-border rounded-sm bg-indiaGreen-tint";
    scoreDivider.className = "sm:pr-6 sm:border-r border-indiaGreen-border shrink-0";
    scoreCaption.className = "block font-mono text-[11px] uppercase tracking-wider text-slateMuted";
    scoreValue.className = "text-[40px] font-semibold leading-none text-indiaGreen-dark";
    scoreDenom.className = "text-sm text-slateMuted";
    verdictPill.className = "font-mono text-[13px] font-semibold tracking-wider uppercase text-indiaGreen-dark";
    scoreProgressBar.className = "w-full h-2.5 bg-neutral-200 rounded-sm overflow-hidden";
    scoreMeterFill.className = "h-full w-0 bg-[#138808] rounded-sm transition-all duration-500 ease-out";
  }

  verdictPill.textContent = data.verdict || "UNKNOWN";
  scoreProgressBar.setAttribute("aria-valuenow", String(score));
  animateScore(score);

  auditTimeBadge.textContent = `${data.audit_time_ms ?? 0} ms`;
  auditTimeBadge.classList.remove("hidden");

  if (data.cached_snapshot || data.offline_fallback) {
    snapshotBadge.textContent = data.cached_snapshot
      ? "Cached Demo Snapshot"
      : "Offline Text Audit";
    snapshotBadge.classList.remove("hidden");
  } else {
    snapshotBadge.classList.add("hidden");
  }

  const ext = data.extracted || {};
  entDomain.textContent = ext.domain || "—";
  entEmail.textContent = ext.email || "—";
  entCorpId.textContent = ext.cin || ext.gstin || "None";
  entUpi.textContent =
    Array.isArray(ext.upi_ids) && ext.upi_ids.length > 0
      ? ext.upi_ids.join(", ")
      : "None";
  entLinks.textContent =
    Array.isArray(ext.urls) && ext.urls.length > 0
      ? `${ext.urls.length} (${ext.urls[0].replace(/^https?:\/\//, "")})`
      : "None";

  const iconWrapClasses = {
    pass: "flex items-center justify-center w-6 h-6 rounded-sm mt-0.5 text-indiaGreen-dark bg-indiaGreen-tint border border-indiaGreen-border",
    warn: "flex items-center justify-center w-6 h-6 rounded-sm mt-0.5 text-saffron-dark bg-saffron-tint border border-saffron-border",
    fail: "flex items-center justify-center w-6 h-6 rounded-sm mt-0.5 text-scam bg-scam-tint border border-scam-border",
    info: "flex items-center justify-center w-6 h-6 rounded-sm mt-0.5 text-slateMuted bg-paper border border-hairline",
  };

  checksList.innerHTML = "";
  (data.checks || []).forEach((check) => {
    const status = check.status || "info";
    const row = document.createElement("div");
    row.className = "grid grid-cols-[24px_1fr] sm:grid-cols-[24px_165px_1fr] gap-3.5 items-start px-4 py-3.5 hover:bg-paper transition-colors";
    row.setAttribute("role", "listitem");

    const iconWrap = document.createElement("div");
    iconWrap.className = iconWrapClasses[status] || iconWrapClasses.info;
    iconWrap.appendChild(createStatusIcon(status));

    const layerEl = document.createElement("div");
    layerEl.className = "font-mono text-[11.5px] font-semibold text-ink pt-0.5";
    layerEl.textContent = check.layer || "";

    const bodyEl = document.createElement("div");
    bodyEl.className = "col-start-2 sm:col-start-auto";

    const titleEl = document.createElement("h3");
    titleEl.className = "text-sm font-semibold text-ink mb-0.5";
    titleEl.textContent = check.title || "";

    const evEl = document.createElement("p");
    evEl.className = "text-[13px] text-slateMuted leading-snug m-0";
    appendHighlightedEvidence(evEl, check.evidence || "", check.highlights || [], status);

    bodyEl.append(titleEl, evEl);
    row.append(iconWrap, layerEl, bodyEl);
    checksList.appendChild(row);
  });

  recommendedAction.textContent = data.recommended_action || "";
}

async function runScanningAnimation() {
  scanningIndicator.classList.remove("hidden");
  scanningIndicator.classList.add("grid");
  const steps = Array.from(scanningIndicator.querySelectorAll(".scan-step"));
  steps.forEach((s) => s.classList.remove("text-white", "font-semibold", "border-ink", "bg-ink"));

  for (let i = 0; i < steps.length; i++) {
    steps[i].classList.add("text-white", "font-semibold", "border-[#138808]", "bg-[#138808]");
    await new Promise((r) => setTimeout(r, 75));
  }
}

function setOfflineIndicator(isOffline) {
  if (isOffline) {
    statusDot.className = "w-2 h-2 rounded-full bg-[#FF9933]";
    statusText.textContent = "Offline Fallback • Local Mode";
  } else {
    statusDot.className = "w-2 h-2 rounded-full bg-[#138808]";
    statusText.textContent = "Engine Ready • Deterministic Mode";
  }
}

function runLocalOfflineAudit(text, senderEmail, offerUrl) {
  const combined = `${text || ""} ${offerUrl || ""}`.trim();
  const emailMatch = combined.match(/\b[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}\b/);
  const email = (senderEmail || "").trim() || (emailMatch ? emailMatch[0] : null);
  let domain = email ? email.split("@")[1].toLowerCase() : null;
  if (!domain && offerUrl) {
    try {
      domain = new URL(/^https?:\/\//i.test(offerUrl) ? offerUrl : `https://${offerUrl}`).hostname.replace(/^www\./, "");
    } catch {
      domain = null;
    }
  }
  const cinMatch = combined.match(/\b[LU][0-9]{5}[A-Z]{2}[0-9]{4}[A-Z]{3}[0-9]{6}\b/);
  const upiMatches = combined.match(/\b[a-zA-Z0-9.\-_]{2,}@(?:ybl|okaxis|okicici|okhdfcbank|paytm|ibl|axl)\b/gi) || [];
  const hasFee = /(?:registration\s+fee|training\s+fee|security\s+deposit|certificate\s+charge|pay\s*₹\s*[1-9])/i.test(combined)
    && !/(?:no\s+fees|₹\s*0|never\s+charges)/i.test(combined);

  let score = 100;
  if (domain === "gmail.com" || domain === "yahoo.com") score -= 30;
  else if (domain) score -= 25; // unverified domain offline
  if (domain && /\.(?:test|example|invalid|localhost|local)$/i.test(domain)) score -= 40;
  if (domain && /(?:secure|verify|account|login|signin|auth|confirm)/i.test(domain) && domain.includes("-")) score -= 25;
  if (/\bhttp:\/\//i.test(combined)) score -= 15;
  if (/(?:\/login|\/verify|\/auth|token=|session=|otp=)/i.test(combined)) score -= 20;
  if (hasFee) score -= 45;
  if (upiMatches.length > 0) score -= 35;
  score = Math.max(0, score);

  const verdict = score >= 80 ? "VERIFIED" : score >= 45 ? "SUSPICIOUS — VERIFY MANUALLY" : "HIGH-RISK SCAM";
  const tier = score >= 80 ? "pass" : score >= 45 ? "warn" : "fail";

  return {
    score,
    verdict,
    audit_time_ms: 8,
    offline_fallback: true,
    cached_snapshot: false,
    extracted: { domain, email, cin: cinMatch ? cinMatch[0] : null, gstin: null, upi_ids: upiMatches, urls: offerUrl ? [offerUrl] : [] },
    checks: [
      {
        layer: "Domain & Link Forensics",
        status: domain ? "info" : "warn",
        title: domain ? "Network Unavailable — Offline Text & Link Audit Completed" : "No Domain or Link Provided",
        evidence: domain ? `Offline mode active for ${domain}.` : "No domain found in input.",
        highlights: domain ? [domain] : [],
      },
      {
        layer: "Company Identity",
        status: cinMatch ? "pass" : "info",
        title: cinMatch ? "Valid Corporate Registration Format" : "No CIN or GSTIN Detected",
        evidence: cinMatch ? `Verified CIN ${cinMatch[0]}.` : "No CIN/GSTIN found in input.",
        highlights: cinMatch ? [cinMatch[0]] : [],
      },
      {
        layer: "Fee & UPI Trap Scanner",
        status: hasFee || upiMatches.length ? "fail" : "pass",
        title: hasFee || upiMatches.length ? "Upfront Fee / UPI Signal Detected" : "Zero Upfront Fee or UPI Traps",
        evidence: hasFee || upiMatches.length ? "Suspicious fee demand or personal UPI handle matched." : "No upfront fees or UPI handles detected.",
        highlights: upiMatches,
      },
      {
        layer: "Plain Trust Score Verdict",
        status: tier,
        title: `Score ${score}/100 — ${verdict}`,
        evidence: "Computed locally via deterministic offline fallback.",
        highlights: [`${score}/100`, verdict],
      },
    ],
    recommended_action: score < 45
      ? "Do not pay any fee, click unverified payment links, or share Aadhaar/PAN details."
      : "Verify the recruiter independently before sharing documents.",
  };
}

async function executeAudit() {
  setError("");
  const senderEmail = senderEmailEl.value.trim();
  const companyUrl = companyUrlEl.value.trim();
  const offerUrl = offerUrlEl.value.trim();
  const textPayload = activeMode === "link" ? linkContextEl.value.trim() : offerTextEl.value.trim();

  if (activeMode === "text" && !textPayload) {
    setError("Please paste an offer letter or select one of the demo presets above.");
    return;
  }
  if (activeMode === "link" && !offerUrl) {
    setError("Please paste the offer or application link/URL from the email or message.");
    offerUrlEl.focus();
    return;
  }
  if (activeMode === "pdf" && !selectedPdfFile) {
    setError("Please choose or drop a .pdf offer letter (max 4 MB).");
    return;
  }
  if (!formConsentEl.checked) {
    setError("Please check the consent box to confirm temporary in-memory processing before running the audit.");
    formConsentEl.focus();
    return;
  }

  runAuditBtn.disabled = true;
  const animPromise = runScanningAnimation();

  try {
    let response;
    if (activeMode === "text" || activeMode === "link") {
      response = await fetch("/api/audit", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          text: textPayload,
          offer_url: activeMode === "link" ? offerUrl : null,
          sender_email: senderEmail || null,
          company_url: companyUrl || null,
        }),
      });
    } else {
      const formData = new FormData();
      formData.append("file", selectedPdfFile);
      if (senderEmail) formData.append("sender_email", senderEmail);
      if (companyUrl) formData.append("company_url", companyUrl);

      response = await fetch("/api/audit-pdf", {
        method: "POST",
        body: formData,
      });
    }

    await animPromise;

    if (!response.ok) {
      const errData = await response.json().catch(() => ({}));
      throw new Error(errData.detail || `Server returned ${response.status}`);
    }

    const result = await response.json();
    setOfflineIndicator(false);
    renderReport(result);
  } catch (err) {
    await animPromise;
    if (activeMode === "text" || activeMode === "link") {
      setOfflineIndicator(true);
      if (activePresetKey && OFFLINE_DEMOS[activePresetKey]) {
        renderReport(OFFLINE_DEMOS[activePresetKey].fallbackResult);
      } else {
        renderReport(runLocalOfflineAudit(textPayload, senderEmail, offerUrl));
      }
    } else {
      setError(err.message || "Unable to process PDF. Ensure the Express server is running.");
    }
  } finally {
    scanningIndicator.classList.add("hidden");
    scanningIndicator.classList.remove("grid");
    runAuditBtn.disabled = false;
  }
}

function loadAndRunPreset(key) {
  const preset = OFFLINE_DEMOS[key];
  if (!preset) return;

  activePresetKey = key;
  document.querySelectorAll(".preset-btn").forEach((b) => {
    const selected = b.dataset.preset === key;
    b.classList.toggle("border-ink", selected);
    b.classList.toggle("bg-white", selected);
    b.classList.toggle("font-semibold", selected);
  });

  switchTab("text");
  offerTextEl.value = preset.text;
  senderEmailEl.value = preset.sender_email;
  companyUrlEl.value = preset.company_url;
  formConsentEl.checked = true;
  executeAudit();
}

auditForm.addEventListener("submit", (e) => {
  e.preventDefault();
  executeAudit();
});

document.querySelectorAll(".preset-btn").forEach((btn) => {
  btn.addEventListener("click", () => loadAndRunPreset(btn.dataset.preset));
});

offerTextEl.addEventListener("input", () => {
  activePresetKey = null;
  document.querySelectorAll(".preset-btn").forEach((b) => {
    b.classList.remove("border-ink", "bg-white", "font-semibold");
  });
});

clearBtn.addEventListener("click", () => {
  activePresetKey = null;
  document.querySelectorAll(".preset-btn").forEach((b) => {
    b.classList.remove("border-ink", "bg-white", "font-semibold");
  });
  offerTextEl.value = "";
  offerUrlEl.value = "";
  linkContextEl.value = "";
  senderEmailEl.value = "";
  companyUrlEl.value = "";
  selectedPdfFile = null;
  pdfInput.value = "";
  pdfFileLabel.textContent = "Drop offer letter .pdf here or click to browse";
  formConsentEl.checked = false;
  setError("");
  reportContent.classList.add("hidden");
  reportEmpty.classList.remove("hidden");
  snapshotBadge.classList.add("hidden");
  auditTimeBadge.classList.add("hidden");
});
