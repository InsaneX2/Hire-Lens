/**
 * Pre-loaded demo presets and offline-safe cached RDAP/DNS snapshots.
 */

const DEMO_PRESETS = {
  legit: {
    id: "legit",
    label: "Demo 1: Legit Corporate Offer",
    shortLabel: "Legit Corporate",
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
      "Regards,\n" +
      "Talent Acquisition Team\n" +
      "Infosys Limited | campus.careers@infosys.com",
  },
  suspicious: {
    id: "suspicious",
    label: "Demo 2: Early Startup (Gmail)",
    shortLabel: "Early Startup",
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
      "Best,\n" +
      "Rohan Verma\n" +
      "Co-Founder, NexaTech Labs\n" +
      "hiring.nexatech@gmail.com",
  },
  scam: {
    id: "scam",
    label: "Demo 3: Fake Remote Internship",
    shortLabel: "Fake Scam Offer",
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
      "Regards,\n" +
      "HR Desk — hr@tcs-intern-portal.xyz\n" +
      "Portal: https://tcs-intern-portal.xyz",
  },
};

const CACHED_DOMAIN_INTEL = {
  "infosys.com": {
    age_days: 12410,
    created_date: "1992-07-02",
    has_mx: true,
    has_a: true,
    mx_records: ["mxa-002e2301.gslb.pphosted.com", "mxb-002e2301.gslb.pphosted.com"],
  },
  "tcs-intern-portal.xyz": {
    age_days: 9,
    created_date: "2026-12-09",
    has_mx: false,
    has_a: true,
    mx_records: [],
  },
};

module.exports = { DEMO_PRESETS, CACHED_DOMAIN_INTEL };
