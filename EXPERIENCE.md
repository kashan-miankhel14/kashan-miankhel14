# Experience & Verified Work — Kashan Saeed

Public, evidence-backed summary of professional and project work. No confidential AEVOMD business data, patient information, credentials, or private repository links are included.

## 1. Full Stack Developer — AEVOMD / ENCS Networks
**Rawalpindi / Islamabad, Pakistan · November 2026 – Present**  
AEVOMD is a sister company of ENCS Networks; production telehealth product spanning two mobile apps, a web platform, patient/admin portals, CRM, EMR, payments, AI features and integrations.

### Scale (verified from repo/PR history and authored documentation)
- **600+ commits in ~8 weeks** across patient app (224), staff/admin app (235), web platform (149) and lead-gen pipeline (29).
- **550+ PRs** on the shared MERN platform, **400+ PRs** merged staging → production tracked in Linear.
- **~144k lines of TypeScript** across the two mobile apps (53k patient + 91k admin).
- **12+ app versions** shipped (patient 1.0 → 1.5.1, admin 1.0.0 → 1.2.0) plus EAS OTA updates.
- **10 written specifications / reports / runbooks** authored by me.
- **2 languages** end to end: English + Spanish (including Spanish store listings).

### Mobile — sole developer, patient app (App Store + Google Play)
- Stack: React Native 0.88, Expo SDK 58, Expo Router, TypeScript, React 19, TanStack Query, React Compiler, Reanimated, expo-secure-store, Expo Notifications, EAS Build/Submit/Update, Swift + Kotlin native module, Azure Communication Services, GitHub Actions.
- Shipped full patient portal on mobile: visits, orders, messages, progress, nutrition, GLP-1 care, fitness, forms with e-signatures, profile, custom dock and native sheets.
- In-app Microsoft Teams video visits with countdown pass, picture-in-picture, background call and headset routing via a custom Swift/Kotlin `aevo-teams-call` native module; resolved iOS dynamic-framework linking, Swift explicit-module builds and Android R8 issues across 1.4.1–1.4.4.
- Food logging four ways (search, meal-photo AI scan, voice, barcode with micronutrients); guided workout player with spoken cues; versioned meal plans; GLP-1 dose tracking; push notifications and deep links.
- Security (OWASP MASVS): biometric app lock, screenshot/recording blocking, privacy cover in app switcher, root/jailbreak warning, safe deep links/uploads, tokens in memory/keychain, no cleartext traffic, Android backup off.
- Performance: 3.2 MB JS bundle with React Compiler, launch prefetch, request cancellation, virtualized lists, photo caching, embedded fonts.
- Auth: refresh tokens in keychain, 30-day sign-in, passwordless emailed codes, App Store review account.

### Mobile — sole developer, staff/admin app (TestFlight + Android)
- Stack: React Native, Expo SDK 58, TypeScript, Expo Router, TanStack Query, React Compiler, Twilio Voice, VoIP push (Apple PushKit) + FCM, Cloudinary, EAS Build, GitHub Actions.
- Full parity with web admin across 20+ modules: Dashboard, Patients, Orders & shipping, Subscriptions & refills, EMR (Doctor), Nutrition, Messaging, Calling (VoIP + Sanas accent/translation), SDR/CRM, Marketing/operations, forms builder, Statistics, user management, MFA and trusted browsers.
- Role-aware app shell with permission registry, design system v2, crash-free handling of missing data, no double charges/texts, 3.6 MB bundle; reduced React Compiler bail-outs from 38 → 4.

### Web platform — co-built with one other engineer
- Stack: React 19, Vite, Tailwind CSS 4, shadcn/ui, Node.js, Express 5, MongoDB/Mongoose 9 (Atlas), JWT, Vercel (serverless, cron, Firewall), Twilio, Stripe, Square, Microsoft Teams/Outlook, Azure Communication Services, Sanas, Krisp, Deepgram, Anthropic Claude, Google Gemini, Cloudinary, Rx2GO, UPS, Zebra/ZPL, Playwright, API contract tests.
- **CRM module:** wrote the 26-page functional spec from live portal data; built CrmContact lead/patient linking with backfill + undo, pipeline stages, consent (STOP/START) + do-not-contact, call outcomes, SLA clocks/alerts, tasks, board view with lead rotation, bulk actions, CSV import, department-based access.
- **RBAC & auth:** view/create/update/delete on every request, permission catalog, Admin/Doctor/Marketer roles, per-env rollout grants, mandatory admin MFA, JWT/refresh tokens.
- **Payments & fulfilment:** migrated medicine orders/subscriptions/medication plans from Square to Stripe, own DB catalog and discounts, invoice/receipt emails, subscription lifecycle (plan changes, force renew, missed-cycle billing, $0 starts, pay-link emails); Rx2GO shipments, Zebra/ZPL auto-print labels, missed-dose labels.
- **EMR & communications:** charting lifecycle (sign, addenda, reopen, history), ICD-10 encounters, Outlook/Teams calendar, Teams video visits with ACS tokens and transcripts; SDR call scripts, Sanas relay, Twilio webhook signature checks, per-patient rate limiting, no double charges/texts.
- **Security & reliability:** CSP rollout, security headers, Vercel Firewall, CodeQL, Dependabot, npm audit gates, secret scanning, fixes for operator injection and cross-patient data exposure; production MongoDB moved to Atlas M10 (us-east-1), serverless connection pool capped, drifted indexes fixed; QA/security PR checks on self-hosted runners and auto production redeploy.
- **Onboarding & analytics:** 15-step joinaevo.com quiz with BMI dial and goal graph; Statistics module with consent-based recordings and privacy fixes.

### Python lead-generation pipeline — sole developer
- Stack: Python 3.12, uv, httpx, openpyxl, Apify, Firecrawl, YouTube Data API, Bluesky API, OpenUncensored + Venice AI LLMs, pytest, ruff, pyright, Azure VMs, Windows Task Scheduler.
- Scrapes 10 platforms (X, TikTok, Instagram, YouTube, Google, Facebook pages/groups, Threads, LinkedIn, Bluesky) using two-phase post → comment scraping.
- AI qualification with LLM model chain, US-location confidence scoring, US-only mode with human review queue; contact enrichment and SDR Excel workbook (Reply Today sheet, per-platform sheets, rejected rows, run log with cost).
- Cost controls: per-source caps, Apify budget guard, free preview mode, tests pass without API keys; daily 8:00 AM Eastern run on an Azure VM provisioned and managed by me.

### Written specifications & documents
30-page AEVOMD Whole Business Process Model & System Guide · 26-page AEO CRM Functional Spec · Paid Services & Subscriptions audit (29 services) · MongoDB Atlas M10 upgrade proposal · Teams vs Zoom report · payment gateway options for high-risk merchant · ACS Teams video visits review/reliability plan · Spanish localization plan · motion/gesture audit · lead-gen implementation report + VM runbook · release runbook · OWASP MASVS checklist · i18n guide · API/screen maps · CRM handbook · store listing docs.

## 2. Software Engineering Intern — UDL Distribution (Pvt.) Ltd.
**Karachi, Pakistan · 15 June 2026 – 11 September 2026** (internship letter in `tex/uploads/documents/`)

- .NET / C# / ASP.NET Core Web API / Clean Architecture / Dapper / SQL Server / T-SQL stored procedures: sales-planning workflows, valuation mismatch investigation, FBR Annexure C/I sales/return register generation and adjustment-ledger reconciliation.
- Built and documented seven sanitized public repositories + a public portfolio index (see [REPOSITORY_INDEX.md](REPOSITORY_INDEX.md)):
  - [PMT](https://github.com/kashan-miankhel14/pmt-internship) — .NET 10 Clean Architecture API + Next.js 16 client, Dapper/SQL Server, JWT, RBAC, SignalR, Ollama/Gemini AI boundary, xUnit.
  - [ULink](https://github.com/kashan-miankhel14/ulink-internship) — Next.js App Router + .NET MAUI Blazor Hybrid client, shared C# core, MongoDB/Mongoose, JWT cookie auth, SSE, xUnit/Jest/Playwright.
  - [FBR SQL Reconciliation](https://github.com/kashan-miankhel14/fbr-sql-reconciliation-internship) — authoritative sanitized `usp_FBR_GenerateAnnexuresData` pattern.
  - [SQL Reporting & Reconciliation](https://github.com/kashan-miankhel14/sql-reporting-reconciliation-internship) — synthetic practice DB, parameterized reporting and read-only reconciliation patterns.
  - [Pharma Demand Forecasting](https://github.com/kashan-miankhel14/pharma-demand-forecasting-internship) — validated monthly aggregation, leakage-aware LightGBM multi-horizon training, FastAPI endpoint, pytest.
  - [PharmaScan Design](https://github.com/kashan-miankhel14/pharmascan-design-internship) — documentation-only privacy/ML/architecture baseline for prescription and pharmaceutical-label capture.
  - [DBSV2 Supplier App Analysis](https://github.com/kashan-miankhel14/dbsv2-supplier-app-internship) — sanitized analysis and design documentation.
  - [Internship Portfolio](https://github.com/kashan-miankhel14/internship-portfolio) — public index, references/ attribution and security policy.
- Configured Azure application components and CI/CD workflows for reproducible branch builds and deployments.

## 3. Contributor — MobShop (desktop product venture)
**October 2026 · 8 commits in [IkramaShah/MobShop](https://github.com/IkramaShah/MobShop)**

Electron + React + TypeScript + Prisma + SQLite desktop system for mobile-shop operations (inventory, serialized/IMEI stock, purchasing, sales, returns, accounting, reporting, voice-assisted workflows). My commits authored:
- `feat: voice and extraction system` · `feat: image/OCR pipeline (local + cloud fallback) + bulk import + vision settings + cleanup`
- Bilingual voice transcript review, voice correction/transcription, voice IMEI mapping and MobShop branding
- Accounting voucher and voice allocation hardening, voice QA parsing and corrections

*Role note:* contributor alongside the repository owner (Ikrama Shah) and another developer (WaleedKhanKayani) — not sole owner.

## Education & Certifications
- **BS Software Engineering**, FAST National University of Computer and Emerging Sciences (FAST NUCES), Peshawar Campus — awarded 30 June 2026, CGPA 2.70 / 70.50%.
- **ISC2 Certified in Cybersecurity (CC)** — [certificates](certificates/README.md).
- **Cisco Introduction to Cybersecurity**, **Introduction to Critical Infrastructure Protection (CIP)**.
- TryHackMe Jr. Penetration Tester path, Hack The Box (10+ machines solved), SOFTEC26.
