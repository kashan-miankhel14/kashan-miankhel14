# GitHub Profile Improvement Plan — Kashan Saeed

**STATUS (2027-01-01): APPLIED & LIVE on github.com/kashan-miankhel14.**
- Local folder committed (`e34c8e3`) and pushed to `main`.
- Profile bio, name, location and website updated via authenticated `gh` API.
- 47 repository description/topic updates applied (all 24 described repos + top-ics), fixing typos and "About me 🫠".
- **Remaining manual item:** GitHub's API has no mutation to reorder pinned repositories — swap 2–3 pins in the GitHub mobile app / web UI to match the recommended 6 below.

Original plan below (kept for reference):

## 1. Profile settings → github.com/settings/profile
| Field | Value to set |
|---|---|
| **Name** | `Kashan Saeed` |
| **Public bio** | `Full Stack & Mobile Product Engineer · AI Integrations · Cloud Delivery. Shipping React Native/Expo apps, React/Next.js + .NET/Node platforms, CI/CD & security. FAST NUCES BS SE '26 · ISC2 CC. Open to remote/relocation.` |
| **Location** | `Rawalpindi / Islamabad, Pakistan` |
| **Website** | `https://linkedin.com/in/kashan-saeed-942548375` |
| **Pronouns** | `he/him` (optional) |

**Social links:** LinkedIn `https://www.linkedin.com/in/kashan-saeed-942548375` · TryHackMe `https://tryhackme.com/p/kashanmiankhel922` · Hack The Box `https://app.hackthebox.com/profile/kashansaeed14`

**Important fix:** profile README previously listed `kashan.miankhel@gmail.com` (wrong). Now corrected to `kashanmiankhel922@gmail.com`, matching your applications and documents.

## 2. Pinned repositories (choose 6)
1. `kashan-miankhel14` — profile README (auto-pinned)
2. `RusPipe` — self-hosted CI/CD engine in Rust
3. `pmt-internship` — .NET 10 + Next.js full-stack platform
4. `ulink-internship` — .NET MAUI + Next.js communication workspace
5. `pharma-demand-forecasting-internship` — Python/LightGBM/FastAPI
6. `Insurance-Ai-Hub` — AI chatbot platform (or `sql-reporting-reconciliation-internship` for SQL-heavy recruiters)

## 3. Repository descriptions & topics
See [REPOSITORY_INDEX.md](REPOSITORY_INDEX.md) — 30 repositories with exact proposed descriptions and topic tags, plus 6 empty-description repos to fill or archive and 5 typo fixes.

## 4. What was updated locally (ready to commit/push)
- `README.md` — corrected email, updated headline, full **Experience** section (AEVOMD/ENCS Networks with verified scale, UDL internship with 7 linked sanitized repos, MobShop contribution), accurate skills matrix, 13 linked repositories, certifications section.
- `EXPERIENCE.md` — detailed public-safe verified work history (no confidential AEVOMD data).
- `REPOSITORY_INDEX.md` — all 30 public repos with copy-ready description/topic improvements.
- `assets/banner.svg`, `assets/skills.svg`, `assets/impact.svg` (new), `assets/github-stats.svg`, `assets/top-languages.svg`, `assets/github-streak.svg` — replaced stale Sep-2026 graphics (old stats showed "74 commits, 0 stars, 4 PRs, 43h") with accurate verified build statistics and current stack.
- `Kashan_Resume.pdf` — updated to the rebuilt full-stack product resume.

## 5. How to publish
**Option A (sign in on desktop Chrome):** sign in to GitHub in your browser, then tell me *"GitHub is signed in"* and I can apply the settings/pinned repos/descriptions via the browser.

**Option B (push local commits):** from `/home/kashansaeed/Desktop/kashan-miankhel14`:
```bash
git add -A
git commit -m "Refresh profile: verified experience, accurate contact, curated repos & visuals"
git push origin HEAD
```
(Push needs GitHub credentials — either `gh auth login`, a credential helper, or a Personal Access Token; none are configured on this machine right now.)

**Option C (manual):** use the tables above on github.com/settings/profile and each repository's Settings page.

## Guardrails kept
- No invented metrics, dates, degrees, job titles, or ownership claims. MobShop is explicitly listed as **contributor (8 commits)**, not owner.
- No confidential AEVOMD code, patient data, screenshots, private repo URLs, credentials, or internal architecture published.
- Never apply to Tether or Canonical.
