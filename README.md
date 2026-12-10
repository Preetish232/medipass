# MediPass – end-to-end prototype (all patient data is FICTIONAL)

Node.js + Express + Socket.IO + SQLite. One server serves the web app, the REST API, the database and the realtime link
between the doctor's phone scanner and the doctor's monitor.

## Run locally
1. Install Node.js 22.13 or newer, including 24 (nodejs.org). No compiler needed: SQLite is built into Node.
2. `npm install`
3. `cp .env.example .env` (Windows: copy the file) and set `SECRET` to a long random string.
4. `npm start` -> http://localhost:3000 (demo data is created automatically in `medipass.db`).
5. `npm test` runs 41 API/realtime checks against a throwaway in-memory database.

## Two real devices (laptop + phone)
Phone cameras need HTTPS. Easiest: `npx cloudflared tunnel --url http://localhost:3000` and open the printed https:// address
on BOTH devices. (Or deploy, below.) Same-WiFi plain http://192.168.x.x:3000 works for the laptop but the phone camera will be blocked;
use the "paste token" box on the phone as a fallback.

## Deploy (Render, free tier)
Push this folder to GitHub -> Render "New Web Service" -> Build `npm install`, Start `npm start`.
Env vars: `SECRET` (random), `DEMO_TOKENS=1`. Free instances have no persistent disk, so the DB resets to demo data on restart;
add a Render Disk and set `DB_FILE=/data/medipass.db` to keep data.

## Demo accounts (password in brackets)
- Doctors: d1@medipass.demo, d2@..., d3@... (Doctor@123)
- Patients: p1@medipass.demo ... p5@... (Patient@123) -> MP-1001 ... MP-1005
- Admin: admin@medipass.demo (Admin@123)
- Printed demo QR cards: `public/medipass-qr-MP-100x.png` (fixed tokens, work while DEMO_TOKENS=1).
  Real patients get 5-minute random QR tokens from their dashboard.

## Demo script (5 minutes)
1. Laptop: log in as d1 -> Doctor monitor -> "Create pairing session" (6-digit code shown).
2. Phone: open the same https address, log in as d1 -> Scanner (phone) -> enter code -> Start camera.
3. Show the QR of Aarav Mehta (MP-1001) on another screen or print -> scan -> "Scanned" on phone, profile opens on laptop in ~1 s.
4. Overview: red penicillin allergy, diabetes + hypertension, 4 medications. Click "Generate summary". Open Timeline.
5. Prescriptions: type "Augmentin" -> CRITICAL allergy alert. Save -> blocked until a documented override reason is entered.
   Type "Ibuprofen" -> lisinopril/aspirin interactions + hypertension caution. "Metformin" -> duplicate. Unknown drug -> "Interaction information unavailable – verify clinically."
6. Save a consultation note. Log in as p1 on any device -> new prescription + "Who accessed my record" (scan, prescribe).
7. Privacy: as p5 (Kabir) the doctor d3 is blocked even with a scan; change it in "Doctor access". Search an unscanned ID -> refused -> Emergency access with justification (read-only, shown to patient).
8. Admin: audit log, add doctor, reset demo data.

## Security design
scrypt password hashing; HMAC-signed 8 h session tokens; role checks on every route; QR holds only a random 5-minute token (stored hashed);
pairing code bound to one doctor account and one socket room; patient consent (scan-only / always allow / block); audit log of every access;
emergency access needs a reason, is read-only, 30 min, and visible to the patient; login rate limiting; input length validation; 15 min idle logout.

## Limitations (be honest with judges)
- Safety engine uses a small curated demo dataset, not a licensed drug database. Not for clinical use. Alerts are decision support only.
- SQLite (single file) instead of Supabase/PostgreSQL; the schema is plain SQL and ports directly. Single server instance only.
- Report "upload" stores text results, not files. Phone must log in as the same doctor as the monitor.
- No ABDM integration or certification; designed with its consent/audit principles in mind. No real email/OTP, MFA or password reset.
- AI summary calls the Anthropic API only if `ANTHROPIC_API_KEY` is set (that path is untested here); otherwise the rule-based summary is used.
- The browser UI was syntax-checked but not clicked through in a real browser or on a phone by me; the API and realtime layer are tested.
