const fs = require('fs'), path = require('path');
if (fs.existsSync('.env')) fs.readFileSync('.env', 'utf8').split('\n').forEach(l => { const m = l.match(/^\s*([A-Z_]+)\s*=\s*(.*?)\s*$/); if (m && !(m[1] in process.env)) process.env[m[1]] = m[2]; });
const express = require('express'), http = require('http'), crypto = require('crypto'), { Server } = require('socket.io');
const { db, seed, wipe, hash, verify } = require('./db');
seed();
const SECRET = process.env.SECRET || crypto.randomBytes(32).toString('hex');
const DEMO = process.env.DEMO_TOKENS !== '0';
const app = express(), server = http.createServer(app), io = new Server(server);
app.set('trust proxy', 1);
app.use(express.json({ limit: '100kb' }));
app.use((q, r, n) => { r.set({ 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', 'X-Frame-Options': 'DENY', 'Cache-Control': q.path.startsWith('/api') ? 'no-store' : 'no-cache' }); n(); });
app.use(express.static(path.join(__dirname, 'public')));

/* ---------- helpers ---------- */
const A = (s, ...p) => db.prepare(s).all(...p), G = (s, ...p) => db.prepare(s).get(...p), X = (s, ...p) => db.prepare(s).run(...p);
const now = () => new Date().toISOString(), sha = s => crypto.createHash('sha256').update(s).digest('hex');
const str = (v, n = 200) => typeof v === 'string' ? v.trim().slice(0, n) : '';
const bad = (r, m, c = 400) => r.status(c).json({ error: m });
const audit = (actor, pid, action, detail = '') => X('INSERT INTO audit_logs(actor_id,patient_id,action,detail) VALUES(?,?,?,?)', actor, pid, action, detail);
const wrap = f => async (q, r) => { try { await f(q, r); } catch (e) { console.error(e); bad(r, 'Server error', 500); } };
const sign = u => { const p = Buffer.from(JSON.stringify({ uid: u.id, exp: Date.now() + 8 * 3600e3 })).toString('base64url'); return p + '.' + crypto.createHmac('sha256', SECRET).update(p).digest('base64url'); };
function parse(t) {
  try {
    const [p, s] = String(t || '').split('.'); if (!p || !s) return null;
    const e = crypto.createHmac('sha256', SECRET).update(p).digest('base64url');
    if (s.length !== e.length || !crypto.timingSafeEqual(Buffer.from(s), Buffer.from(e))) return null;
    const o = JSON.parse(Buffer.from(p, 'base64url')); if (o.exp < Date.now()) return null;
    return G('SELECT id,email,role,name FROM users WHERE id=?', o.uid) || null;
  } catch { return null; }
}
const auth = (...roles) => (q, r, n) => {
  const u = parse((q.headers.authorization || '').replace('Bearer ', ''));
  if (!u) return bad(r, 'Session expired. Please log in again.', 401);
  if (roles.length && !roles.includes(u.role)) return bad(r, 'Not permitted for your role.', 403);
  q.user = u; n();
};
const getPat = pid => G('SELECT p.*,u.name FROM patients p JOIN users u ON u.id=p.user_id WHERE p.pid=?', pid);
const myPat = uid => G('SELECT p.*,u.name FROM patients p JOIN users u ON u.id=p.user_id WHERE p.user_id=?', uid);

/* ---------- patient record & access control ---------- */
function record(pat, restricted) {
  const id = pat.id;
  const base = {
    profile: { pid: pat.pid, name: pat.name, dob: pat.dob, age: pat.dob ? Math.floor((Date.now() - new Date(pat.dob)) / 31557600000) : null, sex: pat.sex, blood_group: pat.blood_group, phone: pat.phone, emergency_contact: pat.emergency_contact, surgeries: pat.surgeries },
    allergies: A('SELECT * FROM patient_allergies WHERE patient_id=?', id),
    conditions: A('SELECT * FROM medical_conditions WHERE patient_id=?', id),
    medications: A('SELECT * FROM medications WHERE patient_id=? AND active=1', id), restricted: !!restricted
  };
  if (restricted) return base;
  return { ...base,
    medication_history: A('SELECT m.name,m.dose,h.action,h.at,u.name doctor FROM medication_history h JOIN medications m ON m.id=h.medication_id LEFT JOIN users u ON u.id=h.doctor_id WHERE h.patient_id=? ORDER BY h.at DESC,h.id DESC', id),
    prescriptions: A('SELECT p.*,u.name doctor FROM prescriptions p LEFT JOIN users u ON u.id=p.doctor_id WHERE p.patient_id=? ORDER BY p.at DESC,p.id DESC', id),
    diagnoses: A('SELECT d.*,u.name doctor FROM diagnoses d LEFT JOIN users u ON u.id=d.doctor_id WHERE d.patient_id=? ORDER BY d.at DESC,d.id DESC', id),
    consultations: A('SELECT c.*,u.name doctor FROM consultations c LEFT JOIN users u ON u.id=c.doctor_id WHERE c.patient_id=? ORDER BY c.at DESC,c.id DESC', id),
    labs: A('SELECT * FROM lab_reports WHERE patient_id=? ORDER BY at DESC,id DESC', id) };
}
// Who may see a patient? standing grant, a recent QR scan, or logged emergency access. A patient block beats a scan.
function access(docId, pat) {
  const perm = G('SELECT granted FROM patient_access_permissions WHERE patient_id=? AND doctor_id=?', pat.id, docId);
  const rows = A('SELECT emergency FROM scan_sessions WHERE doctor_id=? AND patient_id=? AND expires_at>?', docId, pat.id, now());
  const em = rows.some(x => x.emergency), sc = rows.some(x => !x.emergency);
  if (perm && perm.granted === 0) return em ? { mode: 'emergency' } : null;
  if (perm && perm.granted === 1) return { mode: 'granted' };
  if (sc) return { mode: 'scan' };
  return em ? { mode: 'emergency' } : null;
}
function wpat(q, r) {
  const pat = getPat(str(q.body.pid, 20).toUpperCase()), a = pat && access(q.user.id, pat);
  if (!a || a.mode === 'emergency') { bad(r, 'No write access to this patient. Scan their QR first.', 403); return null; }
  return pat;
}

/* ---------- medication safety engine (curated demo data - NOT for clinical use) ---------- */
const ING = { augmentin: 'amoxicillin', amoxil: 'amoxicillin', ecosprin: 'aspirin', glucophage: 'metformin', brufen: 'ibuprofen', coumadin: 'warfarin', zestril: 'lisinopril', lipitor: 'atorvastatin', crocin: 'paracetamol', dolo: 'paracetamol' };
const CLS = { penicillin: ['amoxicillin', 'ampicillin', 'penicillin', 'piperacillin', 'cloxacillin'], sulfa: ['sulfamethoxazole', 'cotrimoxazole', 'sulfasalazine'], nsaid: ['ibuprofen', 'diclofenac', 'naproxen', 'aspirin', 'ketorolac'] };
const CW = [['kidney', 'ibuprofen', 'High', 'Kidney disease: NSAIDs may worsen renal function.'], ['kidney', 'diclofenac', 'High', 'Kidney disease: NSAIDs may worsen renal function.'], ['asthma', 'ibuprofen', 'Moderate', 'Asthma: NSAIDs can trigger bronchospasm.'], ['diabetes', 'prednisolone', 'Moderate', 'Diabetes: corticosteroids raise blood glucose.'], ['hypertension', 'ibuprofen', 'Moderate', 'Hypertension: NSAIDs can raise blood pressure.'], ['heart', 'ibuprofen', 'Moderate', 'Heart disease: NSAIDs increase cardiovascular risk.']];
const RANK = { Critical: 0, High: 1, Moderate: 2, Informational: 3 };
const ing = n => { n = String(n).trim().toLowerCase(); return ING[n] || n; };
function safety(pat, drug) {
  const g = ing(drug), out = [], al = (severity, title, message) => out.push({ severity, title, message });
  A('SELECT * FROM patient_allergies WHERE patient_id=?', pat.id).forEach(a => { const k = a.substance.toLowerCase(); if (g === k || (CLS[k] || []).includes(g)) al(a.severity === 'Critical' ? 'Critical' : 'High', 'Allergy match', `${drug} may match the documented ${a.substance} allergy (recorded reaction: ${a.reaction || 'unspecified'}, severity: ${a.severity}). Verify with the patient and consider an alternative before prescribing.`); });
  const ints = A('SELECT * FROM drug_interactions');
  A('SELECT * FROM medications WHERE patient_id=? AND active=1', pat.id).forEach(m => {
    const e = ing(m.name); if (e === g) al('Moderate', 'Duplicate ingredient', `${m.name} (${g}) is already an active medication.`);
    ints.forEach(i => { if ((i.drug_a === g && i.drug_b === e) || (i.drug_b === g && i.drug_a === e)) al(i.severity, `Interaction: ${g} + ${e}`, `${i.description} Clinical caution: ${i.caution}`); });
  });
  A('SELECT name FROM medical_conditions WHERE patient_id=?', pat.id).forEach(c => CW.forEach(w => { if (c.name.toLowerCase().includes(w[0]) && w[1] === g) al(w[2], 'Comorbidity', w[3]); }));
  const known = new Set([...Object.values(CLS).flat(), ...ints.flatMap(i => [i.drug_a, i.drug_b])]);
  if (!known.has(g)) al('Informational', 'No data', 'Interaction information unavailable – verify clinically.');
  if (!out.length) al('Informational', 'No curated alerts', 'No matches in the curated demo dataset. This is decision support, not clearance.');
  return out.sort((a, b) => RANK[a.severity] - RANK[b.severity]);
}

/* ---------- auth ---------- */
const fails = new Map();
app.post('/api/auth/login', wrap((q, r) => {
  const k = q.ip, f = (fails.get(k) || []).filter(t => Date.now() - t < 600000);
  if (f.length >= 10) return bad(r, 'Too many attempts. Try again in a few minutes.', 429);
  const u = G('SELECT * FROM users WHERE email=?', str(q.body.email).toLowerCase());
  if (!u || !verify(q.body.password, u.pw)) { f.push(Date.now()); fails.set(k, f); return bad(r, 'Invalid email or password.', 401); }
  audit(u.id, null, 'LOGIN'); r.json({ token: sign(u), user: { id: u.id, name: u.name, role: u.role, email: u.email } });
}));
app.post('/api/auth/register', wrap((q, r) => {
  const b = q.body, email = str(b.email).toLowerCase(), name = str(b.name, 80);
  if (!/^\S+@\S+\.\S+$/.test(email) || name.length < 2 || str(b.password, 100).length < 8) return bad(r, 'Name, valid email and a password of 8+ characters are required.');
  if (G('SELECT 1 FROM users WHERE email=?', email)) return bad(r, 'That email is already registered.', 409);
  const u = db.transaction(() => {
    const id = X("INSERT INTO users(email,pw,role,name) VALUES(?,?,'patient',?)", email, hash(b.password), name).lastInsertRowid;
    const n = G('SELECT COALESCE(MAX(id),0)+1 n FROM patients').n;
    X('INSERT INTO patients(user_id,pid,dob,sex,blood_group,phone,emergency_contact) VALUES(?,?,?,?,?,?,?)', id, 'MP-' + (1000 + n), str(b.dob, 10), str(b.sex, 10), str(b.blood_group, 5), str(b.phone, 20), str(b.emergency_contact, 100));
    return { id, role: 'patient', name, email };
  })();
  audit(u.id, null, 'REGISTER'); r.json({ token: sign(u), user: u });
}));
app.get('/api/me', auth(), (q, r) => r.json(q.user));

/* ---------- patient ---------- */
const P = auth('patient');
app.get('/api/patient/record', P, wrap((q, r) => r.json(record(myPat(q.user.id)))));
app.put('/api/patient/profile', P, wrap((q, r) => { const p = myPat(q.user.id), b = q.body; X('UPDATE patients SET phone=?,emergency_contact=?,blood_group=?,surgeries=? WHERE id=?', str(b.phone, 20), str(b.emergency_contact, 100), str(b.blood_group, 5), str(b.surgeries, 300), p.id); audit(q.user.id, p.id, 'PATIENT_EDIT', 'profile'); r.json({ ok: true }); }));
app.post('/api/patient/allergies', P, wrap((q, r) => { const p = myPat(q.user.id), s = str(q.body.substance, 60); if (!s) return bad(r, 'Substance is required.'); X('INSERT INTO patient_allergies(patient_id,substance,reaction,severity) VALUES(?,?,?,?)', p.id, s, str(q.body.reaction, 100), ['Critical', 'High', 'Moderate'].includes(q.body.severity) ? q.body.severity : 'High'); audit(q.user.id, p.id, 'PATIENT_EDIT', 'allergy added'); r.json({ ok: true }); }));
app.delete('/api/patient/allergies/:id', P, wrap((q, r) => { const p = myPat(q.user.id); X('DELETE FROM patient_allergies WHERE id=? AND patient_id=?', +q.params.id, p.id); audit(q.user.id, p.id, 'PATIENT_EDIT', 'allergy removed'); r.json({ ok: true }); }));
app.post('/api/patient/conditions', P, wrap((q, r) => { const p = myPat(q.user.id), s = str(q.body.name, 80); if (!s) return bad(r, 'Condition name is required.'); X('INSERT INTO medical_conditions(patient_id,name,since) VALUES(?,?,?)', p.id, s, str(q.body.since, 10)); audit(q.user.id, p.id, 'PATIENT_EDIT', 'condition added'); r.json({ ok: true }); }));
app.delete('/api/patient/conditions/:id', P, wrap((q, r) => { const p = myPat(q.user.id); X('DELETE FROM medical_conditions WHERE id=? AND patient_id=?', +q.params.id, p.id); r.json({ ok: true }); }));
app.post('/api/patient/medications', P, wrap((q, r) => { const p = myPat(q.user.id), s = str(q.body.name, 80); if (!s) return bad(r, 'Medicine name is required.'); const id = X('INSERT INTO medications(patient_id,name,dose,started) VALUES(?,?,?,?)', p.id, s, str(q.body.dose, 60), now()).lastInsertRowid; X("INSERT INTO medication_history(patient_id,medication_id,action,at) VALUES(?,?,'SELF-REPORTED',?)", p.id, id, now()); audit(q.user.id, p.id, 'PATIENT_EDIT', 'medication added'); r.json({ ok: true }); }));
app.delete('/api/patient/medications/:id', P, wrap((q, r) => { const p = myPat(q.user.id), m = G('SELECT * FROM medications WHERE id=? AND patient_id=?', +q.params.id, p.id); if (m) { X('UPDATE medications SET active=0 WHERE id=?', m.id); X("INSERT INTO medication_history(patient_id,medication_id,action,at) VALUES(?,?,'STOPPED (patient)',?)", p.id, m.id, now()); } r.json({ ok: true }); }));
app.post('/api/patient/labs', P, wrap((q, r) => { const p = myPat(q.user.id), s = str(q.body.title, 80); if (!s) return bad(r, 'Report title is required.'); X("INSERT INTO lab_reports(patient_id,title,result,flag,at,source) VALUES(?,?,?,'',?,'patient-uploaded')", p.id, s, str(q.body.result, 300), now()); audit(q.user.id, p.id, 'PATIENT_EDIT', 'report added'); r.json({ ok: true }); }));
app.post('/api/patient/qr', P, wrap((q, r) => {
  const p = myPat(q.user.id), t = crypto.randomBytes(12).toString('base64url'), exp = new Date(Date.now() + 300000).toISOString();
  X('DELETE FROM qr_tokens WHERE expires_at<?', now()); X('INSERT INTO qr_tokens(hash,patient_id,expires_at) VALUES(?,?,?)', sha(t), p.id, exp);
  r.json({ token: 'MEDIPASS:' + t, pid: p.pid, expires_at: exp });
}));
app.get('/api/patient/permissions', P, wrap((q, r) => { const p = myPat(q.user.id); r.json(A('SELECT u.id,u.name,d.specialty,d.hospital,(SELECT granted FROM patient_access_permissions WHERE patient_id=? AND doctor_id=u.id) granted FROM doctors d JOIN users u ON u.id=d.user_id', p.id)); }));
app.put('/api/patient/permissions/:doc', P, wrap((q, r) => {
  const p = myPat(q.user.id), d = +q.params.doc, v = q.body.granted;
  if (!G("SELECT 1 FROM users WHERE id=? AND role='doctor'", d)) return bad(r, 'Unknown doctor.', 404);
  X('DELETE FROM patient_access_permissions WHERE patient_id=? AND doctor_id=?', p.id, d);
  if (v === 0 || v === 1) X('INSERT INTO patient_access_permissions VALUES(?,?,?)', p.id, d, v);
  audit(q.user.id, p.id, 'CONSENT_CHANGE', `doctor ${d} -> ${v === 1 ? 'always allow' : v === 0 ? 'blocked' : 'scan only'}`); r.json({ ok: true });
}));
app.get('/api/patient/access-log', P, wrap((q, r) => { const p = myPat(q.user.id); r.json(A("SELECT a.at,a.action,a.detail,u.name actor FROM audit_logs a LEFT JOIN users u ON u.id=a.actor_id WHERE a.patient_id=? AND a.action NOT IN('LOGIN') ORDER BY a.id DESC LIMIT 25", p.id)); }));

/* ---------- doctor ---------- */
const D = auth('doctor');
app.post('/api/doctor/pair', D, wrap((q, r) => { const code = String(crypto.randomInt(100000, 1000000)); X('INSERT INTO scan_sessions(code,doctor_id,expires_at) VALUES(?,?,?)', code, q.user.id, new Date(Date.now() + 8 * 3600e3).toISOString()); audit(q.user.id, null, 'PAIR_SESSION'); r.json({ code }); }));
app.post('/api/doctor/scan', D, wrap((q, r) => {
  const code = str(q.body.code, 6), tok = str(q.body.token, 80);
  if (!G('SELECT 1 FROM scan_sessions WHERE code=? AND doctor_id=? AND patient_id IS NULL AND expires_at>?', code, q.user.id, now())) return bad(r, 'Pairing code is invalid, expired, or belongs to another doctor.', 403);
  if (!tok.startsWith('MEDIPASS:')) return bad(r, 'Invalid QR code – not a MediPass card.');
  const t = tok.slice(9); let pat;
  if (DEMO && t.startsWith('DEMO-')) pat = getPat(t.slice(5));
  else {
    const k = G('SELECT * FROM qr_tokens WHERE hash=?', sha(t));
    if (!k) return bad(r, 'Unknown patient QR.', 404);
    if (k.expires_at < now()) return bad(r, 'QR code expired. Ask the patient to refresh it.', 410);
    pat = G('SELECT p.*,u.name FROM patients p JOIN users u ON u.id=p.user_id WHERE p.id=?', k.patient_id);
  }
  if (!pat) return bad(r, 'Unknown patient QR.', 404);
  const perm = G('SELECT granted FROM patient_access_permissions WHERE patient_id=? AND doctor_id=?', pat.id, q.user.id);
  if (perm && perm.granted === 0) { audit(q.user.id, pat.id, 'ACCESS_DENIED', 'scan blocked by patient'); return bad(r, 'This patient has not authorised you to view their record.', 403); }
  const exp = new Date(Date.now() + 3600e3).toISOString();
  if (!X('UPDATE scan_sessions SET expires_at=? WHERE code=? AND doctor_id=? AND patient_id=? AND emergency=0', exp, code, q.user.id, pat.id).changes) X('INSERT INTO scan_sessions(code,doctor_id,patient_id,expires_at) VALUES(?,?,?,?)', code, q.user.id, pat.id, exp);
  audit(q.user.id, pat.id, 'SCAN', 'QR scanned, pairing ' + code);
  io.to('pair:' + code).emit('patient', { pid: pat.pid });
  r.json({ ok: true, name: pat.name, pid: pat.pid });
}));
app.get('/api/doctor/patient/:pid', D, wrap((q, r) => {
  const pat = getPat(str(q.params.pid, 20).toUpperCase()), a = pat && access(q.user.id, pat);
  if (!a) { if (pat) audit(q.user.id, pat.id, 'ACCESS_DENIED', 'search without authorisation'); return bad(r, 'Not found or not authorised. Scan the patient QR, or use emergency access with justification.', 403); }
  if (q.query.open === '1') audit(q.user.id, pat.id, 'VIEW', 'mode: ' + a.mode);
  r.json({ ...record(pat, a.mode === 'emergency'), mode: a.mode });
}));
app.post('/api/doctor/emergency', D, wrap((q, r) => {
  const pat = getPat(str(q.body.pid, 20).toUpperCase()), reason = str(q.body.reason, 300);
  if (reason.length < 10) return bad(r, 'A justification of at least 10 characters is required.');
  if (!pat) return bad(r, 'Patient not found.', 404);
  X("INSERT INTO scan_sessions(code,doctor_id,patient_id,emergency,expires_at) VALUES('EMERG',?,?,1,?)", q.user.id, pat.id, new Date(Date.now() + 1800e3).toISOString());
  audit(q.user.id, pat.id, 'EMERGENCY_ACCESS', reason); r.json({ ...record(pat, true), mode: 'emergency' });
}));
app.post('/api/doctor/safety', D, wrap((q, r) => { const pat = getPat(str(q.body.pid, 20).toUpperCase()); if (!pat || !access(q.user.id, pat)) return bad(r, 'No access.', 403); const d = str(q.body.drug, 80); if (!d) return bad(r, 'Drug required.'); r.json({ alerts: safety(pat, d) }); }));
app.post('/api/doctor/prescriptions', D, wrap((q, r) => {
  const pat = wpat(q, r); if (!pat) return;
  const drug = str(q.body.drug, 80), dose = str(q.body.dose, 60), ov = str(q.body.override_reason, 300);
  if (!drug) return bad(r, 'Drug name is required.');
  const alerts = safety(pat, drug);
  if (alerts.some(a => a.severity === 'Critical') && ov.length < 10) return r.status(409).json({ error: 'Critical alert – a documented override reason is required.', alerts });
  db.transaction(() => {
    const mid = X('INSERT INTO medications(patient_id,name,dose,started) VALUES(?,?,?,?)', pat.id, drug, dose, now()).lastInsertRowid;
    X("INSERT INTO medication_history(patient_id,medication_id,action,doctor_id,at) VALUES(?,?,'PRESCRIBED',?,?)", pat.id, mid, q.user.id, now());
    X('INSERT INTO prescriptions(patient_id,doctor_id,drug,dose,instructions,at) VALUES(?,?,?,?,?,?)', pat.id, q.user.id, drug, dose, str(q.body.instructions, 200), now());
    audit(q.user.id, pat.id, 'PRESCRIBE', drug + ' ' + dose + (ov ? ' [OVERRIDE: ' + ov + ']' : ''));
  })();
  r.json({ ok: true, alerts });
}));
app.post('/api/doctor/medications/:id/stop', D, wrap((q, r) => {
  const pat = wpat(q, r); if (!pat) return; const m = G('SELECT * FROM medications WHERE id=? AND patient_id=?', +q.params.id, pat.id); if (!m) return bad(r, 'Not found.', 404);
  X('UPDATE medications SET active=0 WHERE id=?', m.id); X("INSERT INTO medication_history(patient_id,medication_id,action,doctor_id,at) VALUES(?,?,'STOPPED',?,?)", pat.id, m.id, q.user.id, now()); audit(q.user.id, pat.id, 'MED_STOP', m.name); r.json({ ok: true });
}));
const adder = (route, sql, field, label) => app.post('/api/doctor/' + route, D, wrap((q, r) => { const pat = wpat(q, r); if (!pat) return; const t = str(q.body[field], 600); if (!t) return bad(r, 'Text is required.'); X(sql, pat.id, q.user.id, t, now()); audit(q.user.id, pat.id, label, t.slice(0, 80)); r.json({ ok: true }); }));
adder('diagnoses', 'INSERT INTO diagnoses(patient_id,doctor_id,text,at) VALUES(?,?,?,?)', 'text', 'DIAGNOSIS');
adder('consultations', 'INSERT INTO consultations(patient_id,doctor_id,note,at) VALUES(?,?,?,?)', 'note', 'CONSULTATION');
app.post('/api/doctor/labs', D, wrap((q, r) => { const pat = wpat(q, r); if (!pat) return; const t = str(q.body.title, 80); if (!t) return bad(r, 'Title required.'); X("INSERT INTO lab_reports(patient_id,title,result,flag,at,source) VALUES(?,?,?,?,?,'doctor-entered')", pat.id, t, str(q.body.result, 300), str(q.body.flag, 20), now()); audit(q.user.id, pat.id, 'LAB_ADDED', t); r.json({ ok: true }); }));
app.get('/api/doctor/stats', D, wrap((q, r) => { const id = q.user.id; r.json({
  patients: G('SELECT COUNT(DISTINCT patient_id) n FROM scan_sessions WHERE doctor_id=? AND patient_id IS NOT NULL', id).n,
  consultations: G('SELECT COUNT(*) n FROM consultations WHERE doctor_id=?', id).n, prescriptions: G('SELECT COUNT(*) n FROM prescriptions WHERE doctor_id=?', id).n,
  recent: A('SELECT c.note,c.at,p.pid,u.name FROM consultations c JOIN patients p ON p.id=c.patient_id JOIN users u ON u.id=p.user_id WHERE c.doctor_id=? ORDER BY c.at DESC,c.id DESC LIMIT 6', id) }); }));

/* ---------- history summary: AI if key present, else rule-based; only summarises stored records ---------- */
function ruleSummary(rec) {
  const p = rec.profile, L = [`${p.name}, ${p.age ?? '?'}y ${p.sex || ''}, blood group ${p.blood_group || 'not recorded'}. [profile]`];
  L.push(rec.allergies.length ? '⚠ Allergies: ' + rec.allergies.map(a => `${a.substance} (${a.reaction || 'reaction unrecorded'}, ${a.severity})`).join('; ') + ' [allergy record]' : 'No documented allergies. [allergy record]');
  L.push(rec.conditions.length ? 'Comorbidities: ' + rec.conditions.map(c => c.name + (c.since ? ' (since ' + c.since + ')' : '')).join(', ') + ' [conditions]' : 'No documented comorbidities. [conditions]');
  L.push(rec.medications.length ? 'Current medications: ' + rec.medications.map(m => `${m.name} ${m.dose || ''}`.trim()).join(', ') + ' [medication list]' : 'No active medications recorded. [medication list]');
  if (p.surgeries) L.push('Previous surgeries: ' + p.surgeries + ' [profile]');
  if (rec.labs.length) L.push('Recent investigations: ' + rec.labs.slice(0, 4).map(l => `${l.title} ${l.result || ''}${l.flag ? ' (' + l.flag + ')' : ''} on ${String(l.at).slice(0, 10)}`).join('; ') + ' [lab reports]');
  if (rec.diagnoses.length) L.push('Diagnoses (newest first): ' + rec.diagnoses.map(d => `${d.text} (${String(d.at).slice(0, 10)})`).join('; ') + ' [diagnoses]');
  if (rec.consultations.length) L.push(`Last consultation ${String(rec.consultations[0].at).slice(0, 10)} by ${rec.consultations[0].doctor || 'unknown'}: ${rec.consultations[0].note} [consultations]`);
  return L;
}
app.get('/api/doctor/summary/:pid', D, wrap(async (q, r) => {
  const pat = getPat(str(q.params.pid, 20).toUpperCase()), a = pat && access(q.user.id, pat); if (!a) return bad(r, 'No access.', 403);
  const rec = record(pat, a.mode === 'emergency');
  if (a.mode === 'emergency') { rec.diagnoses = []; rec.consultations = []; rec.labs = []; }
  audit(q.user.id, pat.id, 'SUMMARY', process.env.ANTHROPIC_API_KEY ? 'ai' : 'rule-based');
  if (process.env.ANTHROPIC_API_KEY) {
    try {
      const resp = await fetch('https://api.anthropic.com/v1/messages', { method: 'POST', headers: { 'x-api-key': process.env.ANTHROPIC_API_KEY, 'anthropic-version': '2023-06-01', 'content-type': 'application/json' },
        body: JSON.stringify({ model: process.env.AI_MODEL || 'claude-sonnet-4-6', max_tokens: 700, system: 'Summarise ONLY the supplied patient record JSON for a doctor. Do not diagnose, recommend treatment, or add anything not in the data. Short bullets, chronological where relevant; end each bullet with its source section in [brackets]. If data is missing, say so.', messages: [{ role: 'user', content: JSON.stringify(rec) }] }) });
      const j = await resp.json(); const t = (j.content || []).map(c => c.text || '').join('').trim();
      if (t) return r.json({ source: 'AI (' + (process.env.AI_MODEL || 'claude-sonnet-4-6') + ')', lines: t.split('\n').filter(Boolean) });
    } catch (e) { console.error('AI summary failed, using fallback'); }
  }
  r.json({ source: 'rule-based', lines: ruleSummary(rec) });
}));

/* ---------- admin ---------- */
const AD = auth('admin');
app.get('/api/admin/overview', AD, wrap((q, r) => r.json({
  counts: { patients: G('SELECT COUNT(*) n FROM patients').n, doctors: G('SELECT COUNT(*) n FROM doctors').n, prescriptions: G('SELECT COUNT(*) n FROM prescriptions').n, audit: G('SELECT COUNT(*) n FROM audit_logs').n },
  users: A('SELECT id,name,email,role,created_at FROM users ORDER BY id'),
  audit: A('SELECT a.at,a.action,a.detail,u.name actor,p.pid FROM audit_logs a LEFT JOIN users u ON u.id=a.actor_id LEFT JOIN patients p ON p.id=a.patient_id ORDER BY a.id DESC LIMIT 40') })));
app.post('/api/admin/doctors', AD, wrap((q, r) => {
  const b = q.body, email = str(b.email).toLowerCase(), name = str(b.name, 80);
  if (!/^\S+@\S+\.\S+$/.test(email) || name.length < 2 || str(b.password, 100).length < 8) return bad(r, 'Name, email and 8+ char password required.');
  if (G('SELECT 1 FROM users WHERE email=?', email)) return bad(r, 'Email already exists.', 409);
  db.transaction(() => { const id = X("INSERT INTO users(email,pw,role,name) VALUES(?,?,'doctor',?)", email, hash(b.password), name).lastInsertRowid; X('INSERT INTO doctors(user_id,reg_no,specialty,hospital) VALUES(?,?,?,?)', id, str(b.reg_no, 30), str(b.specialty, 50), str(b.hospital, 80)); })();
  audit(q.user.id, null, 'ADMIN_ADD_DOCTOR', email); r.json({ ok: true });
}));
app.post('/api/admin/reseed', AD, wrap((q, r) => { wipe(); r.json({ ok: true, note: 'Demo data reset. Please log in again.' }); }));

/* ---------- realtime: the doctor's monitor joins a room named by its pairing code ---------- */
io.use((s, n) => { const u = parse(s.handshake.auth && s.handshake.auth.token); if (!u) return n(new Error('auth')); s.user = u; n(); });
io.on('connection', s => {
  s.on('join', (code, cb) => {
    const ok = s.user.role === 'doctor' && !!G('SELECT 1 FROM scan_sessions WHERE code=? AND doctor_id=? AND patient_id IS NULL AND expires_at>?', String(code), s.user.id, now());
    if (ok) s.join('pair:' + code); if (typeof cb === 'function') cb({ ok });
  });
});
const PORT = process.env.PORT || 3000;
server.listen(PORT, '0.0.0.0', () => console.log(`MediPass running on http://localhost:${PORT}`));
module.exports = { server };
