// End-to-end API + realtime test. Usage: npm test  (starts its own server on a temp DB)
process.env.PORT = process.env.PORT || '3457'; process.env.DB_FILE = ':memory:'; process.env.SECRET = 'test';
const { server } = require('./server'); const { io } = require('socket.io-client');
const U = 'http://localhost:' + process.env.PORT; let pass = 0, fail = 0;
const ok = (c, m) => { c ? pass++ : fail++; console.log((c ? '  PASS ' : '  FAIL ') + m); };
async function call(m, p, b, t) { const r = await fetch(U + '/api' + p, { method: m, headers: { 'Content-Type': 'application/json', ...(t ? { Authorization: 'Bearer ' + t } : {}) }, body: b ? JSON.stringify(b) : undefined }); let j = {}; try { j = await r.json(); } catch {} return { s: r.status, j }; }
const login = async (e, p) => (await call('POST', '/auth/login', { email: e + '@medipass.demo', password: p })).j.token;
(async () => {
  const d1 = await login('d1', 'Doctor@123'), d2 = await login('d2', 'Doctor@123'), d3 = await login('d3', 'Doctor@123'), p1 = await login('p1', 'Patient@123'), p5 = await login('p5', 'Patient@123'), ad = await login('admin', 'Admin@123');
  ok(d1 && p1 && ad, 'role logins work');
  ok((await call('POST', '/auth/login', { email: 'd1@medipass.demo', password: 'wrong' })).s === 401, 'wrong password rejected');
  ok((await call('GET', '/admin/overview', null, d1)).s === 403, 'doctor cannot open admin API');
  ok((await call('GET', '/doctor/patient/MP-1001', null, p1)).s === 403, 'patient cannot use doctor API');
  ok((await call('GET', '/patient/record')).s === 401, 'unauthenticated rejected');

  const code = (await call('POST', '/doctor/pair', null, d1)).j.code; ok(/^\d{6}$/.test(code), 'pairing code issued: ' + code);
  const sock = io(U, { auth: { token: d1 } }); let got = null; sock.on('patient', e => got = e);
  await new Promise(r => sock.on('connect', r)); const jr = await new Promise(r => sock.emit('join', code, r)); ok(jr.ok, 'monitor joined pairing room');
  const sock2 = io(U, { auth: { token: d2 } }); let got2 = null; sock2.on('patient', e => got2 = e); await new Promise(r => sock2.on('connect', r));
  const jr2 = await new Promise(r => sock2.emit('join', code, r)); ok(!jr2.ok, "another doctor cannot join this doctor's room");

  ok((await call('GET', '/doctor/patient/MP-1002', null, d1)).s === 403, 'search without scan/consent is blocked');
  ok((await call('POST', '/doctor/scan', { code, token: 'MEDIPASS:DEMO-MP-1002' }, d2)).s === 403, "other doctor cannot use this doctor's pairing code");
  ok((await call('POST', '/doctor/scan', { code, token: 'garbage' }, d1)).s === 400, 'invalid QR rejected');
  ok((await call('POST', '/doctor/scan', { code, token: 'MEDIPASS:nope' }, d1)).s === 404, 'unknown token rejected');
  const sc = await call('POST', '/doctor/scan', { code, token: 'MEDIPASS:DEMO-MP-1001' }, d1); ok(sc.s === 200 && sc.j.name === 'Aarav Mehta', 'scan accepted');
  await new Promise(r => setTimeout(r, 300)); ok(got && got.pid === 'MP-1001', 'realtime event reached monitor'); ok(got2 === null, 'event did NOT reach other doctor');

  const rec = (await call('GET', '/doctor/patient/MP-1001?open=1', null, d1)).j;
  ok(rec.allergies[0].substance === 'Penicillin' && rec.medications.length === 4 && rec.conditions.length === 2, 'full record loads from DB');
  let s = (await call('POST', '/doctor/safety', { pid: 'MP-1001', drug: 'Augmentin' }, d1)).j.alerts; ok(s[0].severity === 'Critical' && /Penicillin/.test(s[0].message), 'allergy alert (Augmentin -> amoxicillin/penicillin)');
  s = (await call('POST', '/doctor/safety', { pid: 'MP-1001', drug: 'Ibuprofen' }, d1)).j.alerts; ok(s.some(a => /Interaction/.test(a.title)) && s.some(a => a.title === 'Comorbidity'), 'interaction + comorbidity alerts (ibuprofen)');
  s = (await call('POST', '/doctor/safety', { pid: 'MP-1001', drug: 'Metformin' }, d1)).j.alerts; ok(s.some(a => a.title === 'Duplicate ingredient'), 'duplicate medication detected');
  s = (await call('POST', '/doctor/safety', { pid: 'MP-1001', drug: 'Zorbex' }, d1)).j.alerts; ok(/unavailable/.test(s[0].message), 'unknown drug -> "interaction information unavailable"');
  let rx = await call('POST', '/doctor/prescriptions', { pid: 'MP-1001', drug: 'Augmentin', dose: '625 mg' }, d1); ok(rx.s === 409, 'critical alert blocks prescribing without override');
  rx = await call('POST', '/doctor/prescriptions', { pid: 'MP-1001', drug: 'Augmentin', dose: '625 mg', override_reason: 'Allergy verified as historical; specialist advice' }, d1); ok(rx.s === 200, 'override with reason saved');
  rx = await call('POST', '/doctor/prescriptions', { pid: 'MP-1001', drug: 'Paracetamol', dose: '500 mg' }, d1); ok(rx.s === 200, 'normal prescription saved');
  ok((await call('POST', '/doctor/consultations', { pid: 'MP-1001', note: 'Test visit' }, d1)).s === 200, 'consultation note saved');
  ok((await call('POST', '/doctor/diagnoses', { pid: 'MP-1001', text: 'Test dx' }, d1)).s === 200, 'diagnosis saved');
  const after = (await call('GET', '/doctor/patient/MP-1001', null, d1)).j; ok(after.medications.some(m => m.name === 'Paracetamol') && after.consultations[0].note === 'Test visit', 'updates persisted and visible');
  const sm = (await call('GET', '/doctor/summary/MP-1001', null, d1)).j; ok(sm.lines.some(l => /Penicillin/.test(l)) && sm.source === 'rule-based', 'rule-based summary with source tags');

  const pr = (await call('GET', '/patient/record', null, p1)).j; ok(pr.prescriptions.some(x => x.drug === 'Paracetamol'), 'patient sees the new prescription');
  const log = (await call('GET', '/patient/access-log', null, p1)).j; ok(log.some(l => l.action === 'SCAN') && log.some(l => l.action === 'PRESCRIBE'), 'patient access log shows scan + prescribe');
  const q = (await call('POST', '/patient/qr', null, p1)).j; ok(q.token.startsWith('MEDIPASS:') && !/Aarav|Penicillin/.test(q.token), 'QR token is opaque');
  const code2 = (await call('POST', '/doctor/pair', null, d3)).j.code;
  ok((await call('POST', '/doctor/scan', { code: code2, token: q.token }, d3)).s === 200, 'real short-lived patient QR token accepted');

  const c3 = (await call('POST', '/doctor/pair', null, d3)).j.code;
  ok((await call('POST', '/doctor/scan', { code: c3, token: 'MEDIPASS:DEMO-MP-1005' }, d3)).s === 403, 'patient-blocked doctor cannot scan (Kabir blocks Dr. Das)');
  await call('PUT', '/patient/permissions/4', { granted: null }, p5);
  ok((await call('POST', '/doctor/scan', { code: c3, token: 'MEDIPASS:DEMO-MP-1005' }, d3)).s === 200, 'after consent change, scan works');

  const em1 = await call('POST', '/doctor/emergency', { pid: 'MP-1002', reason: 'x' }, d1); ok(em1.s === 400, 'emergency needs justification');
  const em = await call('POST', '/doctor/emergency', { pid: 'MP-1002', reason: 'Unconscious patient in casualty' }, d1); ok(em.s === 200 && em.j.restricted && !em.j.prescriptions, 'emergency access restricted + no history');
  ok((await call('POST', '/doctor/prescriptions', { pid: 'MP-1002', drug: 'X' }, d1)).s === 403, 'emergency access is read-only');
  const p2 = await login('p2', 'Patient@123'); ok((await call('GET', '/patient/access-log', null, p2)).j.some(l => l.action === 'EMERGENCY_ACCESS'), 'emergency access visible to patient');

  const reg = await call('POST', '/auth/register', { name: 'Test Patient', email: 'new@x.com', password: 'longpassword', dob: '2000-01-01', sex: 'Male', blood_group: 'O+' }); ok(reg.s === 200, 'patient registration'); 
  ok((await call('POST', '/patient/allergies', { substance: 'Latex', reaction: 'Hives', severity: 'High' }, reg.j.token)).s === 200, 'new patient adds allergy');
  const ov = (await call('GET', '/admin/overview', null, ad)).j; ok(ov.counts.patients === 6 && ov.audit.length > 5, 'admin overview + audit');
  ok((await call('POST', '/admin/reseed', {}, ad)).s === 200 && (await call('POST', '/auth/login', { email: 'd1@medipass.demo', password: 'Doctor@123' })).s === 200, 'admin reseed restores demo data');
  console.log(`\n${pass} passed, ${fail} failed`); sock.close(); sock2.close(); process.exit(fail ? 1 : 0);
})().catch(e => { console.error(e); process.exit(1); });
