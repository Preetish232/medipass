const { DatabaseSync } = require('node:sqlite'), crypto = require('crypto');
const db = new DatabaseSync(process.env.DB_FILE || 'medipass.db');
db.pragma = s => db.exec('PRAGMA ' + s);
db.transaction = f => (...a) => { db.exec('BEGIN'); try { const r = f(...a); db.exec('COMMIT'); return r; } catch (e) { db.exec('ROLLBACK'); throw e; } };
db.pragma('journal_mode = WAL'); db.pragma('foreign_keys = ON');
const hash = p => { const s = crypto.randomBytes(16).toString('hex'); return s + ':' + crypto.scryptSync(String(p), s, 32).toString('hex'); };
const verify = (p, h) => { const [s, k] = String(h).split(':'); if (!k) return false; const x = crypto.scryptSync(String(p), s, 32), y = Buffer.from(k, 'hex'); return x.length === y.length && crypto.timingSafeEqual(x, y); };
const TS = "TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))";
db.exec(`
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, email TEXT UNIQUE NOT NULL, pw TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN('patient','doctor','admin')), name TEXT NOT NULL, created_at ${TS});
CREATE TABLE IF NOT EXISTS patients(id INTEGER PRIMARY KEY, user_id INTEGER UNIQUE NOT NULL REFERENCES users(id) ON DELETE CASCADE, pid TEXT UNIQUE NOT NULL, dob TEXT, sex TEXT, blood_group TEXT, phone TEXT, emergency_contact TEXT, surgeries TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS doctors(id INTEGER PRIMARY KEY, user_id INTEGER UNIQUE NOT NULL REFERENCES users(id) ON DELETE CASCADE, reg_no TEXT, specialty TEXT, hospital TEXT);
CREATE TABLE IF NOT EXISTS patient_allergies(id INTEGER PRIMARY KEY, patient_id INTEGER NOT NULL REFERENCES patients(id) ON DELETE CASCADE, substance TEXT NOT NULL, reaction TEXT, severity TEXT NOT NULL CHECK(severity IN('Critical','High','Moderate')));
CREATE TABLE IF NOT EXISTS medical_conditions(id INTEGER PRIMARY KEY, patient_id INTEGER NOT NULL REFERENCES patients(id) ON DELETE CASCADE, name TEXT NOT NULL, since TEXT);
CREATE TABLE IF NOT EXISTS medications(id INTEGER PRIMARY KEY, patient_id INTEGER NOT NULL REFERENCES patients(id) ON DELETE CASCADE, name TEXT NOT NULL, dose TEXT, active INTEGER DEFAULT 1, started ${TS});
CREATE TABLE IF NOT EXISTS medication_history(id INTEGER PRIMARY KEY, patient_id INTEGER NOT NULL REFERENCES patients(id) ON DELETE CASCADE, medication_id INTEGER NOT NULL REFERENCES medications(id) ON DELETE CASCADE, action TEXT NOT NULL, doctor_id INTEGER REFERENCES users(id), at ${TS});
CREATE TABLE IF NOT EXISTS prescriptions(id INTEGER PRIMARY KEY, patient_id INTEGER NOT NULL REFERENCES patients(id) ON DELETE CASCADE, doctor_id INTEGER REFERENCES users(id), drug TEXT NOT NULL, dose TEXT, instructions TEXT, at ${TS});
CREATE TABLE IF NOT EXISTS diagnoses(id INTEGER PRIMARY KEY, patient_id INTEGER NOT NULL REFERENCES patients(id) ON DELETE CASCADE, doctor_id INTEGER REFERENCES users(id), text TEXT NOT NULL, at ${TS});
CREATE TABLE IF NOT EXISTS consultations(id INTEGER PRIMARY KEY, patient_id INTEGER NOT NULL REFERENCES patients(id) ON DELETE CASCADE, doctor_id INTEGER REFERENCES users(id), note TEXT NOT NULL, at ${TS});
CREATE TABLE IF NOT EXISTS lab_reports(id INTEGER PRIMARY KEY, patient_id INTEGER NOT NULL REFERENCES patients(id) ON DELETE CASCADE, title TEXT NOT NULL, result TEXT, flag TEXT, source TEXT, at ${TS});
CREATE TABLE IF NOT EXISTS patient_access_permissions(patient_id INTEGER NOT NULL REFERENCES patients(id) ON DELETE CASCADE, doctor_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, granted INTEGER NOT NULL CHECK(granted IN(0,1)), PRIMARY KEY(patient_id, doctor_id));
CREATE TABLE IF NOT EXISTS scan_sessions(id INTEGER PRIMARY KEY, code TEXT NOT NULL, doctor_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, patient_id INTEGER REFERENCES patients(id) ON DELETE CASCADE, emergency INTEGER DEFAULT 0, created_at ${TS}, expires_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS qr_tokens(hash TEXT PRIMARY KEY, patient_id INTEGER NOT NULL REFERENCES patients(id) ON DELETE CASCADE, expires_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit_logs(id INTEGER PRIMARY KEY, actor_id INTEGER, patient_id INTEGER, action TEXT NOT NULL, detail TEXT, at ${TS});
CREATE TABLE IF NOT EXISTS drug_interactions(id INTEGER PRIMARY KEY, drug_a TEXT NOT NULL, drug_b TEXT NOT NULL, severity TEXT NOT NULL, description TEXT NOT NULL, caution TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS ix_scan ON scan_sessions(code, doctor_id, patient_id);
CREATE INDEX IF NOT EXISTS ix_audit ON audit_logs(patient_id, at);
CREATE INDEX IF NOT EXISTS ix_meds ON medications(patient_id, active);
`);
const TABLES = ['audit_logs','qr_tokens','scan_sessions','patient_access_permissions','lab_reports','consultations','diagnoses','prescriptions','medication_history','medications','medical_conditions','patient_allergies','doctors','patients','users','drug_interactions'];
function seed() {
  if (db.prepare('SELECT COUNT(*) n FROM users').get().n) return;
  const U = db.prepare('INSERT INTO users(email,pw,role,name) VALUES(?,?,?,?)'), run = (s, ...a) => db.prepare(s).run(...a);
  db.transaction(() => {
    U.run('admin@medipass.demo', hash('Admin@123'), 'admin', 'System Admin');
    [['d1','Dr. Anjali Rao','General Medicine','MH-10231','City Care Hospital'],['d2','Dr. Vikram Shah','Cardiology','MH-20877','Sunrise Heart Institute'],['d3','Dr. Meera Das','Endocrinology','MH-30455','Lakeview Clinic']].forEach(([e,n,sp,rg,h]) => {
      const id = U.run(e + '@medipass.demo', hash('Doctor@123'), 'doctor', n).lastInsertRowid;
      run('INSERT INTO doctors(user_id,reg_no,specialty,hospital) VALUES(?,?,?,?)', id, rg, sp, h);
    });
    let cnt = 0;
    const mk = (n, e, dob, sex, bg, ph, ec, sur, o) => {
      const uid = U.run(e, hash('Patient@123'), 'patient', n).lastInsertRowid, pid = 'MP-' + (1000 + ++cnt);
      const id = run('INSERT INTO patients(user_id,pid,dob,sex,blood_group,phone,emergency_contact,surgeries) VALUES(?,?,?,?,?,?,?,?)', uid, pid, dob, sex, bg, ph, ec, sur).lastInsertRowid;
      (o.al || []).forEach(a => run('INSERT INTO patient_allergies(patient_id,substance,reaction,severity) VALUES(?,?,?,?)', id, ...a));
      (o.co || []).forEach(c => run('INSERT INTO medical_conditions(patient_id,name,since) VALUES(?,?,?)', id, ...c));
      (o.me || []).forEach(m => { const mid = run('INSERT INTO medications(patient_id,name,dose,started) VALUES(?,?,?,?)', id, m[0], m[1], m[2]).lastInsertRowid; run("INSERT INTO medication_history(patient_id,medication_id,action,doctor_id,at) VALUES(?,?,'STARTED',?,?)", id, mid, m[3], m[2]); run('INSERT INTO prescriptions(patient_id,doctor_id,drug,dose,instructions,at) VALUES(?,?,?,?,?,?)', id, m[3], m[0], m[1], 'Long-term', m[2]); });
      (o.dx || []).forEach(d => run('INSERT INTO diagnoses(patient_id,text,at,doctor_id) VALUES(?,?,?,?)', id, ...d));
      (o.cn || []).forEach(d => run('INSERT INTO consultations(patient_id,note,at,doctor_id) VALUES(?,?,?,?)', id, ...d));
      (o.lab || []).forEach(l => run("INSERT INTO lab_reports(patient_id,title,result,flag,at,source) VALUES(?,?,?,?,?,'lab')", id, ...l));
      return id;
    };
    mk('Aarav Mehta','p1@medipass.demo','1968-04-12','Male','B+','9800000001','Neha Mehta (wife) 9800000011','Appendectomy 2009',
      {al:[['Penicillin','Anaphylaxis','Critical']],co:[['Type 2 Diabetes','2023'],['Hypertension','2021']],
       me:[['Metformin','500 mg BD','2023-03-12',4],['Lisinopril','10 mg OD','2021-08-02',2],['Aspirin','75 mg OD','2022-01-10',2],['Atorvastatin','20 mg HS','2023-03-12',4]],
       dx:[['Type 2 diabetes mellitus','2023-03-12',4],['Essential hypertension','2021-08-02',2]],
       cn:[['Diabetes follow-up. Diet counselling given. Continue current therapy.','2026-09-14',4],['BP review: well controlled on lisinopril.','2026-03-02',2]],
       lab:[['HbA1c','7.8 % (target <7)','High','2026-09-10'],['Creatinine','1.1 mg/dL','Normal','2026-09-10'],['LDL','118 mg/dL','High','2026-09-10']]});
    mk('Priya Nair','p2@medipass.demo','1992-02-20','Female','O+','9800000002','Suresh Nair (father) 9800000012','',
      {al:[['Sulfa','Skin rash','Moderate']],co:[['Asthma','2022']],me:[['Salbutamol','2 puffs PRN','2022-05-01',3]],dx:[['Mild persistent asthma','2022-05-01',3]],lab:[['Peak flow','380 L/min','Normal','2026-06-01']]});
    mk('Rohan Iyer','p3@medipass.demo','1959-09-03','Male','A-','9800000003','Lata Iyer (wife) 9800000013','',
      {co:[['Chronic Kidney Disease stage 3','2020'],['Heart disease (atrial fibrillation)','2019']],me:[['Warfarin','3 mg OD','2019-02-11',3],['Amlodipine','5 mg OD','2020-11-20',3]],dx:[['Atrial fibrillation','2019-02-11',3],['CKD stage 3','2020-11-20',3]],lab:[['eGFR','44 mL/min','Low','2026-08-20'],['INR','2.4','Normal','2026-08-20']]});
    mk('Sana Khan','p4@medipass.demo','1981-06-15','Female','AB+','9800000004','Imran Khan (husband) 9800000014','Cholecystectomy 2015',
      {al:[['NSAID','Gastric bleed','High']],co:[['Hypothyroidism','2018']],me:[['Levothyroxine','75 mcg OD','2018-07-07',4]],dx:[['Primary hypothyroidism','2018-07-07',4]],lab:[['TSH','3.1 mIU/L','Normal','2026-07-01']]});
    mk('Kabir Joshi','p5@medipass.demo','1997-11-30','Male','B-','9800000005','Anita Joshi (mother) 9800000015','',{});
    run('INSERT INTO patient_access_permissions VALUES(1,2,1)');  // Aarav: standing access for Dr. Rao (user 2)
    run('INSERT INTO patient_access_permissions VALUES(5,4,0)');  // Kabir: blocks Dr. Das (user 4)
    [['warfarin','aspirin','High','Increased risk of bleeding.','Monitor INR and for bleeding; review need for combination.'],
     ['warfarin','ibuprofen','High','Increased risk of bleeding.','Avoid where possible; consider alternatives.'],
     ['lisinopril','ibuprofen','Moderate','NSAIDs may reduce antihypertensive effect and impair renal function.','Monitor BP and renal function.'],
     ['lisinopril','spironolactone','High','Risk of hyperkalaemia.','Monitor potassium and renal function.'],
     ['atorvastatin','clarithromycin','High','Raised statin exposure; myopathy risk.','Consider an alternative antibiotic or temporarily hold statin.'],
     ['aspirin','ibuprofen','Moderate','Ibuprofen may blunt the antiplatelet effect of aspirin.','Review need; separate dosing.'],
     ['clopidogrel','omeprazole','Moderate','Omeprazole may reduce clopidogrel activation.','Consider an alternative PPI.'],
     ['sildenafil','nitroglycerin','Critical','Severe hypotension.','Combination is contraindicated.'],
     ['methotrexate','trimethoprim','High','Bone-marrow suppression risk.','Avoid combination.']]
    .forEach(i => run('INSERT INTO drug_interactions(drug_a,drug_b,severity,description,caution) VALUES(?,?,?,?,?)', ...i));
  })();
}
function wipe() { db.pragma('foreign_keys = OFF'); TABLES.forEach(t => db.exec('DELETE FROM ' + t)); db.pragma('foreign_keys = ON'); seed(); }
module.exports = { db, seed, wipe, hash, verify };
