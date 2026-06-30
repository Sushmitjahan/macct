'use strict';

/*
  Digital Signature & Message Authentication Online CT
  Static GitHub Pages version

  Important security note:
  A static front-end cannot be tamper-proof. Teacher mode is for preview only.
  Every teacher-mode report is marked as invalid for student submission.
*/

const CONFIG = {
  examTitle: 'Digital Signature & Message Authentication CT',
  durationMinutes: 35,
  teacherPasscode: 'CT-TEACHER-2026',
  course: 'Cryptography and Network Security',
  subject: 'Digital Signature and Message Authentication',
  localStorageKey: 'ds_mac_ct_state_v1',
  teacherAttemptKey: 'ds_mac_teacher_attempted_v1',
  activeTabKey: 'ds_mac_active_exam_tab_v1'
};

const el = (id) => document.getElementById(id);

const entryScreen = el('entryScreen');
const setupScreen = el('setupScreen');
const examScreen = el('examScreen');
const resultScreen = el('resultScreen');
const modePill = el('modePill');
const setupTitle = el('setupTitle');
const teacherWarning = el('teacherWarning');
const teacherPassHint = el('teacherPassHint');
const cameraBox = el('cameraBox');
const cameraPreview = el('cameraPreview');
const examCameraPreview = el('examCameraPreview');
const cameraStatus = el('cameraStatus');
const hiddenCanvas = el('hiddenCanvas');
const startExamBtn = el('startExamBtn');
const backBtn = el('backBtn');
const teacherModeBanner = el('teacherModeBanner');
const questionForm = el('questionForm');
const timerEl = el('timer');
const modeLabel = el('modeLabel');
const cameraLabel = el('cameraLabel');
const flagCount = el('flagCount');
const flagList = el('flagList');
const resultSummary = el('resultSummary');
const answerReview = el('answerReview');

let state = {
  mode: null, // 'student' or 'teacher'
  student: {},
  startedAt: null,
  submittedAt: null,
  timeLeft: CONFIG.durationMinutes * 60,
  cameraRequired: false,
  cameraStarted: false,
  questions: [],
  answers: {},
  flags: [],
  score: 0,
  maxScore: 0,
  finalized: false,
  tabId: Math.random().toString(36).slice(2),
  teacherAttemptedBeforeStudentExam: false
};

let timerInterval = null;
let proctorInterval = null;
let activeTabInterval = null;
let cameraStream = null;
let faceDetector = null;

function nowIso() {
  return new Date().toISOString();
}

function show(screen) {
  [entryScreen, setupScreen, examScreen, resultScreen].forEach(s => s.classList.add('hidden'));
  screen.classList.remove('hidden');
}

function addFlag(code, message, severity = 'medium') {
  const flag = { time: nowIso(), code, message, severity, mode: state.mode };
  state.flags.push(flag);
  renderFlags();
  saveState();
}

function renderFlags() {
  flagCount.textContent = String(state.flags.length);
  flagList.innerHTML = '';
  state.flags.slice(-10).forEach(f => {
    const li = document.createElement('li');
    li.textContent = `${new Date(f.time).toLocaleTimeString()} — ${f.code}: ${f.message}`;
    flagList.appendChild(li);
  });
}

function saveState() {
  try {
    const copy = { ...state, cameraStream: undefined };
    localStorage.setItem(CONFIG.localStorageKey, JSON.stringify(copy));
  } catch (_) {}
}

function clearState() {
  try { localStorage.removeItem(CONFIG.localStorageKey); } catch (_) {}
}

function normalizeAnswer(value) {
  return String(value ?? '')
    .trim()
    .toLowerCase()
    .replace(/[\s]+/g, '')
    .replace(/[;|]/g, ',');
}

function normalizeText(value) {
  return String(value ?? '')
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '');
}

function bigModPow(base, exp, mod) {
  base = BigInt(base); exp = BigInt(exp); mod = BigInt(mod);
  let result = 1n;
  base %= mod;
  while (exp > 0n) {
    if (exp & 1n) result = (result * base) % mod;
    base = (base * base) % mod;
    exp >>= 1n;
  }
  return result;
}

function egcd(a, b) {
  a = BigInt(a); b = BigInt(b);
  if (b === 0n) return [a, 1n, 0n];
  const [g, x1, y1] = egcd(b, a % b);
  return [g, y1, x1 - (a / b) * y1];
}

function modInv(a, m) {
  a = ((BigInt(a) % BigInt(m)) + BigInt(m)) % BigInt(m);
  const [g, x] = egcd(a, m);
  if (g !== 1n) throw new Error(`No inverse for ${a} mod ${m}`);
  return ((x % BigInt(m)) + BigInt(m)) % BigInt(m);
}

function gcd(a, b) {
  a = Math.abs(Number(a)); b = Math.abs(Number(b));
  while (b) [a, b] = [b, a % b];
  return a;
}

function makeSeed(str) {
  let h = 2166136261;
  for (let i = 0; i < str.length; i++) {
    h ^= str.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return h >>> 0;
}

function makeRng(seedStr) {
  let x = makeSeed(seedStr) || 123456789;
  return function() {
    x ^= x << 13; x >>>= 0;
    x ^= x >>> 17; x >>>= 0;
    x ^= x << 5; x >>>= 0;
    return (x >>> 0) / 4294967296;
  };
}

function pick(rng, arr) {
  return arr[Math.floor(rng() * arr.length)];
}

function randInt(rng, min, max) {
  return Math.floor(rng() * (max - min + 1)) + min;
}

function makeQuestions(studentId) {
  const seed = `${studentId}|${new Date().toISOString().slice(0, 10)}|DS-MAC-CT`;
  const rng = makeRng(seed);

  const questions = [];

  // Q1: RSA signature
  const rsaSets = [
    { p: 43, q: 59, e: 13, m: 123 },
    { p: 47, q: 71, e: 17, m: 321 },
    { p: 53, q: 61, e: 17, m: 65 },
    { p: 41, q: 67, e: 11, m: 222 },
    { p: 37, q: 73, e: 17, m: 145 }
  ];
  const rsa = pick(rng, rsaSets);
  const n = BigInt(rsa.p * rsa.q);
  const phi = BigInt((rsa.p - 1) * (rsa.q - 1));
  const d = modInv(BigInt(rsa.e), phi);
  const s = bigModPow(BigInt(rsa.m), d, n);
  const v = bigModPow(s, BigInt(rsa.e), n);
  questions.push({
    id: 'q1', points: 6,
    title: 'RSA Digital Signature',
    text: `Given p = ${rsa.p}, q = ${rsa.q}, public exponent e = ${rsa.e}, and message representative m = ${rsa.m}.\nFind n, φ(n), private exponent d, signature s = m^d mod n, and verification value v = s^e mod n.`,
    format: 'n,phi,d,s,v',
    correct: `${n},${phi},${d},${s},${v}`,
    grader: exactGrader
  });

  // Q2: ElGamal signature
  const elgamalSets = [
    { p: 467, g: 2, x: 127, k: 211, m: 123 },
    { p: 383, g: 5, x: 91, k: 151, m: 177 },
    { p: 359, g: 7, x: 83, k: 101, m: 221 },
    { p: 431, g: 3, x: 111, k: 157, m: 205 }
  ].filter(t => gcd(t.k, t.p - 1) === 1);
  const eg = pick(rng, elgamalSets);
  const y = bigModPow(BigInt(eg.g), BigInt(eg.x), BigInt(eg.p));
  const r = bigModPow(BigInt(eg.g), BigInt(eg.k), BigInt(eg.p));
  const kinv = modInv(BigInt(eg.k), BigInt(eg.p - 1));
  let sval = (kinv * (BigInt(eg.m) - BigInt(eg.x) * r)) % BigInt(eg.p - 1);
  sval = (sval + BigInt(eg.p - 1)) % BigInt(eg.p - 1);
  questions.push({
    id: 'q2', points: 6,
    title: 'ElGamal Digital Signature',
    text: `For ElGamal signature, p = ${eg.p}, g = ${eg.g}, private key x = ${eg.x}, random nonce k = ${eg.k}, and message hash h(m) = ${eg.m}.\nFind public key y = g^x mod p, r = g^k mod p, and s = k^{-1}(h(m) - xr) mod (p - 1).`,
    format: 'y,r,s',
    correct: `${y},${r},${sval}`,
    grader: exactGrader
  });

  // Q3: DSA nonce reuse attack
  const dsaSets = [
    { q: 101, r: 37, x: 29, k: 17, h1: 44, h2: 83 },
    { q: 113, r: 41, x: 52, k: 19, h1: 65, h2: 28 },
    { q: 127, r: 59, x: 74, k: 23, h1: 91, h2: 15 },
    { q: 131, r: 47, x: 88, k: 29, h1: 107, h2: 36 }
  ];
  const ds = pick(rng, dsaSets);
  const s1 = (BigInt(ds.h1) + BigInt(ds.x) * BigInt(ds.r)) * modInv(BigInt(ds.k), BigInt(ds.q)) % BigInt(ds.q);
  const s2 = (BigInt(ds.h2) + BigInt(ds.x) * BigInt(ds.r)) * modInv(BigInt(ds.k), BigInt(ds.q)) % BigInt(ds.q);
  const recK = ((BigInt(ds.h1 - ds.h2) * modInv(BigInt(Number(s1) - Number(s2)), BigInt(ds.q))) % BigInt(ds.q) + BigInt(ds.q)) % BigInt(ds.q);
  const recX = (((s1 * recK - BigInt(ds.h1)) * modInv(BigInt(ds.r), BigInt(ds.q))) % BigInt(ds.q) + BigInt(ds.q)) % BigInt(ds.q);
  questions.push({
    id: 'q3', points: 6,
    title: 'DSA Nonce Reuse Attack',
    text: `In DSA, two signatures reuse the same nonce, so the same r is observed.\nq = ${ds.q}, r = ${ds.r}, h1 = ${ds.h1}, h2 = ${ds.h2}, s1 = ${s1}, s2 = ${s2}.\nRecover the reused nonce k and the private key x.\nUse: k = (h1 - h2)(s1 - s2)^{-1} mod q and x = (s1k - h1)r^{-1} mod q.`,
    format: 'k,x',
    correct: `${recK},${recX}`,
    grader: exactGrader
  });

  // Q4: CBC-MAC toy calculation
  const macKey = randInt(rng, 20, 80);
  const blocks = [randInt(rng, 10, 90), randInt(rng, 10, 90), randInt(rng, 10, 90)];
  let c = 0;
  for (const b of blocks) c = ((c ^ b) + macKey) % 256;
  questions.push({
    id: 'q4', points: 4,
    title: 'CBC-MAC Calculation Using Toy Cipher',
    text: `A toy CBC-MAC uses IV = 0 and toy block cipher E_K(x) = (x + K) mod 256.\nKey K = ${macKey}. Message blocks are M1 = ${blocks[0]}, M2 = ${blocks[1]}, M3 = ${blocks[2]}.\nFor each block: C_i = E_K(M_i XOR C_{i-1}). The MAC tag is C3.\nFind the final MAC tag.`,
    format: 'tag',
    correct: `${c}`,
    grader: exactGrader
  });

  // Q5: HMAC conceptual MCQ
  questions.push({
    id: 'q5', points: 3,
    title: 'HMAC Security Concept',
    text: `Which statement is the most correct?\nA. HMAC provides confidentiality of the message.\nB. HMAC provides message integrity and source authentication using a shared secret key.\nC. HMAC is a public-key digital signature scheme.\nD. HMAC can be verified by anyone without knowing the secret key.`,
    format: 'A/B/C/D',
    correct: 'B',
    grader: exactGrader
  });

  // Q6: Digital signature vs MAC
  questions.push({
    id: 'q6', points: 3,
    title: 'Digital Signature vs MAC',
    text: `Which property is provided by a digital signature but not normally provided by a shared-key MAC?\nA. Message integrity\nB. Authentication\nC. Non-repudiation / public verifiability\nD. Error correction`,
    format: 'A/B/C/D',
    correct: 'C',
    grader: exactGrader
  });

  // Q7: Birthday/security strength
  const bits = pick(rng, [128, 160, 192, 224, 256]);
  questions.push({
    id: 'q7', points: 3,
    title: 'Hash Collision Security',
    text: `A digital signature scheme signs a ${bits}-bit hash value. Approximately how many operations are needed for a generic collision attack using the birthday principle?\nGive the answer as 2^x.`,
    format: '2^x',
    correct: `2^${bits / 2}`,
    grader: powerGrader(bits / 2)
  });

  // Q8: MAC attack / replay
  questions.push({
    id: 'q8', points: 4,
    title: 'Replay Attack Prevention in Message Authentication',
    text: `A sender sends message M with MAC_K(M). An attacker records the valid pair and sends the same pair again later. The MAC still verifies. Which extra value should be included inside the MAC input to prevent this replay problem?\nA. Random public exponent only\nB. Timestamp or nonce or sequence number\nC. Larger font size in the message\nD. Public key certificate only`,
    format: 'A/B/C/D',
    correct: 'B',
    grader: exactGrader
  });

  return questions;
}

function exactGrader(student, correct) {
  return normalizeAnswer(student) === normalizeAnswer(correct);
}

function powerGrader(expectedPower) {
  return function(student) {
    const n = normalizeAnswer(student).replace('**', '^');
    return n === `2^${expectedPower}` || n === `2${expectedPower}` || n === `${expectedPower}`;
  };
}

function renderQuestions() {
  questionForm.innerHTML = '';
  state.maxScore = state.questions.reduce((sum, q) => sum + q.points, 0);
  state.questions.forEach((q, idx) => {
    const div = document.createElement('div');
    div.className = 'question-card';
    div.innerHTML = `
      <span class="points">${q.points} marks</span>
      <h3>Question ${idx + 1}: ${q.title}</h3>
      <div class="question-text">${escapeHtml(q.text)}</div>
      <p class="answer-format"><strong>Answer format:</strong> ${escapeHtml(q.format)}</p>
      <label>Your Answer
        <input name="${q.id}" id="answer_${q.id}" type="text" autocomplete="off" placeholder="Type answer here" />
      </label>
    `;
    questionForm.appendChild(div);
  });
}

function escapeHtml(str) {
  return String(str).replace(/[&<>'"]/g, ch => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', "'": '&#39;', '"': '&quot;'
  }[ch]));
}

async function startCamera() {
  if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
    addFlag('camera-api-missing', 'Browser does not support camera API.', 'high');
    throw new Error('Camera API is not available in this browser. Use Chrome/Edge with HTTPS or localhost.');
  }
  cameraStatus.textContent = 'Requesting camera permission...';
  const stream = await navigator.mediaDevices.getUserMedia({ video: true, audio: false });
  cameraStream = stream;
  cameraPreview.srcObject = stream;
  examCameraPreview.srcObject = stream;
  state.cameraStarted = true;
  cameraStatus.textContent = 'Camera is active.';
  cameraLabel.textContent = 'Active';
  try {
    if ('FaceDetector' in window) {
      faceDetector = new FaceDetector({ fastMode: true, maxDetectedFaces: 3 });
    }
  } catch (_) { faceDetector = null; }
}

function stopCamera() {
  if (cameraStream) {
    cameraStream.getTracks().forEach(t => t.stop());
    cameraStream = null;
  }
}

function sampleCameraForFlags() {
  if (!state.cameraRequired || !state.cameraStarted || !cameraStream) return;
  const video = examCameraPreview;
  if (!video.videoWidth || !video.videoHeight) {
    addFlag('camera-frame-unavailable', 'Camera frame could not be read.', 'medium');
    return;
  }
  const ctx = hiddenCanvas.getContext('2d', { willReadFrequently: true });
  hiddenCanvas.width = Math.min(320, video.videoWidth);
  hiddenCanvas.height = Math.floor(hiddenCanvas.width * video.videoHeight / video.videoWidth);
  ctx.drawImage(video, 0, 0, hiddenCanvas.width, hiddenCanvas.height);
  const img = ctx.getImageData(0, 0, hiddenCanvas.width, hiddenCanvas.height).data;
  let brightness = 0;
  for (let i = 0; i < img.length; i += 4 * 20) {
    brightness += (img[i] + img[i + 1] + img[i + 2]) / 3;
  }
  brightness = brightness / (img.length / (4 * 20));
  if (brightness < 25) addFlag('camera-dark', 'Camera image is too dark or blocked.', 'medium');

  if (faceDetector) {
    faceDetector.detect(hiddenCanvas).then(faces => {
      if (!faces || faces.length === 0) addFlag('face-missing', 'No face detected in camera frame.', 'medium');
      if (faces && faces.length > 1) addFlag('face-multiple', 'Multiple faces detected in camera frame.', 'high');
    }).catch(() => {
      // FaceDetector failure is not a student fault.
    });
  }
}

function enterMode(mode) {
  state.mode = mode;
  state.cameraRequired = mode === 'student';
  modePill.textContent = mode === 'student' ? 'Student Exam Mode' : 'Teacher Preview Mode';
  setupTitle.textContent = mode === 'student' ? 'Student Exam Setup' : 'Teacher Preview Setup';
  teacherWarning.classList.toggle('hidden', mode !== 'teacher');
  teacherPassHint.classList.toggle('hidden', mode !== 'teacher');
  cameraBox.classList.toggle('hidden', mode !== 'student');
  el('teacherPasscode').closest('label').classList.toggle('hidden', mode !== 'teacher');

  if (mode === 'teacher') {
    try { localStorage.setItem(CONFIG.teacherAttemptKey, nowIso()); } catch (_) {}
  }
  show(setupScreen);
}

function validateSetup() {
  const name = el('studentName').value.trim();
  const id = el('studentId').value.trim();
  const section = el('studentSection').value.trim();
  const pass = el('teacherPasscode').value;

  if (!name || !id) {
    alert('Please enter student name and student ID/roll.');
    return null;
  }

  if (state.mode === 'teacher' && pass !== CONFIG.teacherPasscode) {
    try { localStorage.setItem(CONFIG.teacherAttemptKey, nowIso()); } catch (_) {}
    alert('Wrong teacher passcode. This attempt has been marked locally.');
    return null;
  }

  return { name, id, section };
}

async function startExam() {
  const student = validateSetup();
  if (!student) return;

  startExamBtn.disabled = true;
  try {
    state.student = student;
    state.startedAt = nowIso();
    state.timeLeft = CONFIG.durationMinutes * 60;
    state.questions = makeQuestions(student.id);
    state.teacherAttemptedBeforeStudentExam = Boolean(localStorage.getItem(CONFIG.teacherAttemptKey));

    if (state.mode === 'student') {
      await startCamera();
      if (state.teacherAttemptedBeforeStudentExam) {
        addFlag('teacher-option-attempted-before-student-exam', 'Teacher entry option was attempted on this browser before student exam mode.', 'high');
      }
    } else {
      addFlag('teacher-mode-used', 'Exam was started in Teacher Preview Mode. Camera was not required.', 'high');
      addFlag('not-valid-student-submission', 'This report is not valid as a student submission because teacher mode was used.', 'high');
      cameraLabel.textContent = 'Not required in teacher mode';
    }

    modeLabel.textContent = state.mode === 'student' ? 'Student Exam Mode' : 'Teacher Preview Mode';
    teacherModeBanner.classList.toggle('hidden', state.mode !== 'teacher');
    examCameraPreview.classList.toggle('hidden', state.mode !== 'student');
    renderQuestions();
    renderFlags();
    show(examScreen);
    saveState();
    beginTimer();
    beginProctoring();

    try {
      await document.documentElement.requestFullscreen();
    } catch (_) {
      addFlag('fullscreen-not-started', 'Fullscreen could not be started.', 'medium');
    }
  } catch (err) {
    alert(err.message || 'Could not start exam.');
    if (state.mode === 'student') addFlag('camera-start-failed', 'Student mode could not start because camera permission failed.', 'high');
  } finally {
    startExamBtn.disabled = false;
  }
}

function beginTimer() {
  clearInterval(timerInterval);
  updateTimer();
  timerInterval = setInterval(() => {
    state.timeLeft -= 1;
    updateTimer();
    saveState();
    if (state.timeLeft <= 0) {
      addFlag('time-over', 'Time expired. Auto-submitting exam.', 'medium');
      submitExam();
    }
  }, 1000);
}

function updateTimer() {
  const m = Math.max(0, Math.floor(state.timeLeft / 60));
  const s = Math.max(0, state.timeLeft % 60);
  timerEl.textContent = `${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')}`;
}

function beginProctoring() {
  clearInterval(proctorInterval);
  clearInterval(activeTabInterval);
  proctorInterval = setInterval(sampleCameraForFlags, 15000);
  activeTabInterval = setInterval(() => {
    const payload = { tabId: state.tabId, time: Date.now(), mode: state.mode, studentId: state.student.id };
    const previousRaw = localStorage.getItem(CONFIG.activeTabKey);
    if (previousRaw) {
      try {
        const previous = JSON.parse(previousRaw);
        if (previous.tabId !== state.tabId && Date.now() - previous.time < 8000) {
          addFlag('multiple-tabs-detected', 'Another active exam tab was detected in this browser.', 'high');
        }
      } catch (_) {}
    }
    localStorage.setItem(CONFIG.activeTabKey, JSON.stringify(payload));
  }, 5000);
}

function collectAnswers() {
  const formData = new FormData(questionForm);
  const answers = {};
  for (const q of state.questions) answers[q.id] = String(formData.get(q.id) || '').trim();
  state.answers = answers;
}

function gradeExam() {
  collectAnswers();
  let score = 0;
  const details = state.questions.map(q => {
    const studentAnswer = state.answers[q.id] || '';
    const correct = q.correct;
    const ok = q.grader(studentAnswer, correct);
    if (ok) score += q.points;
    return {
      id: q.id,
      title: q.title,
      points: q.points,
      studentAnswer,
      correctAnswer: correct,
      isCorrect: ok
    };
  });
  state.score = score;
  state.maxScore = state.questions.reduce((sum, q) => sum + q.points, 0);
  return details;
}

function submitExam() {
  if (state.finalized) return;
  const confirmText = state.mode === 'teacher'
    ? 'Submit teacher preview report? It will be marked invalid for student submission.'
    : 'Submit final CT? You cannot edit after submission.';
  if (state.timeLeft > 0 && !confirm(confirmText)) return;

  state.finalized = true;
  state.submittedAt = nowIso();
  const details = gradeExam();
  clearInterval(timerInterval);
  clearInterval(proctorInterval);
  clearInterval(activeTabInterval);
  stopCamera();
  try { if (document.fullscreenElement) document.exitFullscreen(); } catch (_) {}
  renderResult(details);
  saveState();
  show(resultScreen);
}

function reportObject(details = null) {
  const reviewDetails = details || gradeExam();
  return {
    examTitle: CONFIG.examTitle,
    course: CONFIG.course,
    subject: CONFIG.subject,
    mode: state.mode,
    cameraRequired: state.cameraRequired,
    cameraStarted: state.cameraStarted,
    validForStudentSubmission: state.mode === 'student',
    invalidReason: state.mode === 'teacher' ? 'Teacher Preview Mode used; camera not required.' : '',
    teacherModeUsed: state.mode === 'teacher',
    teacherAttemptedBeforeStudentExam: state.teacherAttemptedBeforeStudentExam,
    student: state.student,
    startedAt: state.startedAt,
    submittedAt: state.submittedAt,
    durationMinutes: CONFIG.durationMinutes,
    score: state.score,
    maxScore: state.maxScore,
    percentage: state.maxScore ? Number(((state.score / state.maxScore) * 100).toFixed(2)) : 0,
    flags: state.flags,
    answers: reviewDetails
  };
}

function renderResult(details) {
  const report = reportObject(details);
  const validity = report.validForStudentSubmission
    ? '<span class="correct">Valid student-mode report</span>'
    : '<span class="wrong">NOT VALID FOR STUDENT SUBMISSION — Teacher Preview Mode used</span>';

  resultSummary.innerHTML = `
    <table class="result-table">
      <tr><th>Name</th><td>${escapeHtml(report.student.name)}</td></tr>
      <tr><th>ID/Roll</th><td>${escapeHtml(report.student.id)}</td></tr>
      <tr><th>Section</th><td>${escapeHtml(report.student.section || '-')}</td></tr>
      <tr><th>Mode</th><td>${escapeHtml(report.mode)}</td></tr>
      <tr><th>Validity</th><td>${validity}</td></tr>
      <tr><th>Score</th><td><strong>${report.score} / ${report.maxScore}</strong> (${report.percentage}%)</td></tr>
      <tr><th>Proctoring Flags</th><td>${report.flags.length}</td></tr>
      <tr><th>Started</th><td>${escapeHtml(report.startedAt)}</td></tr>
      <tr><th>Submitted</th><td>${escapeHtml(report.submittedAt)}</td></tr>
    </table>
  `;

  answerReview.innerHTML = '<h3>Answer Review</h3>' + details.map((d, idx) => `
    <div class="question-card">
      <h3>Q${idx + 1}. ${escapeHtml(d.title)} <span class="${d.isCorrect ? 'correct' : 'wrong'}">${d.isCorrect ? 'Correct' : 'Wrong'}</span></h3>
      <p><strong>Student answer:</strong> ${escapeHtml(d.studentAnswer || '(blank)')}</p>
      <p><strong>Correct answer:</strong> ${escapeHtml(d.correctAnswer)}</p>
      <p><strong>Marks:</strong> ${d.isCorrect ? d.points : 0} / ${d.points}</p>
    </div>
  `).join('');
}

function download(filename, text, type = 'text/plain') {
  const blob = new Blob([text], { type });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

function safeFilePart(str) {
  return String(str || 'unknown').replace(/[^a-z0-9_-]+/gi, '_').slice(0, 60);
}

function downloadJson() {
  const report = reportObject();
  const filename = `DS_MAC_CT_${safeFilePart(report.student.id)}_${safeFilePart(report.mode)}.json`;
  download(filename, JSON.stringify(report, null, 2), 'application/json');
}

function downloadCsv() {
  const report = reportObject();
  const lines = [];
  lines.push(['Field', 'Value'].join(','));
  const flat = {
    examTitle: report.examTitle,
    course: report.course,
    subject: report.subject,
    mode: report.mode,
    validForStudentSubmission: report.validForStudentSubmission,
    invalidReason: report.invalidReason,
    studentName: report.student.name,
    studentId: report.student.id,
    section: report.student.section,
    startedAt: report.startedAt,
    submittedAt: report.submittedAt,
    score: report.score,
    maxScore: report.maxScore,
    percentage: report.percentage,
    cameraRequired: report.cameraRequired,
    cameraStarted: report.cameraStarted,
    teacherModeUsed: report.teacherModeUsed,
    teacherAttemptedBeforeStudentExam: report.teacherAttemptedBeforeStudentExam,
    flagCount: report.flags.length
  };
  for (const [k, v] of Object.entries(flat)) lines.push([csv(k), csv(v)].join(','));
  lines.push('');
  lines.push(['Question', 'Title', 'Student Answer', 'Correct Answer', 'Correct', 'Points'].map(csv).join(','));
  report.answers.forEach((a, i) => lines.push([i + 1, a.title, a.studentAnswer, a.correctAnswer, a.isCorrect, a.points].map(csv).join(',')));
  lines.push('');
  lines.push(['Flag Time', 'Code', 'Severity', 'Message'].map(csv).join(','));
  report.flags.forEach(f => lines.push([f.time, f.code, f.severity, f.message].map(csv).join(',')));
  const filename = `DS_MAC_CT_${safeFilePart(report.student.id)}_${safeFilePart(report.mode)}.csv`;
  download(filename, lines.join('\n'), 'text/csv');
}

function csv(value) {
  const s = String(value ?? '');
  return `"${s.replace(/"/g, '""')}"`;
}

// UI events
el('studentEnterBtn').addEventListener('click', () => enterMode('student'));
el('teacherEnterBtn').addEventListener('click', () => enterMode('teacher'));
startExamBtn.addEventListener('click', startExam);
backBtn.addEventListener('click', () => show(entryScreen));
el('submitBtnTop').addEventListener('click', submitExam);
el('submitBtnBottom').addEventListener('click', submitExam);
el('downloadJsonBtn').addEventListener('click', downloadJson);
el('downloadCsvBtn').addEventListener('click', downloadCsv);
el('printBtn').addEventListener('click', () => window.print());

// Proctoring events
window.addEventListener('blur', () => {
  if (!examScreen.classList.contains('hidden') && !state.finalized) addFlag('window-focus-lost', 'Browser window lost focus.', 'medium');
});

document.addEventListener('visibilitychange', () => {
  if (!examScreen.classList.contains('hidden') && !state.finalized && document.hidden) {
    addFlag('tab-hidden', 'Exam page became hidden / possible tab switch.', 'high');
  }
});

document.addEventListener('fullscreenchange', () => {
  if (!examScreen.classList.contains('hidden') && !state.finalized && !document.fullscreenElement) {
    addFlag('fullscreen-exited', 'Fullscreen mode was exited.', 'medium');
  }
});

['copy', 'cut', 'paste', 'contextmenu'].forEach(evt => {
  document.addEventListener(evt, (e) => {
    if (!examScreen.classList.contains('hidden') && !state.finalized) {
      addFlag(`${evt}-attempt`, `${evt} action was attempted during exam.`, 'medium');
      if (evt !== 'copy') e.preventDefault();
    }
  });
});

document.addEventListener('keydown', (e) => {
  if (examScreen.classList.contains('hidden') || state.finalized) return;
  const key = e.key.toLowerCase();
  if ((e.ctrlKey || e.metaKey) && ['c', 'v', 'x', 'a', 'p', 's', 'u'].includes(key)) {
    addFlag('shortcut-attempt', `Keyboard shortcut Ctrl/Cmd+${key.toUpperCase()} attempted.`, 'medium');
    if (['v', 'x', 'p', 's', 'u'].includes(key)) e.preventDefault();
  }
});

window.addEventListener('beforeunload', (e) => {
  if (!examScreen.classList.contains('hidden') && !state.finalized) {
    e.preventDefault();
    e.returnValue = '';
  }
});

show(entryScreen);
