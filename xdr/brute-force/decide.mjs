// 무차별 로그인 판단 모듈 (MITRE ATT&CK T1110)
// - 심판은 인터넷 없이 이 파일 하나만 불러 경보마다 decide(alert)를 부른다.
// - import 없음, 파일 읽기·쓰기 없음, 바깥에 묻지 않음. 이 파일 안에서 혼자 계산한다.
// - 판단 결과만 돌려준다. 알림 기록과 판정기 연결은 respond.mjs 가 한다.
// - 아래 PATTERNS 는 xdr/brute-force/patterns.json 을 그대로 옮겨 적은 상수다.

const PATTERNS = Object.freeze([
  Object.freeze({
    id: 'rapid_failures',
    name: '짧은 시간 같은 주소의 로그인 실패 연속',
    mitre: 'T1110',
    minFailures: 15,
    excludeIfDescriptionHas: Object.freeze(['성공했']),
  }),
  Object.freeze({
    id: 'many_accounts_same_password',
    name: '여러 계정에 같은 비밀번호 대입',
    mitre: 'T1110',
    minAccounts: 5,
    descriptionHasAny: Object.freeze(['여러 계정', '같은 비밀번호', '계정 이름을 바꿔']),
  }),
]);

const BLOCK_AT = 0.85;
const ALERT_AT = 0.5;

const round2 = (n) => Math.round(n * 100) / 100;

function toInt(value) {
  const n = Number.parseInt(String(value ?? ''), 10);
  return Number.isFinite(n) && n >= 0 ? n : 0;
}

// 경보에서 판단에 쓸 값만 꺼낸다 (없는 값은 0 또는 빈 값)
function readAlert(alert) {
  const rule = alert && typeof alert === 'object' ? alert.rule ?? {} : {};
  const data = alert && typeof alert === 'object' ? alert.data ?? {} : {};
  const description = typeof rule.description === 'string' ? rule.description : '';
  const mitre = Array.isArray(rule.mitre) ? rule.mitre.map(String) : [];
  const level = toInt(rule.level);
  const failures = toInt(data.count);
  const listed = typeof data.accounts === 'string' ? data.accounts.split(',').filter((s) => s.trim()).length : 0;
  const inText = description.match(/계정\s*(\d+)\s*개/);
  const accounts = Math.max(listed, inText ? toInt(inText[1]) : 0);
  return { description, mitre, level, failures, accounts };
}

function matchPattern(p, a) {
  if (!a.mitre.some((m) => m === p.mitre || m.startsWith(`${p.mitre}.`))) return false;
  if (p.id === 'rapid_failures') {
    return a.failures >= p.minFailures && !p.excludeIfDescriptionHas.some((w) => a.description.includes(w));
  }
  if (p.id === 'many_accounts_same_password') {
    return a.accounts >= p.minAccounts || p.descriptionHasAny.some((w) => a.description.includes(w));
  }
  return false;
}

export function decide(alert) {
  const a = readAlert(alert);
  const isT1110 = a.mitre.some((m) => m === 'T1110' || m.startsWith('T1110.'));

  // 1) T1110 이 아니면 무차별 로그인과 관계없는 정상 이벤트로 기록만 한다
  if (!isT1110) {
    return { action: 'record', confidence: 0.05, reason: 'T1110 해당 없음: 정상 이벤트로 기록' };
  }

  const matched = PATTERNS.filter((p) => matchPattern(p, a));

  // 2) 알려진 패턴과 맞으면 얼마나 뚜렷한지에 따라 확신도를 올린다
  if (matched.length > 0) {
    let confidence = 0.7;
    if (a.level >= 10) confidence += 0.1;                       // Wazuh 규칙 수준이 높음
    if (a.failures >= 30 || a.accounts >= 8) confidence += 0.1; // 규모가 큼
    if (matched.length > 1) confidence += 0.05;                 // 두 패턴이 함께 맞음
    confidence = round2(Math.min(confidence, 0.99));
    const action = confidence >= BLOCK_AT ? 'block' : 'alert';
    return { action, confidence, reason: `T1110 · ${matched.map((p) => p.name).join(' + ')}` };
  }

  // 3) T1110 경보지만 알려진 패턴만큼 뚜렷하지 않음: 막지 않고 알림만
  let confidence = 0.5;
  if (a.level >= 7) confidence += 0.05;
  if (a.failures >= 5) confidence += 0.05;
  confidence = round2(Math.min(confidence, 0.84));
  const action = confidence >= BLOCK_AT ? 'block' : confidence >= ALERT_AT ? 'alert' : 'record';
  return { action, confidence, reason: 'T1110 · 패턴 기준에 못 미치는 실패: 막지 않고 알림' };
}
