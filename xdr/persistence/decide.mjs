// 지속성(몰래 심어진 프로그램) 판단 모듈 (MITRE ATT&CK T1543 서비스, T1053 예약 작업)
// - 심판은 인터넷 없이 이 파일 하나만 불러 경보마다 decide(alert)를 부른다.
// - import 없음, 파일 읽기·쓰기 없음, 바깥에 묻지 않음. 이 파일 안에서 혼자 계산한다.
// - 판단 결과만 돌려준다. 알림 기록과 판정기 연결은 respond.mjs 가 한다.
// - 아래 상수는 xdr/persistence/patterns.json 을 그대로 옮겨 적은 것이다.
// - 신호 하나로는 막지 않는다. 신호가 2개 이상 겹치고 규칙 수준이 높을 때만 block 이다.

const TECHNIQUES = Object.freeze(['T1543', 'T1053']);
const MIN_SIGNALS = 2;
const RECORD_AT_OR_BELOW_LEVEL = 3;

const PATTERNS = Object.freeze([
  Object.freeze({ id: 'unsigned_service', name: '서명 없는 서비스 생성·변경',
    test: (a) => a.has('T1543') && ['서명 없는', '서명이 없습니다'].some((w) => a.description.includes(w)) }),
  Object.freeze({ id: 'unfamiliar_task_or_service', name: '평소 목록에 없는 예약 작업·서비스',
    test: (a) => ['처음 보는', '평소 목록에 없는', '임의 문자열'].some((w) => a.description.includes(w)) }),
  Object.freeze({ id: 'temp_or_startup_path', name: '임시 폴더·시작 폴더를 가리키는 실행 파일',
    test: (a) => ['\\appdata\\local\\temp\\', '\\startup\\'].some((w) => a.path.toLowerCase().includes(w)) }),
  Object.freeze({ id: 'multiple_persistence', name: '여러 지속 수단·연속 등록',
    test: (a) => (a.has('T1543') && a.has('T1053')) || a.repeats >= 2 }),
]);

const BLOCK_AT = 0.85;
const ALERT_AT = 0.5;

const round2 = (n) => Math.round(n * 100) / 100;

function toInt(value) {
  const n = Number.parseInt(String(value ?? ''), 10);
  return Number.isFinite(n) && n >= 0 ? n : 0;
}

function readAlert(alert) {
  const rule = alert && typeof alert === 'object' ? alert.rule ?? {} : {};
  const data = alert && typeof alert === 'object' ? alert.data ?? {} : {};
  const mitre = Array.isArray(rule.mitre) ? rule.mitre.map(String) : [];
  return {
    description: typeof rule.description === 'string' ? rule.description : '',
    path: typeof data.path === 'string' ? data.path : '',
    level: toInt(rule.level),
    repeats: toInt(data.count),
    has: (t) => mitre.some((m) => m === t || m.startsWith(`${t}.`)),
  };
}

export function decide(alert) {
  const a = readAlert(alert);
  const isPersistence = TECHNIQUES.some((t) => a.has(t));

  // 1) 서비스·예약 작업 경보가 아니면 정상 이벤트로 기록만 한다
  if (!isPersistence) {
    return { action: 'record', confidence: 0.05, reason: 'T1543·T1053 해당 없음: 정상 이벤트로 기록' };
  }
  // 2) 규칙 수준 3 이하: 기존 서명 서비스·평소 예약 작업처럼 평소 목록에 있는 항목
  if (a.level <= RECORD_AT_OR_BELOW_LEVEL) {
    return { action: 'record', confidence: 0.1, reason: `규칙 수준 ${a.level}: 평소 목록에 있는 서비스·예약 작업으로 기록` };
  }

  const matched = PATTERNS.filter((p) => p.test(a));
  const names = matched.map((p) => p.name).join(' + ');

  // 3) 신호가 2개 이상 겹치면 명확하게 심어 둔 프로그램으로 본다
  if (matched.length >= MIN_SIGNALS) {
    let confidence = 0.75;
    if (a.level >= 10) confidence += 0.1;          // Wazuh 규칙 수준이 높음
    if (matched.length >= 3) confidence += 0.05;   // 신호가 더 겹침
    if (a.level >= 12) confidence += 0.05;
    confidence = round2(Math.min(confidence, 0.99));
    return { action: confidence >= BLOCK_AT ? 'block' : 'alert', confidence, reason: `T1543·T1053 · ${names}` };
  }

  // 4) 신호가 하나뿐이거나 없음: 수업 도구·확인 전 서명처럼 애매함. 막지 않고 알림만
  let confidence = 0.5;
  if (a.level >= 7) confidence += 0.05;
  if (matched.length === 1) confidence += 0.05;
  confidence = round2(Math.min(confidence, 0.84));
  const action = confidence >= BLOCK_AT ? 'block' : confidence >= ALERT_AT ? 'alert' : 'record';
  const why = matched.length === 1 ? `${names} 하나뿐` : '뚜렷한 신호 없음';
  return { action, confidence, reason: `T1543·T1053 · ${why}: 막지 않고 알림` };
}
