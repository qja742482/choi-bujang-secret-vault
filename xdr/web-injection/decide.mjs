// 웹 주입 판단 모듈 (MITRE ATT&CK T1190)
// - 심판은 인터넷 없이 이 파일 하나만 불러 경보마다 decide(alert)를 부른다.
// - import 없음, 파일 읽기·쓰기 없음, 바깥에 묻지 않음. 이 파일 안에서 혼자 계산한다.
// - 판단 결과만 돌려준다. 알림 기록과 판정기 연결은 respond.mjs 가 한다.
// - 아래 PATTERNS 와 MIN_REPEATS 는 xdr/web-injection/patterns.json 을 그대로 옮겨 적은 상수다.

const TECHNIQUE = 'T1190';
const MIN_REPEATS = 5;

const PATTERNS = Object.freeze([
  Object.freeze({ id: 'sql_injection', name: '요청 인자 안의 SQL 구문',
    descriptionHasAny: Object.freeze(['SQL 구문', 'SQL 표식', '데이터베이스 조회를 이어']), urlHasAny: Object.freeze(['doc-sql']) }),
  Object.freeze({ id: 'script_injection', name: '스크립트 태그 삽입',
    descriptionHasAny: Object.freeze(['스크립트 삽입', '스크립트 표식']), urlHasAny: Object.freeze(['doc-script']) }),
  Object.freeze({ id: 'path_traversal', name: '경로 거슬러 올라가기(../) 반복',
    descriptionHasAny: Object.freeze(['거슬러 올라가', '경로 이탈']), urlHasAny: Object.freeze(['doc-up-repeat']) }),
  Object.freeze({ id: 'command_separator', name: '명령 구분자 삽입',
    descriptionHasAny: Object.freeze(['명령 구분자']), urlHasAny: Object.freeze(['doc-cmd']) }),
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
  return {
    description: typeof rule.description === 'string' ? rule.description : '',
    url: typeof data.url === 'string' ? data.url : '',
    mitre: Array.isArray(rule.mitre) ? rule.mitre.map(String) : [],
    level: toInt(rule.level),
    repeats: toInt(data.count),
  };
}

function matchPattern(p, a) {
  return p.descriptionHasAny.some((w) => a.description.includes(w)) || p.urlHasAny.some((w) => a.url.includes(w));
}

export function decide(alert) {
  const a = readAlert(alert);
  const isT1190 = a.mitre.some((m) => m === TECHNIQUE || m.startsWith(`${TECHNIQUE}.`));

  // 1) T1190 이 아니면 웹 주입과 관계없는 정상 이벤트로 기록만 한다
  if (!isT1190) {
    return { action: 'record', confidence: 0.05, reason: 'T1190 해당 없음: 정상 이벤트로 기록' };
  }

  const matched = PATTERNS.filter((p) => matchPattern(p, a));

  // 2) 알려진 주입 형태가 같은 주소에서 반복되면 명확한 시도로 본다
  if (matched.length > 0 && a.repeats >= MIN_REPEATS) {
    let confidence = 0.75;
    if (a.level >= 10) confidence += 0.1;      // Wazuh 규칙 수준이 높음
    if (a.repeats >= 10) confidence += 0.05;   // 반복이 많음
    if (matched.length > 1) confidence += 0.05; // 여러 주입 형태가 섞임
    confidence = round2(Math.min(confidence, 0.99));
    const action = confidence >= BLOCK_AT ? 'block' : 'alert';
    return { action, confidence, reason: `T1190 · ${matched.map((p) => p.name).join(' + ')} · ${a.repeats}번 반복` };
  }

  // 3) T1190 경보지만 반복되지 않았거나 알려진 형태가 아님: 막지 않고 알림만
  let confidence = 0.5;
  if (a.level >= 7) confidence += 0.05;
  if (matched.length > 0) confidence += 0.05;
  confidence = round2(Math.min(confidence, 0.84));
  const action = confidence >= BLOCK_AT ? 'block' : confidence >= ALERT_AT ? 'alert' : 'record';
  const why = matched.length > 0 ? `${matched.map((p) => p.name).join(' + ')} 형태가 반복되지 않음` : '알려진 주입 형태가 아님';
  return { action, confidence, reason: `T1190 · ${why}: 막지 않고 알림` };
}
