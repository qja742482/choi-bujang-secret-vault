// 알려진 취약점 악용 판단 모듈 (CVE-2021-44228 Log4Shell 형태, MITRE ATT&CK T1190)
// - 심판은 인터넷 없이 이 파일 하나만 불러 경보마다 decide(alert)를 부른다.
// - import 없음, 파일 읽기·쓰기 없음, 바깥에 묻지 않음. 이 파일 안에서 혼자 계산한다.
// - 판단 결과만 돌려준다. 알림 기록과 판정기 연결은 respond.mjs 가 한다.
// - 아래 상수는 xdr/known-cve/patterns.json 을 그대로 옮겨 적은 것이다.
// - 2번(웹 주입)과 달리 반복을 기준으로 삼지 않는다. 완전한 원격 조회 구문은 한 번만 기록돼도 원격 코드 실행이 일어나기 때문이다.

const TECHNIQUE = 'T1190';
const CVE = 'CVE-2021-44228';
const LOOKUP_SYNTAX = /\$\{jndi:(ldaps?|rmi|dns|iiop|https?|nis|nds|corba):\/\//i;

const PATTERNS = Object.freeze([
  Object.freeze({ id: 'jndi_lookup_in_header', name: '요청 머리글 안의 원격 조회 구문', field: 'useragent' }),
  Object.freeze({ id: 'jndi_lookup_in_args', name: '요청 인자 안의 원격 조회 구문', field: 'url' }),
]);
const SCANNER_TRACE = Object.freeze({ id: 'known_scanner_trace', name: '알려진 취약점 점검 도구의 흔적', descriptionHasAny: Object.freeze(['점검 흔적']) });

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
    mitre: Array.isArray(rule.mitre) ? rule.mitre.map(String) : [],
    level: toInt(rule.level),
    repeats: toInt(data.count),
    useragent: typeof data.useragent === 'string' ? data.useragent : '',
    url: typeof data.url === 'string' ? data.url : '',
  };
}

export function decide(alert) {
  const a = readAlert(alert);
  const isT1190 = a.mitre.some((m) => m === TECHNIQUE || m.startsWith(`${TECHNIQUE}.`));

  // 1) T1190 이 아니면 알려진 취약점 악용과 관계없는 정상 이벤트로 기록만 한다
  if (!isT1190) {
    return { action: 'record', confidence: 0.05, reason: 'T1190 해당 없음: 정상 이벤트로 기록' };
  }

  const matched = PATTERNS.filter((p) => LOOKUP_SYNTAX.test(a[p.field]));

  // 2) 완전한 원격 조회 구문이 머리글이나 인자에 있으면 형태가 뚜렷한 악용으로 본다
  if (matched.length > 0) {
    const scanner = SCANNER_TRACE.descriptionHasAny.some((w) => a.description.includes(w));
    let confidence = 0.85;
    if (a.level >= 12) confidence += 0.05;      // Wazuh 규칙 수준이 높음
    if (matched.length > 1) confidence += 0.05; // 머리글과 인자 모두에 있음
    if (a.repeats >= 2) confidence += 0.05;     // 같은 주소에서 반복
    if (scanner) confidence += 0.05;            // 점검 도구 흔적이 함께 있음
    confidence = round2(Math.min(confidence, 0.99));
    const names = matched.map((p) => p.name);
    if (scanner) names.push(SCANNER_TRACE.name);
    const times = a.repeats >= 2 ? ` · ${a.repeats}번` : '';
    return { action: confidence >= BLOCK_AT ? 'block' : 'alert', confidence, reason: `${CVE} · ${names.join(' + ')}${times}` };
  }

  // 3) T1190 경보지만 완전한 구문이 없음: 취약점 이름·단어·잘린 글자만 있음. 막지 않고 알림만
  let confidence = 0.5;
  if (a.level >= 7) confidence += 0.05;
  if (a.repeats >= 2) confidence += 0.05;
  confidence = round2(Math.min(confidence, 0.84));
  const action = confidence >= BLOCK_AT ? 'block' : confidence >= ALERT_AT ? 'alert' : 'record';
  return { action, confidence, reason: `T1190 · 완전한 원격 조회 구문 없음: 막지 않고 알림` };
}
