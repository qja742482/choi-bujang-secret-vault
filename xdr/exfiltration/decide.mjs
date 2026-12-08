// 자료 빼돌리기 판단 모듈 (MITRE ATT&CK T1041 명령 통로로 유출, T1048 다른 프로토콜로 유출)
// - 심판은 인터넷 없이 이 파일 하나만 불러 경보마다 decide(alert)를 부른다.
// - import 없음, 파일 읽기·쓰기 없음, 바깥에 묻지 않음. 이 파일 안에서 혼자 계산한다.
// - 판단 결과만 돌려준다. 알림 기록과 판정기 연결은 respond.mjs 가 한다.
// - 아래 상수는 xdr/exfiltration/patterns.json 을 그대로 옮겨 적은 것이다.
// - 신호 하나로는 막지 않는다. 신호가 2개 이상 겹치고 규칙 수준이 높을 때만 block 이다.

const TECHNIQUES = Object.freeze(['T1041', 'T1048']);
const MIN_SIGNALS = 2;
const RECORD_AT_OR_BELOW_LEVEL = 3;
const LARGE_BYTES = 50000000;   // 50MB: 수업용 경보를 보고 정한 값(정상 최대 15MB, 유출 최소 70MB)
const BULK_FILES = 50;
const BULK_REPEATS = 5;

const PATTERNS = Object.freeze([
  Object.freeze({ id: 'large_transfer', name: '대용량 외부 전송',
    test: (a) => a.hasDst && a.bytes >= LARGE_BYTES }),
  Object.freeze({ id: 'unfamiliar_destination', name: '처음 보는·평소와 다른 목적지',
    test: (a) => a.hasDst && ['처음 보는', '처음 봅니다', '외부 주소', '평소에 쓰지 않던', '평소와 다른 주소'].some((w) => a.description.includes(w)) }),
  Object.freeze({ id: 'off_hours_or_archive', name: '업무 시간 밖·압축 파일 반출',
    test: (a) => ['수업 시간 밖', '업무 시간 밖', '압축 파일'].some((w) => a.description.includes(w)) }),
  Object.freeze({ id: 'bulk_or_repeated', name: '많은 파일·같은 목적지 반복 전송',
    test: (a) => a.hasDst && (a.files >= BULK_FILES || a.repeats >= BULK_REPEATS) }),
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
    level: toInt(rule.level),
    bytes: toInt(data.bytes),
    files: toInt(data.files),
    repeats: toInt(data.count),
    hasDst: typeof data.dstip === 'string' && data.dstip.length > 0,
    has: (t) => mitre.some((m) => m === t || m.startsWith(`${t}.`)),
  };
}

export function decide(alert) {
  const a = readAlert(alert);
  const isExfil = TECHNIQUES.some((t) => a.has(t));

  // 1) 유출 경보가 아니면 정상 이벤트로 기록만 한다
  if (!isExfil) {
    return { action: 'record', confidence: 0.05, reason: 'T1041·T1048 해당 없음: 정상 이벤트로 기록' };
  }
  // 2) 규칙 수준 3 이하: 평소 목적지로 가는 작은 동기화처럼 낮은 우선순위라 기록만 한다
  if (a.level <= RECORD_AT_OR_BELOW_LEVEL) {
    return { action: 'record', confidence: 0.1, reason: `규칙 수준 ${a.level}: 낮은 우선순위라 기록` };
  }

  const matched = PATTERNS.filter((p) => p.test(a));
  const names = matched.map((p) => p.name).join(' + ');

  // 3) 신호가 2개 이상 겹치면 명확한 자료 반출로 본다
  if (matched.length >= MIN_SIGNALS) {
    let confidence = 0.75;
    if (a.level >= 10) confidence += 0.1;          // Wazuh 규칙 수준이 높음
    if (matched.length >= 3) confidence += 0.05;   // 신호가 더 겹침
    if (a.level >= 12) confidence += 0.05;
    confidence = round2(Math.min(confidence, 0.99));
    return { action: confidence >= BLOCK_AT ? 'block' : 'alert', confidence, reason: `T1041·T1048 · ${names}` };
  }

  // 4) 신호가 하나뿐이거나 없음: 작은 파일·평소 목적지·실패·전송 전 압축처럼 애매함. 막지 않고 알림만
  let confidence = 0.5;
  if (a.level >= 7) confidence += 0.05;
  if (matched.length === 1) confidence += 0.05;
  confidence = round2(Math.min(confidence, 0.84));
  const action = confidence >= BLOCK_AT ? 'block' : confidence >= ALERT_AT ? 'alert' : 'record';
  const why = matched.length === 1 ? `${names} 하나뿐` : '뚜렷한 신호 없음';
  return { action, confidence, reason: `T1041·T1048 · ${why}: 막지 않고 알림` };
}
