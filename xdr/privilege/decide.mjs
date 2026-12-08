// 권한 가로채기 판단 모듈 (MITRE ATT&CK T1068 권한 상승 악용, T1078 정상 계정 도용)
// - 심판은 인터넷 없이 이 파일 하나만 불러 경보마다 decide(alert)를 부른다.
// - import 없음, 파일 읽기·쓰기 없음, 바깥에 묻지 않음. 이 파일 안에서 혼자 계산한다.
// - 판단 결과만 돌려준다. 알림 기록과 판정기 연결은 respond.mjs 가 한다.
// - 아래 상수는 xdr/privilege/patterns.json 을 그대로 옮겨 적은 것이다.
// - 신호 하나로는 막지 않는다. 신호가 2개 이상 겹치고 규칙 수준이 높을 때만 block 이다.

const TECHNIQUES = Object.freeze(['T1068', 'T1078']);
const MIN_SIGNALS = 2;
const RECORD_AT_OR_BELOW_LEVEL = 3;
const ADMIN_GROUPS = Object.freeze(['administrators']);

const PATTERNS = Object.freeze([
  Object.freeze({ id: 'admin_group_added', name: '관리자 그룹 추가',
    test: (a) => ADMIN_GROUPS.includes(a.group) }),
  Object.freeze({ id: 'admin_command_run', name: '관리자 명령 실행·관리자 권한 전환',
    test: (a) => ['관리자 명령을 실행', '권한 명령을 실행', '관리자 권한으로 바뀌', '명령 실행이 같이'].some((w) => a.description.includes(w)) }),
  Object.freeze({ id: 'unusual_context', name: '처음 보는 주소·업무 시간 밖·다른 계정 권한',
    test: (a) => ['원격 주소', '처음 보는', '처음 봅니다', '수업 시간 밖', '업무처럼 보이지 않는', '다른 계정의 권한'].some((w) => a.description.includes(w)) }),
  Object.freeze({ id: 'chained_or_repeated', name: '상승 직후 사용·반복 추가',
    test: (a) => (a.has('T1068') && a.has('T1078')) || a.repeats >= 2 }),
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
    group: typeof data.group === 'string' ? data.group.toLowerCase() : '',
    level: toInt(rule.level),
    repeats: toInt(data.count),
    has: (t) => mitre.some((m) => m === t || m.startsWith(`${t}.`)),
  };
}

export function decide(alert) {
  const a = readAlert(alert);
  const isPrivilege = TECHNIQUES.some((t) => a.has(t));

  // 1) 권한 상승·계정 도용 경보가 아니면 정상 이벤트로 기록만 한다
  if (!isPrivilege) {
    return { action: 'record', confidence: 0.05, reason: 'T1068·T1078 해당 없음: 정상 이벤트로 기록' };
  }
  // 2) 규칙 수준 3 이하: 낮은 우선순위 알림이라 기록만 한다
  if (a.level <= RECORD_AT_OR_BELOW_LEVEL) {
    return { action: 'record', confidence: 0.1, reason: `규칙 수준 ${a.level}: 낮은 우선순위라 기록` };
  }

  const matched = PATTERNS.filter((p) => p.test(a));
  const names = matched.map((p) => p.name).join(' + ');

  // 3) 신호가 2개 이상 겹치면 평소와 다른 명확한 권한 상승으로 본다
  if (matched.length >= MIN_SIGNALS) {
    let confidence = 0.75;
    if (a.level >= 10) confidence += 0.1;          // Wazuh 규칙 수준이 높음
    if (matched.length >= 3) confidence += 0.05;   // 신호가 더 겹침
    if (a.level >= 12) confidence += 0.05;
    confidence = round2(Math.min(confidence, 0.99));
    return { action: confidence >= BLOCK_AT ? 'block' : 'alert', confidence, reason: `T1068·T1078 · ${names}` };
  }

  // 4) 신호가 하나뿐이거나 없음: 취소된 상승 창·관리자 아닌 그룹·평소 주소 명령처럼 애매함. 막지 않고 알림만
  let confidence = 0.5;
  if (a.level >= 7) confidence += 0.05;
  if (matched.length === 1) confidence += 0.05;
  confidence = round2(Math.min(confidence, 0.84));
  const action = confidence >= BLOCK_AT ? 'block' : confidence >= ALERT_AT ? 'alert' : 'record';
  const why = matched.length === 1 ? `${names} 하나뿐` : '뚜렷한 신호 없음';
  return { action, confidence, reason: `T1068·T1078 · ${why}: 막지 않고 알림` };
}
