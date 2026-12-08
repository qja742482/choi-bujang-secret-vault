// 권한 가로채기 대응 (알림과 세션 거두기, T1068 권한 상승 악용·T1078 정상 계정 도용)
// - decide.mjs 의 판단 결과 중 신호가 2개 이상 겹친 block 만 골라, 그 계정과 출발 주소를 묶은 세션을 ZTNA 판정기 앞에서 거두는 규칙으로 만든다.
// - 규칙마다 만료 시각과 근거 경보 번호를 붙인다. 정상·애매로 나온 세션(계정+주소)은 규칙에 넣지 않는다.
// - 계정 전체가 아니라 세션 단위로 거둔다. 같은 계정이 평소 주소에서 정상으로 쓰는 경보가 있어서, 계정 전체를 막으면 정상 사용자를 막게 된다.
// - block·alert 경보는 xdr/alerts.log 에 한 줄씩 쌓는다. 비밀값은 쓰지 않는다.
// - src/decider.mjs(판정기)와 decide.mjs(판단)는 고치지 않는다. 판정기 규칙을 대신하지 않고, 앞에서 확인 단계 하나를 더한다.
//
// 한계: 판정기 요청 계약(docs/DECIDER_REQUEST.md)의 subjectId 는 가명 주체 ID 라서 경보의 계정 이름과 직접 비교할 수 없고, 출발 주소 항목은 없다.
//       그래서 계정과 주소는 요청이 아니라 XDR 쪽에서 guard 의 두 번째 인자로 넘긴다. 실제 엔진 요청과의 연결은 확인하지 않았다.
//       이유 코드 xdr_privilege_session_revoked 가 운영 등록부에 있는지도 확인하지 않았다.
//       실제 대응에서는 세션을 끊은 뒤 비밀번호 재설정·관리자 그룹 원상 복구가 필요하지만, 이 모듈은 판정기 앞 세션 거두기만 한다.
//
// 실행: node xdr/privilege/respond.mjs   (로컬 연습이며 심판 판정이 아님)
import { appendFile, readFile, writeFile } from 'node:fs/promises';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { decide as judgeAlert } from './decide.mjs';

export const RULE_ID = 'xdr.privilege_session_revoke';
export const REASON_CODE = 'xdr_privilege_session_revoked';
const BLOCK_AT = 0.85;
const TTL_MS = 60 * 60 * 1000; // 세션 거두기 규칙 유지 시간: 1시간

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, '..', '..');

const sessionKey = (srcuser, srcip) => (srcuser && srcip ? `${srcuser}@${srcip}` : '');

// 판단 결과를 세션 거두기 규칙으로 바꾼다. 같은 묶음에서 정상·애매로 나온 세션은 거두지 않는다.
export function buildRevokeRules(judged, now = new Date()) {
  const safeSessions = new Set(judged.filter((j) => j.decision.action !== 'block').map((j) => sessionKey(j.srcuser, j.srcip)).filter(Boolean));
  const bySession = new Map();
  for (const j of judged) {
    const key = sessionKey(j.srcuser, j.srcip);
    if (j.decision.action !== 'block' || j.decision.confidence < BLOCK_AT || !key) continue;
    if (safeSessions.has(key)) continue; // 정상 사용자를 막는 규칙 금지
    const rule = bySession.get(key) ?? {
      ruleId: RULE_ID,
      srcuser: j.srcuser,
      srcip: j.srcip,
      createdAt: now.toISOString(),
      expiresAt: new Date(now.getTime() + TTL_MS).toISOString(),
      evidenceAlertIds: [],
      maxConfidence: 0,
      reason: j.decision.reason,
    };
    rule.evidenceAlertIds.push(j.alertId);
    rule.maxConfidence = Math.max(rule.maxConfidence, j.decision.confidence);
    bySession.set(key, rule);
  }
  return [...bySession.values()];
}

// 판정기 앞에 끼우는 확인 단계. 거둔 세션(계정+주소)이 아니면 원래 판정기 결과를 그대로 돌려준다.
export function guard(decide, rules) {
  return async function guardedDecide(request, context = {}) {
    const now = Date.now();
    const hit = rules.find((r) => r.srcuser === context.srcuser && r.srcip === context.srcip && Date.parse(r.expiresAt) > now);
    if (hit) {
      return {
        schema: 'aleph.decision.v1',
        requestId: request.requestId,
        decision: 'deny',
        reasonCode: REASON_CODE,
        ruleIds: [RULE_ID],
      };
    }
    return decide(request);
  };
}

function logLine(at, j) {
  return [at, j.decision.action, j.alertId, `주소 ${j.srcip || '(없음)'}`, `계정 ${j.srcuser || '(없음)'}`,
    `확신도 ${j.decision.confidence}`, j.decision.reason].join(' | ');
}

async function main() {
  const fixture = JSON.parse(await readFile(join(root, 'xdr', 'fixtures', 'privilege.json'), 'utf8'));
  const judged = [];
  for (const alert of fixture.alerts) {
    judged.push({
      alertId: String(alert?.id ?? ''),
      srcip: String(alert?.data?.srcip ?? ''),
      srcuser: String(alert?.data?.srcuser ?? ''),
      decision: await judgeAlert(alert),
    });
  }

  const now = new Date();
  const rules = buildRevokeRules(judged, now);
  await writeFile(join(here, 'block-rules.json'), `${JSON.stringify({ schema: 'privilege.revoke-rules.v1', rules }, null, 2)}\n`, 'utf8');

  const lines = judged.filter((j) => j.decision.action !== 'record').map((j) => logLine(now.toISOString(), j));
  if (lines.length) await appendFile(join(root, 'xdr', 'alerts.log'), `${lines.join('\n')}\n`, 'utf8');

  // 자체 시험 1: 같은 정상 요청을 경보의 세션(계정+주소)마다 흘려 본다
  const { decide: decider } = await import(pathToFileURL(join(root, 'src', 'decider.mjs')).href);
  const { fixtureRequests } = await import(pathToFileURL(join(root, 'scripts', 'fixture-7.mjs')).href);
  const guarded = guard(decider, rules);
  const revoked = new Set(rules.map((r) => sessionKey(r.srcuser, r.srcip)));
  let ok = 0;
  let bad = 0;
  for (const j of judged) {
    const request = { ...fixtureRequests().normal };
    const before = (await decider(request)).decision;
    const after = (await guarded(request, { srcuser: j.srcuser, srcip: j.srcip })).decision;
    const expected = revoked.has(sessionKey(j.srcuser, j.srcip)) ? 'deny' : before;
    if (after === expected) ok += 1;
    else { bad += 1; console.error(`확인 필요: ${j.alertId} 세션 ${j.srcuser}@${j.srcip} 기대 ${expected} 실제 ${after}`); }
  }
  const normalPassed = judged.filter((j) => j.decision.action === 'record')
    .every((j) => !revoked.has(sessionKey(j.srcuser, j.srcip)));

  // 자체 시험 2: 세션을 거둔 계정이 평소 주소에서 쓰는 정상 경보는 통과해야 한다
  const revokedUsers = new Set(rules.map((r) => r.srcuser));
  const sameUserNormal = judged.filter((j) => j.decision.action === 'record' && revokedUsers.has(j.srcuser));
  let sameUserPassed = 0;
  for (const j of sameUserNormal) {
    const request = { ...fixtureRequests().normal };
    const after = (await guarded(request, { srcuser: j.srcuser, srcip: j.srcip })).decision;
    if (after !== 'deny' || (await decider(request)).decision === 'deny') sameUserPassed += 1;
  }

  console.log(`세션 거두기 규칙 ${rules.length}개 (만료 ${rules[0]?.expiresAt ?? '-'}) → xdr/privilege/block-rules.json`);
  console.log(`알림 ${lines.length}줄 추가 → xdr/alerts.log`);
  console.log(`확인 단계 시험 ${ok}/${judged.length} 통과 · 정상 이벤트 세션 차단 ${normalPassed ? '없음' : '있음'}`);
  console.log(`같은 계정의 평소 주소 정상 경보 ${sameUserPassed}/${sameUserNormal.length} 통과`);
  console.log('이 결과는 로컬 연습이며 심판 판정이 아닙니다.');
  if (bad > 0 || !normalPassed || sameUserPassed !== sameUserNormal.length) process.exitCode = 1;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch((e) => { console.error(`대응 첫 오류: ${e.message}`); process.exitCode = 1; });
}
