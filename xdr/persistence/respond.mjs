// 지속성(몰래 심어진 프로그램) 대응 (알림과 격리, T1543 서비스·T1053 예약 작업)
// - decide.mjs 의 판단 결과 중 신호가 2개 이상 겹친 block 만 골라 그 등록을 일으킨 출발 주소를 ZTNA 판정기 앞에 끼우는 차단 규칙으로 만든다.
// - 규칙마다 만료 시각과 근거 경보 번호를 붙인다. 정상·애매로 나온 주소는 차단 규칙에 넣지 않는다.
// - block·alert 경보는 xdr/alerts.log 에 한 줄씩 쌓는다. 비밀값과 실행 파일 경로는 쓰지 않는다.
// - src/decider.mjs(판정기)와 decide.mjs(판단)는 고치지 않는다. 판정기 규칙을 대신하지 않고, 앞에서 확인 단계 하나를 더한다.
//
// 한계: 판정기 요청 계약(docs/DECIDER_REQUEST.md)에는 출발 주소 항목이 없다.
//       경보의 agent.name 은 모두 같은 감시 대상 PC 라서 장치 이름으로 격리하면 정상 사용자까지 막힌다.
//       그래서 등록을 일으킨 출발 주소로 격리하고, 주소는 요청이 아니라 XDR 쪽에서 guard 의 두 번째 인자로 넘긴다. 실제 엔진 요청과의 연결은 확인하지 않았다.
//       이유 코드 xdr_persistence_isolated 가 운영 등록부에 있는지도 확인하지 않았다.
//
// 실행: node xdr/persistence/respond.mjs   (로컬 연습이며 심판 판정이 아님)
import { appendFile, readFile, writeFile } from 'node:fs/promises';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { decide as judgeAlert } from './decide.mjs';

export const RULE_ID = 'xdr.persistence_isolate';
export const REASON_CODE = 'xdr_persistence_isolated';
const BLOCK_AT = 0.85;
const TTL_MS = 60 * 60 * 1000; // 차단 규칙 유지 시간: 1시간

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, '..', '..');

// 판단 결과를 차단 규칙으로 바꾼다. 같은 묶음에서 정상·애매로 나온 주소는 막지 않는다.
export function buildBlockRules(judged, now = new Date()) {
  const safeAddrs = new Set(judged.filter((j) => j.decision.action !== 'block' && j.srcip).map((j) => j.srcip));
  const byAddr = new Map();
  for (const j of judged) {
    if (j.decision.action !== 'block' || j.decision.confidence < BLOCK_AT || !j.srcip) continue;
    if (safeAddrs.has(j.srcip)) continue; // 정상 사용자를 막는 규칙 금지
    const rule = byAddr.get(j.srcip) ?? {
      ruleId: RULE_ID,
      srcip: j.srcip,
      createdAt: now.toISOString(),
      expiresAt: new Date(now.getTime() + TTL_MS).toISOString(),
      evidenceAlertIds: [],
      maxConfidence: 0,
      reason: j.decision.reason,
    };
    rule.evidenceAlertIds.push(j.alertId);
    rule.maxConfidence = Math.max(rule.maxConfidence, j.decision.confidence);
    byAddr.set(j.srcip, rule);
  }
  return [...byAddr.values()];
}

// 판정기 앞에 끼우는 확인 단계. 차단 규칙에 걸리지 않으면 원래 판정기 결과를 그대로 돌려준다.
export function guard(decide, rules) {
  return async function guardedDecide(request, context = {}) {
    const now = Date.now();
    const hit = rules.find((r) => r.srcip === context.srcip && Date.parse(r.expiresAt) > now);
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
  const fixture = JSON.parse(await readFile(join(root, 'xdr', 'fixtures', 'persistence.json'), 'utf8'));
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
  const rules = buildBlockRules(judged, now);
  await writeFile(join(here, 'block-rules.json'), `${JSON.stringify({ schema: 'persistence.block-rules.v1', rules }, null, 2)}\n`, 'utf8');

  const lines = judged.filter((j) => j.decision.action !== 'record').map((j) => logLine(now.toISOString(), j));
  if (lines.length) await appendFile(join(root, 'xdr', 'alerts.log'), `${lines.join('\n')}\n`, 'utf8');

  // 자체 시험: 같은 정상 요청을 경보의 주소마다 흘려 본다
  const { decide: decider } = await import(pathToFileURL(join(root, 'src', 'decider.mjs')).href);
  const { fixtureRequests } = await import(pathToFileURL(join(root, 'scripts', 'fixture-7.mjs')).href);
  const guarded = guard(decider, rules);
  const blocked = new Set(rules.map((r) => r.srcip));
  let ok = 0;
  let bad = 0;
  for (const j of judged) {
    const request = { ...fixtureRequests().normal };
    const before = (await decider(request)).decision;
    const after = (await guarded(request, { srcip: j.srcip })).decision;
    const expected = blocked.has(j.srcip) ? 'deny' : before;
    if (after === expected) ok += 1;
    else { bad += 1; console.error(`확인 필요: ${j.alertId} 주소 ${j.srcip} 기대 ${expected} 실제 ${after}`); }
  }
  const normalPassed = judged.filter((j) => j.decision.action === 'record')
    .every((j) => !blocked.has(j.srcip));

  console.log(`차단 규칙 ${rules.length}개 (만료 ${rules[0]?.expiresAt ?? '-'}) → xdr/persistence/block-rules.json`);
  console.log(`알림 ${lines.length}줄 추가 → xdr/alerts.log`);
  console.log(`확인 단계 시험 ${ok}/${judged.length} 통과 · 정상 이벤트 주소 차단 ${normalPassed ? '없음' : '있음'}`);
  console.log('이 결과는 로컬 연습이며 심판 판정이 아닙니다.');
  if (bad > 0 || !normalPassed) process.exitCode = 1;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch((e) => { console.error(`대응 첫 오류: ${e.message}`); process.exitCode = 1; });
}
