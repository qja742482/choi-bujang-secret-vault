// 지속성(몰래 심어진 프로그램) 경보 읽기 (확인용)
// - xdr/fixtures/persistence.json 의 Wazuh 모양 경보에서 시각·출발 주소·계정·규칙 수준·설명만 뽑아 보여 준다.
// - 원본 경보 파일은 읽기만 하고 고치지 않는다.
// - 비밀값처럼 보이는 값은 출력하지 않고 [가림]으로 바꾼다.
// - 확인용 도구라서 decide.mjs 는 이 파일을 불러오지 않는다.
// 실행: node xdr/persistence/read-alerts.mjs
import { readFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const fixturePath = join(here, '..', 'fixtures', 'persistence.json');

// 비밀값처럼 보이는 값: 이름이 비밀번호·토큰 등이거나, 값이 길고 무작위 문자처럼 생긴 경우
const SECRET_KEY = /pass|pwd|secret|token|apikey|api_key|auth|cookie|session_id|private/i;
const SECRET_VALUE = /^(?=.*\d)(?=.*[A-Za-z])[A-Za-z0-9+/=_-]{24,}$/;

function safe(key, value) {
  if (value === undefined || value === null || value === '') return '(없음)';
  const text = String(value);
  if (SECRET_KEY.test(key) || SECRET_VALUE.test(text)) return '[가림]';
  return text;
}

export function pickFields(alert) {
  return {
    id: safe('id', alert?.id),
    time: safe('timestamp', alert?.timestamp),
    srcip: safe('srcip', alert?.data?.srcip),
    srcuser: safe('srcuser', alert?.data?.srcuser),
    level: safe('level', alert?.rule?.level),
    description: safe('description', alert?.rule?.description),
  };
}

const fixture = JSON.parse(await readFile(fixturePath, 'utf8'));
const alerts = Array.isArray(fixture?.alerts) ? fixture.alerts : [];
const rows = alerts.map(pickFields);

for (const r of rows) {
  console.log(`${r.id} | ${r.time} | 주소 ${r.srcip} | 계정 ${r.srcuser} | 수준 ${r.level} | ${r.description}`);
}
console.log('');
console.log(`경보 ${alerts.length}건 · 뽑은 줄 ${rows.length}줄 · ${alerts.length === rows.length ? '일치' : '불일치'}`);
