import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import * as depsRisk from './deps-risk.mjs';
import { buildStepSummary, createDecision, DecisionsError, truncate, truncateInline } from './lib.mjs';
import * as pullfrogVerdict from './pullfrog-verdict.mjs';
import { run } from './run.mjs';

const LOCK_PATCH = `@@ -121,8 +121,8 @@ importers:
       jsdom:
-        specifier: 30.1.3
+        specifier: 31.0.0
@@ -146,14 +146,6 @@ packages:
-  '@asamuzakjp/css-color@7.1.9':
-    resolution: {integrity: sha512-x}
-  jsdom@30.1.3:
+  jsdom@31.0.0:
-  'jsdom@30.1.3(@noble/hashes@2.2.0)':
+  'jsdom@31.0.0(@noble/hashes@2.2.0)':`;

function eventFile(event) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'decisions-'));
  const file = path.join(dir, 'event.json');
  fs.writeFileSync(file, JSON.stringify(event));
  return file;
}

function mockFetch(handlers) {
  const calls = [];
  const fetchImpl = async (url, init = {}) => {
    const body = init.body ? JSON.parse(init.body) : undefined;
    calls.push({ url, method: init.method ?? 'GET', body, headers: init.headers, signal: init.signal });
    const handler = handlers.find(([pattern]) => url.includes(pattern));
    if (!handler) throw new Error(`unexpected fetch ${url}`);
    const [status, payload] = handler[1](body);
    return { ok: status < 300, status, text: async () => (payload === undefined ? '' : JSON.stringify(payload)) };
  };
  return { fetchImpl, calls };
}

const predicate = (name, probability) => ({ type: 'predicate', name, probability });
const baseEnv = { GITHUB_TOKEN: 'gh-token', GITHUB_REPOSITORY: 'owner/repo' };
const pullRequest = { number: 7, head: { sha: 'head-sha' }, title: 'chore(deps): bump jsdom', body: 'Release notes', user: { login: 'dependabot[bot]' } };
const DEPS_SHA = 'a'.repeat(40);
const depsPull = { ...pullRequest, head: { sha: DEPS_SHA }, base: { ref: 'main' } };

// deps-risk は workflow_run で動き、前段の request.json と API で引いた PR を照合する
function depsRiskEnv({ request = { number: 7, head_sha: DEPS_SHA }, triggerHeadSha = DEPS_SHA } = {}) {
  return {
    ...baseEnv,
    OPENAI_API_KEY: 'sk-test',
    GITHUB_EVENT_PATH: eventFile({ workflow_run: { head_sha: triggerHeadSha }, repository: { default_branch: 'main' } }),
    DEPS_RISK_REQUEST: eventFile(request),
  };
}

const GO_SUM_PATCH = `@@ -1,8 +1,8 @@
 github.com/BurntSushi/toml v0.3.1/go.mod h1:xHWCNGjB5oqiDr8zfno3MHue2Ht5sIBksp03qcyfWMU=
-github.com/bmatcuk/doublestar/v4 v4.10.4 h1:oTKkRmRuOsKMqFe1AQazd9gGBFNEpOmgKp/xzB97dnA=
-github.com/bmatcuk/doublestar/v4 v4.10.4/go.mod h1:xBQ8jztBU6kakFMg+8WGxn0c6z1fTSPVIjEY1Wr7jzc=
+github.com/bmatcuk/doublestar/v4 v4.10.7 h1:zcFCzVP2tosKRCXLXISX2dQ9YWXAvB3u7bhc1CDLc64=
+github.com/bmatcuk/doublestar/v4 v4.10.7/go.mod h1:xBQ8jztBU6kakFMg+8WGxn0c6z1fTSPVIjEY1Wr7jzc=
 github.com/cespare/xxhash/v2 v2.3.0 h1:UL815xU9SqsFlibzuggzjXhog7bL6oX9BbNZnL2UFvs=
-github.com/zitadel/oidc/v3 v3.52.0 h1:UWIDloHmoi8wFM6oLW94OlxQmf/CYQU2tZxTQhxQWQU=
-github.com/zitadel/oidc/v3 v3.52.0/go.mod h1:jLFGXtanUQnh7H6GTrmqbMTooFfkBM+Nt8yUveFbsGs=
+github.com/zitadel/oidc/v3 v3.53.2 h1:aEupf9luUW6p19GRRG6ZapKo7LBMvV3pFRF7C4OWZHE=
+github.com/zitadel/oidc/v3 v3.53.2/go.mod h1:689MuYsEUwLI8SWNTyfM/4aKOUNRROtZd9OW8YWfO8c=
+golang.org/x/sync v0.20.0/go.mod h1:9xrNwdLfx4jkKbNva9FpL6vEN7evnE43NNNJQ2LF3+0=`;

const TERRAFORM_LOCK_PATCH = `@@ -2,22 +2,22 @@
 # Manual edits may be lost in future updates.

 provider "registry.terraform.io/hashicorp/google" {
-  version     = "8.11.0"
+  version     = "8.12.0"
   constraints = "~> 8.6"
   hashes = [
-    "h1:R1e8efd3fnpQeN17HzPLfvFAvBv4qTsQEVEEHDa+QXE=",
+    "h1:9d+FdGigXECjhHgs8RcW5JhsTTXVNga0X1Pd4O4QHjY=",
   ]
 }`;

test('pnpm lockfile の差分からパッケージの版の変化を抜き出す', () => {
  assert.deepEqual(depsRisk.summarizeLockPatch('pnpm-lock.yaml', LOCK_PATCH), [
    '@asamuzakjp/css-color: 7.1.9 -> (削除)',
    'jsdom: 30.1.3 -> 31.0.0',
  ]);
});

test('go.sum の差分からモジュールの版の変化を抜き出し、/go.mod の行と重ねない', () => {
  assert.deepEqual(depsRisk.summarizeLockPatch('go.sum', GO_SUM_PATCH), [
    'github.com/bmatcuk/doublestar/v4: v4.10.4 -> v4.10.7',
    'github.com/zitadel/oidc/v3: v3.52.0 -> v3.53.2',
    'golang.org/x/sync: (なし) -> v0.20.0',
  ]);
});

test('.terraform.lock.hcl の差分から、文脈行の provider 名と版の変化を抜き出す', () => {
  assert.deepEqual(depsRisk.summarizeLockPatch('infra/.terraform.lock.hcl', TERRAFORM_LOCK_PATCH), [
    'registry.terraform.io/hashicorp/google: 8.11.0 -> 8.12.0',
  ]);
});

test('読み方を持たない lockfile は版の変化を抜き出さない', () => {
  assert.deepEqual(depsRisk.summarizeLockPatch('package-lock.json', LOCK_PATCH), []);
});

test('Dockerfile と Terraform の定義は差分をそのまま、lockfile は版の変化を入力に含める', () => {
  const summary = depsRisk.summarizeFiles([
    { filename: 'Dockerfile', additions: 1, deletions: 1, patch: '-FROM golang:1.27.4-bookworm AS builder\n+FROM golang:1.27.5-bookworm AS builder' },
    { filename: 'infra/versions.tf', additions: 1, deletions: 1, patch: '-      version = "~> 8.6"\n+      version = "~> 8.12"' },
    { filename: 'infra/.terraform.lock.hcl', additions: 2, deletions: 2, patch: TERRAFORM_LOCK_PATCH },
    { filename: 'go.sum', additions: 5, deletions: 4, patch: GO_SUM_PATCH },
  ]);
  assert.match(summary, /\+FROM golang:1\.27\.5-bookworm/);
  assert.match(summary, /\+ {6}version = "~> 8\.12"/);
  assert.match(summary, /registry\.terraform\.io\/hashicorp\/google: 8\.11\.0 -> 8\.12\.0/);
  assert.match(summary, /github\.com\/zitadel\/oidc\/v3: v3\.52\.0 -> v3\.53\.2/);
  assert.doesNotMatch(summary, /依存定義以外のファイル/);
});

test('依存更新 PR の判定は作成者とタイトルで決まる', () => {
  assert.equal(depsRisk.isDependencyPr({ user: { login: 'dependabot[bot]' }, title: 'anything' }), true);
  assert.equal(depsRisk.isDependencyPr({ user: { login: 'devin-ai-integration[bot]' }, title: 'chore(deps): jsdom を上げる' }), true);
  assert.equal(depsRisk.isDependencyPr({ user: { login: 'devin-ai-integration[bot]' }, title: 'fix: 日付ピッカー' }), false);
  assert.equal(depsRisk.isDependencyPr({ user: { login: 'voice0726' }, title: 'chore(deps): x' }), false);
});

test('secret が無いときは API を呼ばず neutral の check を付ける', async () => {
  const { fetchImpl, calls } = mockFetch([['/check-runs', () => [201, {}]]]);
  const env = { ...baseEnv, GITHUB_EVENT_PATH: eventFile({ pull_request: pullRequest, review: { body: 'x' } }) };
  const result = await run({ mode: 'pullfrog-verdict', env, fetchImpl, log: () => {} });
  assert.equal(result.conclusion, 'neutral');
  assert.equal(calls.length, 1);
  assert.deepEqual(calls[0].body.output.title, 'secret 未設定');
  assert.equal(calls[0].body.head_sha, 'head-sha');
  assert.equal(calls[0].body.name, 'decision/pullfrog-verdict');
});

test('Pullfrog のレビューを判定し、確率と現行の文字列判定を summary に書く', async () => {
  const review = { body: '> [!IMPORTANT]\n> null で落ちます', html_url: 'https://example.test/review' };
  const { fetchImpl, calls } = mockFetch([
    ['/v1/decisions', (body) => [200, { model: body.model, answers: [predicate('blocks_merge', 0.91), predicate('correctness', 0.8), predicate('security', 0.05), predicate('compatibility', 0.1)] }]],
    ['/check-runs', () => [201, {}]],
  ]);
  const env = { ...baseEnv, OPENAI_API_KEY: 'sk-test', GITHUB_EVENT_PATH: eventFile({ pull_request: pullRequest, review }) };
  const result = await run({ mode: 'pullfrog-verdict', env, fetchImpl, log: () => {} });

  const [decision, check] = calls;
  assert.equal(decision.body.model, 'gpt-6-luna');
  assert.equal(decision.headers.Authorization, 'Bearer sk-test');
  assert.deepEqual(decision.body.questions.map((q) => q.name), ['blocks_merge', 'correctness', 'security', 'compatibility']);
  assert.equal(decision.body.input[0].role, 'developer');
  assert.match(decision.body.input[1].content[1].text, /null で落ちます/);
  assert.equal(result.conclusion, 'success');
  assert.equal(check.body.conclusion, 'success');
  assert.equal(check.body.output.title, '止めるべき指摘の確率 0.91');
  assert.match(check.body.output.summary, /マージを止めるべき指摘がある \| 0\.91/);
  assert.match(check.body.output.summary, /あり（\[!IMPORTANT\]）/);
});

test('Dependabot の PR を判定し、ルーブリックの点数と分布を summary に書く', async () => {
  const files = [
    { filename: 'apps/web/package.json', additions: 1, deletions: 1, patch: '-    "jsdom": "30.1.3",\n+    "jsdom": "31.0.0",' },
    { filename: 'pnpm-lock.yaml', additions: 3, deletions: 4, patch: LOCK_PATCH },
  ];
  const score = {
    type: 'score', name: 'breaking_risk', score: 2.6, confidence: 0.5,
    probabilities: [0, 0.05, 0.3, 0.65, 0].map((probability, value) => ({ value, label: ['None', 'Low', 'Moderate', 'High', 'Severe'][value], probability })),
  };
  const { fetchImpl, calls } = mockFetch([
    ['/pulls/7/files', () => [200, files]],
    ['/pulls/7', () => [200, depsPull]],
    ['/v1/decisions', () => [200, { answers: [score, predicate('major_bump', 0.97), predicate('breaking_notes', 0.7), predicate('runtime_requirement', 0.4)] }]],
    ['/check-runs', () => [201, {}]],
  ]);
  await run({ mode: 'deps-risk', env: depsRiskEnv(), fetchImpl, log: () => {} });

  const decision = calls.find((call) => call.url.includes('/v1/decisions'));
  const changed = decision.body.input[1].content.find((part) => part.text.startsWith('<<<changed files>>>')).text;
  assert.match(changed, /jsdom: 30\.1\.3 -> 31\.0\.0/);
  assert.match(changed, /"jsdom": "31\.0\.0"/);
  assert.equal(decision.body.questions[0].levels.length, 5);
  const check = calls.find((call) => call.url.includes('/check-runs'));
  assert.equal(check.body.name, 'decision/deps-risk');
  assert.equal(check.body.head_sha, DEPS_SHA);
  assert.equal(check.body.output.title, 'リスク 2.60 / 4（最有力: High）');
  assert.match(check.body.output.summary, /\| 3: High \| 0\.65 \|/);
});

test('Decisions API が失敗しても neutral の check を付けて終える', async () => {
  const { fetchImpl, calls } = mockFetch([
    ['/v1/decisions', () => [500, { error: { message: 'boom' } }]],
    ['/check-runs', () => [201, {}]],
  ]);
  const env = { ...baseEnv, OPENAI_API_KEY: 'sk-test', GITHUB_EVENT_PATH: eventFile({ pull_request: pullRequest, review: { body: 'ok' } }) };
  const result = await run({ mode: 'pullfrog-verdict', env, fetchImpl, log: () => {} });
  assert.equal(result.conclusion, 'neutral');
  assert.match(calls.at(-1).body.output.summary, /500/);
});

test('check run を作れなくても例外を投げない', async () => {
  const logs = [];
  const { fetchImpl } = mockFetch([['/check-runs', () => [403, { message: 'Resource not accessible' }]]]);
  const env = { ...baseEnv, GITHUB_EVENT_PATH: eventFile({ pull_request: pullRequest, review: { body: 'x' } }) };
  await run({ mode: 'pullfrog-verdict', env, fetchImpl, log: (line) => logs.push(line) });
  assert.ok(logs.some((line) => line.includes('::warning::')));
});

test('依存更新でない Devin の PR は Decisions API を呼ばず neutral にする', async () => {
  const devinPull = { ...depsPull, title: 'fix: 日付ピッカー', user: { login: 'devin-ai-integration[bot]' } };
  const { fetchImpl, calls } = mockFetch([['/pulls/7', () => [200, devinPull]], ['/check-runs', () => [201, {}]]]);
  const result = await run({ mode: 'deps-risk', env: depsRiskEnv(), fetchImpl, log: () => {} });
  assert.equal(result.title, '判定対象外');
  assert.equal(calls.at(-1).body.head_sha, DEPS_SHA);
  assert.ok(!calls.some((call) => call.url.includes('/v1/decisions')));
});

const rejectedRequests = [
  ['PR 番号が整数でない', { request: { number: '7', head_sha: DEPS_SHA } }, false],
  ['PR 番号が 0 以下', { request: { number: 0, head_sha: DEPS_SHA } }, false],
  ['head SHA が 40 桁の 16 進でない', { request: { number: 7, head_sha: 'head-sha' }, triggerHeadSha: 'head-sha' }, false],
  ['head SHA が起動元 run と違う', { triggerHeadSha: 'b'.repeat(40) }, false],
  ['PR の head が進んでいる', { pull: { ...depsPull, head: { sha: 'c'.repeat(40) } } }, true],
  ['PR の base が既定ブランチでない', { pull: { ...depsPull, base: { ref: 'release' } } }, true],
  ['PR の作成者が判定対象でない', { pull: { ...depsPull, user: { login: 'voice0726' } } }, true],
];

for (const [name, { pull = depsPull, ...options }, fetchesPull] of rejectedRequests) {
  test(`deps-risk の request を照合できないときは check を付けない: ${name}`, async () => {
    const logs = [];
    const { fetchImpl, calls } = mockFetch([['/pulls/7', () => [200, pull]], ['/check-runs', () => [201, {}]]]);
    const result = await run({ mode: 'deps-risk', env: depsRiskEnv(options), fetchImpl, log: (line) => logs.push(line) });
    assert.equal(result, null);
    assert.deepEqual(calls.map((call) => call.url.replace('https://api.github.com/repos/owner/repo', '')), fetchesPull ? ['/pulls/7'] : []);
    assert.ok(logs.some((line) => line.startsWith('::warning::')));
  });
}

test('全質問が回答拒否なら neutral にし、どのリクエストにも期限を付ける', async () => {
  const refusals = pullfrogVerdict.QUESTIONS.map(({ name }) => ({ type: 'refusal', name }));
  const { fetchImpl, calls } = mockFetch([
    ['/v1/decisions', () => [200, { answers: refusals }]],
    ['/check-runs', () => [201, {}]],
  ]);
  const env = { ...baseEnv, OPENAI_API_KEY: 'sk-test', GITHUB_EVENT_PATH: eventFile({ pull_request: pullRequest, review: { body: 'x', html_url: 'u' } }) };
  const result = await run({ mode: 'pullfrog-verdict', env, fetchImpl, log: () => {} });
  assert.equal(result.conclusion, 'neutral');
  assert.equal(calls.at(-1).body.conclusion, 'neutral');
  assert.ok(calls.every((call) => call.signal instanceof AbortSignal));
});

test('回答拒否のときは title で分かるようにする', () => {
  const answers = pullfrogVerdict.QUESTIONS.map(({ name }) => ({ type: 'refusal', name }));
  assert.equal(pullfrogVerdict.summarize({ answers, reviewBody: '', reviewUrl: 'u' }).title, '判定できませんでした（回答拒否）');
});

test('GITHUB_STEP_SUMMARY に判定結果とリクエスト・レスポンスの生データを折りたたみで書き出す', async () => {
  const summaryPath = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'decisions-summary-')), 'summary.md');
  const review = {
    body: '> [!IMPORTANT]\n> ```js\n> bad()\n> ```\n> </details>',
    html_url: 'https://example.test/review',
  };
  const apiResponse = {
    id: 'dec_123',
    model: 'gpt-6-luna',
    answers: [
      predicate('blocks_merge', 0.91),
      predicate('correctness', 0.8),
      predicate('security', 0.05),
      predicate('compatibility', 0.1),
    ],
  };
  const { fetchImpl } = mockFetch([
    ['/v1/decisions', () => [200, apiResponse]],
    ['/check-runs', () => [201, {}]],
  ]);
  const env = {
    ...baseEnv,
    OPENAI_API_KEY: 'sk-test',
    GITHUB_STEP_SUMMARY: summaryPath,
    GITHUB_EVENT_PATH: eventFile({ pull_request: { ...pullRequest, head: { sha: DEPS_SHA } }, review }),
  };
  await run({ mode: 'pullfrog-verdict', env, fetchImpl, log: () => {} });

  const written = fs.readFileSync(summaryPath, 'utf8');
  assert.match(written, /### decision\/pullfrog-verdict: 止めるべき指摘の確率 0\.91/);
  assert.match(written, /対象 PR: #7（`aaaaaaa`）/);
  assert.match(written, /<details><summary>モデルに渡した入力テキスト<\/summary>/);
  assert.match(written, /<details><summary>Decisions API リクエスト JSON<\/summary>/);
  assert.match(written, /<details><summary>Decisions API レスポンス JSON<\/summary>/);
  assert.match(written, /"id": "dec_123"/);
  // レビュー本文に ``` が含まれるため、4 本以上のバッククォートで囲まれる
  assert.match(written, /````text\n\[developer\]/);
});

test('Decisions API が失敗したときも GITHUB_STEP_SUMMARY にリクエストとエラー応答の生データを残す', async () => {
  const summaryPath = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'decisions-summary-')), 'summary.md');
  const { fetchImpl } = mockFetch([
    ['/v1/decisions', () => [500, { error: { message: 'boom', code: 'internal_error' } }]],
    ['/check-runs', () => [201, {}]],
  ]);
  const env = {
    ...baseEnv,
    OPENAI_API_KEY: 'sk-test',
    GITHUB_STEP_SUMMARY: summaryPath,
    GITHUB_EVENT_PATH: eventFile({ pull_request: pullRequest, review: { body: 'ok', html_url: 'u' } }),
  };
  await run({ mode: 'pullfrog-verdict', env, fetchImpl, log: () => {} });

  const written = fs.readFileSync(summaryPath, 'utf8');
  assert.match(written, /<details><summary>Decisions API リクエスト JSON<\/summary>/);
  assert.match(written, /<details><summary>Decisions API レスポンス（HTTP 500）<\/summary>/);
  assert.match(written, /"code": "internal_error"/);
});

test('buildStepSummary は上限バイト数を超える生データを切り詰めつつ details とフェンスを閉じる', () => {
  const huge = 'あ'.repeat(5000);
  const rawRequest = {
    model: 'gpt-6-luna',
    questions: [],
    input: [{ type: 'message', role: 'user', content: [{ type: 'input_text', text: huge }] }],
  };
  const markdown = buildStepSummary({
    checkName: 'decision/deps-risk',
    pullNumber: 7,
    headSha: DEPS_SHA,
    title: 'リスク 0.00 / 4',
    summary: '概要',
    rawRequest,
    rawResponse: { json: { answers: [] } },
    maxBytes: 4000,
  });
  assert.ok(Buffer.byteLength(markdown, 'utf8') <= 4000);
  assert.equal((markdown.match(/<details>/g) ?? []).length, 3);
  assert.equal((markdown.match(/<\/details>/g) ?? []).length, 3);
  assert.match(markdown, /文字を省略]/);
});

test('GITHUB_STEP_SUMMARY に書き込めなくても警告を出して check run の作成を続ける', async () => {
  const logs = [];
  const dirAsFile = fs.mkdtempSync(path.join(os.tmpdir(), 'decisions-summary-dir-'));
  const { fetchImpl, calls } = mockFetch([['/check-runs', () => [201, {}]]]);
  const env = {
    ...baseEnv,
    GITHUB_STEP_SUMMARY: dirAsFile,
    GITHUB_EVENT_PATH: eventFile({ pull_request: pullRequest, review: { body: 'x' } }),
  };
  const result = await run({ mode: 'pullfrog-verdict', env, fetchImpl, log: (line) => logs.push(line) });
  assert.equal(result.conclusion, 'neutral');
  assert.equal(calls.length, 1);
  assert.ok(logs.some((line) => line.includes('::warning::Job Summary を書き込めませんでした')));
});

test('HTTP 200 の応答本文が null でも DecisionsError として扱い、GITHUB_STEP_SUMMARY に応答を残す', async () => {
  const summaryPath = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'decisions-summary-')), 'summary.md');
  const { fetchImpl, calls } = mockFetch([
    ['/v1/decisions', () => [200, null]],
    ['/check-runs', () => [201, {}]],
  ]);
  const env = {
    ...baseEnv,
    OPENAI_API_KEY: 'sk-test',
    GITHUB_STEP_SUMMARY: summaryPath,
    GITHUB_EVENT_PATH: eventFile({ pull_request: pullRequest, review: { body: 'ok', html_url: 'u' } }),
  };
  const result = await run({ mode: 'pullfrog-verdict', env, fetchImpl, log: () => {} });
  assert.equal(result.conclusion, 'neutral');
  assert.equal(calls.at(-1).body.output.title, '判定に失敗しました');

  const written = fs.readFileSync(summaryPath, 'utf8');
  assert.match(written, /<details><summary>Decisions API レスポンス（HTTP 200）<\/summary>\n\n```json\nnull\n```/);
});

test('変更ファイル名やエラー応答にコードフェンスや HTML があっても概要から後続の details を壊さない', async () => {
  const maliciousFile = { filename: 'dir/```evil\n</details>/package.json', additions: 1, deletions: 1, patch: '+{}' };
  const score = {
    type: 'score',
    name: 'breaking_risk',
    score: 0.1,
    confidence: 0.9,
    probabilities: [0.9, 0.1, 0, 0, 0].map((probability, value) => ({ value, label: 'x', probability })),
  };
  const depsSummaryPath = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'decisions-summary-')), 'deps.md');
  const { fetchImpl: depsFetch } = mockFetch([
    ['/pulls/7/files', () => [200, [maliciousFile]]],
    ['/pulls/7', () => [200, depsPull]],
    ['/v1/decisions', () => [200, { answers: [score, predicate('major_bump', 0), predicate('breaking_notes', 0), predicate('runtime_requirement', 0)] }]],
    ['/check-runs', () => [201, {}]],
  ]);
  await run({ mode: 'deps-risk', env: { ...depsRiskEnv(), GITHUB_STEP_SUMMARY: depsSummaryPath }, fetchImpl: depsFetch, log: () => {} });
  const depsWritten = fs.readFileSync(depsSummaryPath, 'utf8');
  // ファイル名は改行を除いた単一行の 4 バッククォート code span に閉じ込められる
  assert.match(depsWritten, /入力に使った変更ファイル: ````dir\/```evil <\/details>\/package\.json````/);

  const errSummaryPath = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'decisions-summary-')), 'err.md');
  const { fetchImpl: errFetch } = mockFetch([
    ['/v1/decisions', () => [500, { detail: '```md\nunclosed </details>' }]],
    ['/check-runs', () => [201, {}]],
  ]);
  await run({
    mode: 'pullfrog-verdict',
    env: {
      ...baseEnv,
      OPENAI_API_KEY: 'sk-test',
      GITHUB_STEP_SUMMARY: errSummaryPath,
      GITHUB_EVENT_PATH: eventFile({ pull_request: pullRequest, review: { body: 'ok', html_url: 'u' } }),
    },
    fetchImpl: errFetch,
    log: () => {},
  });
  const errWritten = fs.readFileSync(errSummaryPath, 'utf8');
  const beforeDetails = errWritten.split('<details>')[0];
  assert.match(beforeDetails, /````text\nDecisions API が 500 を返しました:/);
  assert.ok(beforeDetails.trimEnd().endsWith('````'));
});

test('buildStepSummary は概要自体が maxBytes を超えるときも最終出力を maxBytes 以下に収める', () => {
  const markdown = buildStepSummary({
    checkName: 'decision/deps-risk',
    pullNumber: 7,
    headSha: DEPS_SHA,
    title: 'リスク 0.00 / 4',
    summary: 'あ'.repeat(7000),
    rawRequest: { model: 'gpt-6-luna', questions: [], input: [] },
    rawResponse: { json: { answers: [] } },
    maxBytes: 4000,
  });
  assert.ok(Buffer.byteLength(markdown, 'utf8') <= 4000);
  assert.ok(!markdown.includes('\uFFFD'));
  assert.equal((markdown.match(/```/g) ?? []).length % 2, 0);
});

test('truncate と truncateInline はサロゲートペアの途中で切らず置換文字を生まない', () => {
  const cut2 = truncate('a🤖b', 2);
  const cut3 = truncate('a🤖b', 3);
  assert.ok(cut2.startsWith('a\n\n[... 3 文字を省略]'));
  assert.ok(cut3.startsWith('a🤖\n\n[... 1 文字を省略]'));
  assert.equal(truncateInline('a🤖b', 2), 'a…');
  assert.equal(truncateInline('a🤖b', 3), 'a🤖…');
  for (const sample of [cut2, cut3, truncateInline('a🤖b', 2), truncateInline('a🤖b', 3)]) {
    assert.ok(!Buffer.from(sample, 'utf8').toString('utf8').includes('\uFFFD'));
  }
});

test('createDecision は質問と異なる型の回答や分布項目が欠けた score 回答を DecisionsError にする', async () => {
  const wrongType = {
    answers: [
      { type: 'score', score: 0.5, confidence: 0.9, probabilities: [{ value: 0, label: 'None', probability: 1 }] },
      predicate('correctness', 0.1),
      predicate('security', 0.1),
      predicate('compatibility', 0.1),
    ],
  };
  let captured = null;
  const { fetchImpl: fetchWrong } = mockFetch([['/v1/decisions', () => [200, wrongType]]]);
  await assert.rejects(
    createDecision({
      apiKey: 'sk-test',
      input: [],
      questions: pullfrogVerdict.QUESTIONS,
      fetchImpl: fetchWrong,
      onResponse: (received) => {
        captured = received;
      },
    }),
    DecisionsError,
  );
  assert.equal(captured?.ok, false);
  assert.equal(captured?.status, 200);

  const missingDistFields = {
    answers: [
      { type: 'score', score: 1, confidence: 0.5, probabilities: [0.2, 0.2, 0.2, 0.2, 0.2].map((probability) => ({ probability })) },
      predicate('major_bump', 0.1),
      predicate('breaking_notes', 0.1),
      predicate('runtime_requirement', 0.1),
    ],
  };
  const { fetchImpl: fetchMissing } = mockFetch([['/v1/decisions', () => [200, missingDistFields]]]);
  await assert.rejects(
    createDecision({
      apiKey: 'sk-test',
      input: [],
      questions: depsRisk.QUESTIONS,
      fetchImpl: fetchMissing,
    }),
    DecisionsError,
  );
});

test('buildStepSummary は受信した生テキストの安全整数範囲を超える数値も丸めずに整形する', () => {
  const markdown = buildStepSummary({
    checkName: 'decision/pullfrog-verdict',
    pullNumber: 7,
    headSha: DEPS_SHA,
    title: '止めるべき指摘の確率 0.10',
    summary: '概要',
    rawResponse: { ok: true, status: 200, text: '{"trace_id":9007199254740993,"answers":[]}' },
  });
  assert.match(markdown, /"trace_id": 9007199254740993/);
});
