import { answersByName, formatProbability, inlineCode, truncate, truncateInline, untrustedInput } from './lib.mjs';

export const CHECK_NAME = 'decision/deps-risk';
export const DEPENDENCY_AUTHORS = ['dependabot[bot]', 'devin-ai-integration[bot]'];
const BODY_LIMIT = 100000;
const MANIFEST_PATCH_LIMIT = 20000;
const LOCK_PACKAGES_LIMIT = 200;
const FILES_SUMMARY_LIMIT = 20;

const MANIFEST =
  /(^|\/)(package\.json|go\.mod|pom\.xml|build\.gradle(\.kts)?|Cargo\.toml|pyproject\.toml|Dockerfile(\.[^/]+)?|[^/]+\.tf)$|^\.github\/workflows\/[^/]+\.ya?ml$/;
const LOCKFILE =
  /(^|\/)(pnpm-lock\.yaml|package-lock\.json|yarn\.lock|go\.sum|Cargo\.lock|uv\.lock|poetry\.lock|gradle\.lockfile|\.terraform\.lock\.hcl)$/;
// pnpm-lock.yaml の packages 節のキー（例: `  '@scope/name@1.2.3':` / `  name@1.2.3:`）
const PNPM_PACKAGE_KEY = /^([+-]) {2}'?((?:@[^@\s'/]+\/)?[^@\s'/]+)@([^\s'():]+)[^:]*'?:\s*$/;
// go.sum の行（例: `+github.com/foo/bar v1.2.3 h1:...` / `+github.com/foo/bar v1.2.3/go.mod h1:...`）
const GO_SUM_LINE = /^([+-])(\S+) (v[^\s/]+)(?:\/go\.mod)? h1:/;
// .terraform.lock.hcl の provider ブロックの見出しと版。見出しは差分の文脈行として現れることが多い
const TERRAFORM_PROVIDER = /^[ +-]provider "([^"]+)" \{\s*$/;
const TERRAFORM_VERSION = /^([+-])\s+version\s*=\s*"([^"]+)"\s*$/;

function pnpmChanges(patch, record) {
  for (const line of patch.split('\n')) {
    const match = PNPM_PACKAGE_KEY.exec(line);
    if (match) record(match[1], match[2], match[3]);
  }
}

function goSumChanges(patch, record) {
  for (const line of patch.split('\n')) {
    const match = GO_SUM_LINE.exec(line);
    if (match) record(match[1], match[2], match[3]);
  }
}

function terraformLockChanges(patch, record) {
  let provider;
  for (const line of patch.split('\n')) {
    const header = TERRAFORM_PROVIDER.exec(line);
    if (header) {
      provider = header[1];
      continue;
    }
    const version = TERRAFORM_VERSION.exec(line);
    if (version && provider) record(version[1], provider, version[2]);
  }
}

const LOCK_PARSERS = {
  'pnpm-lock.yaml': pnpmChanges,
  'go.sum': goSumChanges,
  '.terraform.lock.hcl': terraformLockChanges,
};

const LEVELS = [
  { label: 'None', description: 'Only patch-level fixes or metadata changes. No documented behavior change.' },
  { label: 'Low', description: 'New features or fixes that keep existing APIs and defaults unchanged.' },
  {
    label: 'Moderate',
    description:
      'Deprecations, changed defaults, new peer dependency ranges, or behavior changes that could affect some usages.',
  },
  {
    label: 'High',
    description: 'Documented breaking changes or a major version bump of a dependency the project uses directly.',
  },
  {
    label: 'Severe',
    description:
      'Removed APIs, required migrations, or dropped support for a runtime or platform version, likely to break the build or app.',
  },
];

export const QUESTIONS = [
  {
    type: 'score',
    name: 'breaking_risk',
    instructions:
      'Rate the risk that merging this dependency update breaks the build, tests, or runtime behavior of the project. ' +
      'Use the release notes and changelog in the pull request description and the manifest and lockfile changes.',
    levels: LEVELS,
  },
  {
    type: 'predicate',
    name: 'major_bump',
    instructions: 'Does the update change the major version of at least one directly declared dependency (or 0.x minor)?',
  },
  {
    type: 'predicate',
    name: 'breaking_notes',
    instructions:
      'Do the release notes or changelog of the updated versions describe a breaking change, a removed API, or a required migration?',
  },
  {
    type: 'predicate',
    name: 'runtime_requirement',
    instructions:
      'Does the update raise the required version of a runtime, engine, or platform (for example Node.js, a browser, or a peer dependency)?',
  },
];

const LABELS = {
  breaking_risk: '破壊的変更のリスク（0〜4）',
  major_bump: 'メジャー更新を含む',
  breaking_notes: 'リリースノートに破壊的変更がある',
  runtime_requirement: '実行環境・peer の要求が上がる',
};

export function isDependencyPr(pullRequest) {
  const author = pullRequest.user?.login;
  if (author === 'dependabot[bot]') return true;
  if (author === 'devin-ai-integration[bot]') return /^(chore|build)\(deps(-dev)?\)/.test(pullRequest.title ?? '');
  return false;
}

// 前段の pull_request run が残す request は PR 側から書き換えられるため、API で引き直した PR と照合できたときだけ判定する
export async function resolvePullRequest({ request, triggerHeadSha, baseRef, github }) {
  const number = request?.number;
  const headSha = request?.head_sha;
  if (!Number.isSafeInteger(number) || number <= 0) throw new Error('request の PR 番号が正の整数ではありません');
  if (typeof headSha !== 'string' || !/^[0-9a-f]{40}$/.test(headSha)) throw new Error('request の head SHA の形式が不正です');
  if (headSha !== triggerHeadSha) throw new Error('request の head SHA が起動元 run の head SHA と一致しません');
  const pull = await github.getPull(number);
  if (pull.head?.sha !== headSha) throw new Error(`#${number} の head が request の head SHA と一致しません（後続の push で置き換わった可能性があります）`);
  if (pull.base?.ref !== baseRef) throw new Error(`#${number} の base が ${baseRef} ではありません`);
  if (!DEPENDENCY_AUTHORS.includes(pull.user?.login)) throw new Error(`#${number} の作成者が判定対象ではありません`);
  return pull;
}

export function summarizeLockPatch(filename, patch) {
  const parse = LOCK_PARSERS[filename.split('/').pop()];
  if (!parse) return [];
  const changes = new Map();
  parse(patch, (sign, name, version) => {
    const entry = changes.get(name) ?? { added: new Set(), removed: new Set() };
    (sign === '+' ? entry.added : entry.removed).add(version);
    changes.set(name, entry);
  });
  const lines = [...changes.entries()]
    .filter(([, { added, removed }]) => [...added].join() !== [...removed].join())
    .map(([name, { added, removed }]) => `${name}: ${[...removed].join(', ') || '(なし)'} -> ${[...added].join(', ') || '(削除)'}`);
  if (lines.length > LOCK_PACKAGES_LIMIT) {
    return [...lines.slice(0, LOCK_PACKAGES_LIMIT), `... ほか ${lines.length - LOCK_PACKAGES_LIMIT} 件`];
  }
  return lines;
}

export function summarizeFiles(files) {
  const parts = [];
  for (const file of files) {
    const header = `${file.filename} (+${file.additions} -${file.deletions})`;
    if (MANIFEST.test(file.filename)) {
      parts.push(`## ${header}\n${file.patch ? truncate(file.patch, MANIFEST_PATCH_LIMIT) : '(差分が大きく GitHub が patch を返していません)'}`);
    } else if (LOCKFILE.test(file.filename)) {
      const packages = file.patch ? summarizeLockPatch(file.filename, file.patch) : [];
      const detail = file.patch
        ? packages.length ? packages.join('\n') : '(パッケージ版の変化を抽出できませんでした)'
        : '(差分が大きく GitHub が patch を返していません)';
      parts.push(`## ${header}\n${detail}`);
    } else {
      parts.push(`## ${header}\n(依存定義以外のファイル)`);
    }
  }
  return parts.join('\n\n');
}

export function buildRequest({ pullRequest, files }) {
  return {
    questions: QUESTIONS,
    input: untrustedInput('Evaluate this dependency update pull request.', [
      { title: 'title', text: pullRequest.title ?? '' },
      { title: 'description', text: truncate(pullRequest.body, BODY_LIMIT) },
      { title: 'changed files', text: summarizeFiles(files) },
    ]),
  };
}

function levelLabel(item) {
  const known = Number.isInteger(item?.value) ? LEVELS[item.value]?.label : undefined;
  return known ?? inlineCode(truncateInline(item?.label ?? '', 40)).replaceAll('|', '\\|');
}

function formatChangedFiles(files) {
  if (files.length === 0) return '(なし)';
  const listed = files.slice(0, FILES_SUMMARY_LIMIT).map((file) => inlineCode(truncateInline(file.filename, 100)));
  if (files.length > FILES_SUMMARY_LIMIT) {
    listed.push(`ほか ${files.length - FILES_SUMMARY_LIMIT} 件`);
  }
  return listed.join(', ');
}

export function summarize({ answers, files }) {
  const byName = answersByName(QUESTIONS, answers);
  const risk = byName.breaking_risk;
  let title = '判定できませんでした（回答拒否）';
  let distribution = [];
  if (risk?.type === 'score') {
    const top = risk.probabilities.reduce((best, item) => (item.probability > best.probability ? item : best));
    title = `リスク ${risk.score.toFixed(2)} / ${LEVELS.length - 1}（最有力: ${LEVELS[top.value]?.label ?? truncateInline(top.label, 40)}）`;
    distribution = [
      '',
      '| 水準 | 確率 |',
      '| --- | --- |',
      ...risk.probabilities.map((p) => `| ${Number.isInteger(p.value) ? p.value : inlineCode(p.value).replaceAll('|', '\\|')}: ${levelLabel(p)} | ${p.probability.toFixed(2)} |`),
    ];
  }
  const summary = [
    '比較用の判定です。マージの可否には使っていません。',
    '',
    '| 観点 | 値 |',
    '| --- | --- |',
    ...QUESTIONS.map(({ name }) => `| ${LABELS[name]} | ${formatProbability(byName[name])} |`),
    ...distribution,
    '',
    `入力に使った変更ファイル: ${formatChangedFiles(files)}`,
  ].join('\n');
  return { title, summary };
}
