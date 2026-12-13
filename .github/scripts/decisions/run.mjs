// 使い方: node run.mjs <pullfrog-verdict|deps-risk>
// deps-risk は workflow_run で動き、前段が残した request.json のパスを DEPS_RISK_REQUEST で受け取る。
// 比較用の段階なので、どの経路でも check は success か neutral にし、プロセスは 0 で終える。
import fs from 'node:fs';
import { pathToFileURL } from 'node:url';
import { buildDecisionPayload, buildStepSummary, createDecision, fenced, githubClient } from './lib.mjs';
import * as depsRisk from './deps-risk.mjs';
import * as pullfrogVerdict from './pullfrog-verdict.mjs';

const MODES = {
  'pullfrog-verdict': {
    checkName: pullfrogVerdict.CHECK_NAME,
    resolveTarget: ({ event }) => event.pull_request,
    async prepare({ event }) {
      const reviewBody = event.review?.body ?? '';
      if (!reviewBody.trim()) return { skip: 'レビュー本文が空のため判定していません。' };
      return {
        request: pullfrogVerdict.buildRequest(reviewBody),
        summarize: (answers) => pullfrogVerdict.summarize({ answers, reviewBody, reviewUrl: event.review.html_url }),
      };
    },
  },
  'deps-risk': {
    checkName: depsRisk.CHECK_NAME,
    resolveTarget: ({ event, env, github }) =>
      depsRisk.resolvePullRequest({
        request: JSON.parse(fs.readFileSync(env.DEPS_RISK_REQUEST, 'utf8')),
        triggerHeadSha: event.workflow_run?.head_sha,
        baseRef: event.repository?.default_branch,
        github,
      }),
    async prepare({ pullRequest, github }) {
      if (!depsRisk.isDependencyPr(pullRequest)) return { skip: '依存更新の PR ではないため判定していません。' };
      const files = await github.listPullFiles(pullRequest.number);
      return {
        request: depsRisk.buildRequest({ pullRequest, files }),
        summarize: (answers) => depsRisk.summarize({ answers, files }),
      };
    },
  },
};

export async function run({ mode, env, fetchImpl = fetch, log = console.log }) {
  const config = MODES[mode];
  if (!config) throw new Error(`未知のモードです: ${mode}`);
  const event = JSON.parse(fs.readFileSync(env.GITHUB_EVENT_PATH, 'utf8'));
  const github = githubClient({ token: env.GITHUB_TOKEN, repository: env.GITHUB_REPOSITORY, fetchImpl });
  let pullRequest;
  try {
    pullRequest = await config.resolveTarget({ event, env, github });
  } catch (error) {
    // 照合できない PR の head には check を付けない
    log(`::warning::判定対象の PR を確かめられないため判定しません: ${error.message}`);
    return null;
  }
  const headSha = pullRequest.head.sha;

  let result;
  let rawRequest = null;
  let rawResponse = null;
  if (!env.OPENAI_API_KEY) {
    result = { conclusion: 'neutral', title: 'secret 未設定', summary: 'OPENAI_API_KEY が設定されていないため判定していません。' };
  } else {
    try {
      const prepared = await config.prepare({ event, pullRequest, github });
      if (prepared.skip) {
        result = { conclusion: 'neutral', title: '判定対象外', summary: prepared.skip };
      } else {
        rawRequest = buildDecisionPayload(prepared.request);
        const decision = await createDecision({
          apiKey: env.OPENAI_API_KEY,
          fetchImpl,
          ...prepared.request,
          onResponse: (received) => {
            rawResponse = received;
          },
        });
        const judged = decision.answers.some((answer) => answer.type !== 'refusal');
        result = { conclusion: judged ? 'success' : 'neutral', ...prepared.summarize(decision.answers) };
      }
    } catch (error) {
      result = { conclusion: 'neutral', title: '判定に失敗しました', summary: `判定中にエラーが起きました。\n\n${fenced(error.message)}` };
    }
  }

  if (env.GITHUB_STEP_SUMMARY) {
    try {
      const stepSummary = buildStepSummary({
        checkName: config.checkName,
        pullNumber: pullRequest.number,
        headSha,
        title: result.title,
        summary: result.summary,
        rawRequest,
        rawResponse,
      });
      fs.appendFileSync(env.GITHUB_STEP_SUMMARY, stepSummary, 'utf8');
    } catch (error) {
      log(`::warning::Job Summary を書き込めませんでした: ${error.message}`);
    }
  }

  log(`${config.checkName}: ${result.conclusion} / ${result.title}`);
  try {
    await github.createCheckRun({ name: config.checkName, headSha, ...result });
  } catch (error) {
    // fork の PR などで書き込み権限が無いとき。判定結果はログに残す
    log(`::warning::check run を作成できませんでした: ${error.message}`);
    log(result.summary);
  }
  return result;
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  await run({ mode: process.argv[2], env: process.env });
}
