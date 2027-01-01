#!/usr/bin/env node
// DEEP SCAN: the rule-based scan (scan.js) plus an AI review with Claude.
//
// 1. Runs the same ~30 rules as scan.js, as the base.
// 2. Sends the source of ../app to the Claude API and asks for findings mapped
//    to the OWASP Top 10:2025, including logic and design issues that fixed
//    patterns cannot see (broken flows, missing checks, risky combinations).
// 3. Merges both lists (AI findings are marked source: "ai") and writes
//    data/report.json + data/report.js, so the same dashboard shows them.
//
// REQUIREMENTS
//   - An Anthropic API key of your own in ANTHROPIC_API_KEY
//     (export it, or copy .env.example to .env and put it there).
//   - npm install   (installs the official @anthropic-ai/sdk)
//
// COST: every run is a paid API request. The whole app/ folder is sent once
// (a few thousand tokens in, a few thousand out).
//
// PRIVACY: the source code of the target folder is sent to Anthropic's API.
//
// Usage:  node deep-scan.js [path-to-scan]      or   npm run deep-scan
//         node deep-scan.js --dry-run            shows what would be sent, no API call
const fs = require('node:fs');
const path = require('node:path');
const { CATEGORIES } = require('./rules');
const { listFiles, ruleFindings, buildReport, writeReport, printSummary } = require('./scan');

const MODEL = 'claude-opus-5-6';
const MAX_FILE_BYTES = 60_000; // skip anything bigger (minified bundles, data dumps)

const args = process.argv.slice(2);
const dryRun = args.includes('--dry-run');
const target = path.resolve(__dirname, args.find((a) => !a.startsWith('--')) || '../app');

// Load owasp-dashboard/.env if present (Node 20.12+ built-in, no dotenv needed).
const envFile = path.join(__dirname, '.env');
if (fs.existsSync(envFile)) process.loadEnvFile(envFile);

// ------------------------------------------------------------ source ---
function collectSource() {
  const { files } = listFiles(target);
  const parts = [];
  const sent = new Map(); // file -> number of lines
  for (const file of files) {
    const text = fs.readFileSync(path.join(target, file), 'utf8');
    if (Buffer.byteLength(text) > MAX_FILE_BYTES) continue;
    const lines = text.split('\n');
    sent.set(file, lines.length);
    // Line numbers let the model point to exact lines, like the rule scanner.
    const numbered = lines.map((l, i) => `${String(i + 1).padStart(4)}| ${l}`).join('\n');
    parts.push(`<file path="${file}">\n${numbered}\n</file>`);
  }
  return { source: parts.join('\n\n'), sent };
}

// ----------------------------------------------------- output schema ---
const SCHEMA = {
  type: 'object',
  properties: {
    findings: {
      type: 'array',
      items: {
        type: 'object',
        properties: {
          category: { type: 'string', enum: CATEGORIES.map((c) => c.id) },
          title: { type: 'string', description: 'Short name of the issue, under 80 characters' },
          severity: { type: 'string', enum: ['critical', 'high', 'medium', 'low'] },
          file: { type: 'string', description: 'Path exactly as in the <file path> attribute' },
          line: { type: 'integer', description: 'Line number where the issue is most visible' },
          snippet: { type: 'string', description: 'The code on that line, copied exactly' },
          why: { type: 'string', description: 'One or two sentences: what an attacker can do' },
          fix: { type: 'string', description: 'One or two sentences: how to fix it' },
        },
        required: ['category', 'title', 'severity', 'file', 'line', 'snippet', 'why', 'fix'],
        additionalProperties: false,
      },
    },
  },
  required: ['findings'],
  additionalProperties: false,
};

const SYSTEM = `You are an application security reviewer. You review the source code of a small study web app against the OWASP Top 10:2025:
${CATEGORIES.map((c) => `${c.id} ${c.name}: ${c.summary}`).join('\n')}

The app is an intentionally vulnerable teaching lab that runs only on localhost. Comments marked [OWASP ...] describe some of the planted flaws; do not rely on them, judge the code itself.

Report real, exploitable weaknesses, with special attention to what simple pattern rules miss: logic and design flaws, missing checks across files, unsafe combinations of features, and edge cases. Each finding must point to one file and line from the input. Use the severity scale: critical = direct compromise (data theft, account takeover, code execution); high = serious, needs one more step; medium = weakens defenses; low = hygiene or information disclosure. Do not invent files or lines. Write plain English.`;

// ------------------------------------------------------------ claude ---
async function aiFindings(source) {
  const Anthropic = require('@anthropic-ai/sdk').default;
  const client = new Anthropic(); // reads ANTHROPIC_API_KEY

  const stream = client.beta.messages.stream({
    model: MODEL,
    max_tokens: 32000,
    // If the model declines (e.g. a safety classifier on security content),
    // the API retries the same request on a suitable fallback model.
    betas: ['server-side-fallback-2026-07-01'],
    fallbacks: 'default',
    thinking: { type: 'adaptive' },
    output_config: {
      effort: 'high',
      format: { type: 'json_schema', schema: SCHEMA },
    },
    system: SYSTEM,
    messages: [{
      role: 'user',
      content: `Here is the source code of the app (${target}). Return every OWASP Top 10:2025 finding you can support with a file and line.\n\n${source}`,
    }],
  });
  const message = await stream.finalMessage();

  if (message.stop_reason !== 'end_turn') {
    throw new Error(`Claude stopped with "${message.stop_reason}", so no usable result came back.`);
  }
  const text = message.content.filter((b) => b.type === 'text').map((b) => b.text).join('');
  const { findings } = JSON.parse(text);
  return { findings, model: message.model, usage: message.usage };
}

// Keeps AI findings that point to a real file and line, drops ones the rules already found.
function cleanAndMerge(ruleList, aiList, sent) {
  const key = (f) => `${f.category}|${f.file}|${f.line}`;
  const seen = new Set(ruleList.map(key));
  const out = [];
  aiList.forEach((f, i) => {
    if (!sent.has(f.file)) return;
    const line = Math.min(Math.max(1, f.line | 0), sent.get(f.file));
    const item = {
      rule: `AI-${f.category}-${String(i + 1).padStart(2, '0')}`,
      category: f.category, title: f.title, severity: f.severity,
      file: f.file, line, snippet: String(f.snippet).trim().slice(0, 200),
      why: f.why, fix: f.fix, source: 'ai',
    };
    if (seen.has(key(item))) return;
    seen.add(key(item));
    out.push(item);
  });
  return [...ruleList, ...out];
}

// -------------------------------------------------------------- main ---
(async () => {
  const { findings: rules, files } = ruleFindings(target);
  const { source, sent } = collectSource();

  if (dryRun) {
    console.log(`Dry run: ${rules.length} rule findings; ${sent.size} files (${Buffer.byteLength(source)} bytes) would be sent to ${MODEL}.`);
    console.log([...sent.keys()].map((f) => `  ${f}`).join('\n'));
    return;
  }

  const key = process.env.ANTHROPIC_API_KEY || '';
  if (!key || key === 'your-api-key-here') {
    console.error([
      'Deep scan needs an Anthropic API key, and none was found.',
      '',
      '  1. Create a key at https://platform.claude.com (Settings > API keys).',
      '  2. Either run:   export ANTHROPIC_API_KEY=sk-ant-...',
      '     or copy .env.example to .env in owasp-dashboard/ and put the key there.',
      '',
      'Each deep scan is a paid API request. The rule-based scan is free:  node scan.js',
    ].join('\n'));
    process.exit(1);
  }

  console.log(`Rule scan: ${rules.length} findings. Sending ${sent.size} files to ${MODEL} for the AI review...`);
  let ai;
  try {
    ai = await aiFindings(source);
  } catch (err) {
    console.error(`Deep scan failed: ${err.message}`);
    console.error('The previous report was left unchanged. The rule-based scan still works:  node scan.js');
    process.exit(1);
  }

  const merged = cleanAndMerge(rules, ai.findings, sent);
  const aiCount = merged.filter((f) => f.source === 'ai').length;
  const report = buildReport({
    findings: merged, files, target,
    tool: 'owasp-top10-lab mini scanner + Claude deep scan',
    extra: { deepScan: { model: ai.model, aiFindings: aiCount, inputTokens: ai.usage.input_tokens, outputTokens: ai.usage.output_tokens } },
  });
  writeReport(report);
  console.log(`AI review: ${ai.findings.length} findings returned, ${aiCount} new after removing duplicates of the rules.`);
  console.log(`Tokens: ${ai.usage.input_tokens} in, ${ai.usage.output_tokens} out.`);
  printSummary(report);
})();
