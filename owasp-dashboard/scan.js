#!/usr/bin/env node
// Scans a folder (default: ../app) against the OWASP Top 10:2025 rules in
// rules.js and writes the results for the dashboard:
//   data/report.json  (machine-readable)
//   data/report.js    (same data as window.OWASP_REPORT, so index.html works
//                      by double-click, with no web server)
//
// Usage:  node scan.js [path-to-scan]
//
// The functions are exported so deep-scan.js can reuse them.
const fs = require('node:fs');
const path = require('node:path');
const { CATEGORIES, RULES, isComment } = require('./rules');

const SKIP_DIRS = new Set(['node_modules', '.git', 'dist', 'build', 'coverage']);
const SCAN_EXT = /\.(js|cjs|mjs|ts|html?|json|ya?ml)$|(^|\/)Dockerfile$/;
const WEIGHT = { critical: 10, high: 6, medium: 3, low: 1 };
const ORDER = ['critical', 'high', 'medium', 'low'];

function walk(dir, base = dir, out = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (SKIP_DIRS.has(entry.name)) continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) walk(full, base, out);
    else out.push(path.relative(base, full).split(path.sep).join('/'));
  }
  return out;
}

// Lists the files of the target that the scanners read.
function listFiles(target) {
  const allFiles = walk(target);
  return { allFiles, files: allFiles.filter((f) => SCAN_EXT.test(f) && !/(^|\/)package-lock\.json$/.test(f)) };
}

// Runs every rule of rules.js and returns the findings.
function ruleFindings(target) {
  const { allFiles, files } = listFiles(target);
  const findings = [];
  for (const file of files) {
    const text = fs.readFileSync(path.join(target, file), 'utf8');
    const lines = text.split('\n');
    // Same text with comment lines blanked, so explanations and "Fix:" hints never count as code.
    const code = lines.map((l) => (isComment(l) ? '' : l)).join('\n');
    for (const rule of RULES) {
      if (!rule.files.test(file)) continue;
      const add = (line, snippet) => findings.push({
        rule: rule.id, category: rule.category, title: rule.title, severity: rule.severity,
        file, line, snippet: snippet.trim().slice(0, 200), why: rule.why, fix: rule.fix, source: 'rule',
      });
      if (rule.fileCheck) {
        for (const hit of rule.fileCheck(code, file, allFiles)) add(hit.line, hit.snippet);
        continue;
      }
      lines.forEach((l, i) => {
        if (isComment(l) || !rule.line.test(l)) return;
        if (rule.when && !rule.when(lines, i, file)) return;
        add(i + 1, l);
      });
    }
  }
  return { findings, files };
}

// Groups findings by category and computes ratings, risk score and grade.
function buildReport({ findings, files, target, tool, extra = {} }) {
  const bySeverity = Object.fromEntries(ORDER.map((s) => [s, findings.filter((f) => f.severity === s).length]));
  const categories = CATEGORIES.map((c) => {
    const list = findings
      .filter((f) => f.category === c.id)
      .sort((a, b) => ORDER.indexOf(a.severity) - ORDER.indexOf(b.severity) || a.file.localeCompare(b.file) || a.line - b.line);
    const points = list.reduce((sum, f) => sum + WEIGHT[f.severity], 0);
    const rating = list.length ? list[0].severity : 'none';
    return {
      id: c.id, name: c.name, summary: c.summary,
      url: `https://top10.owasp.org/2025/${c.slug}/`,
      rating, points, count: list.length, findings: list,
    };
  });

  // Risk score 0-100 (100 = worst). Saturates so one huge category cannot hide the rest.
  const totalPoints = categories.reduce((s, c) => s + c.points, 0);
  const score = Math.round(100 * (1 - Math.exp(-totalPoints / 60)));
  const grade = score >= 80 ? 'F' : score >= 60 ? 'E' : score >= 40 ? 'D' : score >= 20 ? 'C' : score > 0 ? 'B' : 'A';

  return {
    tool,
    edition: 'OWASP Top 10:2025',
    generatedAt: new Date().toISOString(),
    target: path.relative(__dirname, target) || '.',
    filesScanned: files.length,
    rulesChecked: RULES.length,
    ...extra,
    summary: { total: findings.length, bySeverity, points: totalPoints, score, grade,
      categoriesAffected: categories.filter((c) => c.count).length },
    categories,
  };
}

function writeReport(report) {
  const outDir = path.join(__dirname, 'data');
  fs.mkdirSync(outDir, { recursive: true });
  fs.writeFileSync(path.join(outDir, 'report.json'), JSON.stringify(report, null, 2));
  fs.writeFileSync(path.join(outDir, 'report.js'), `window.OWASP_REPORT = ${JSON.stringify(report, null, 2)};\n`);
}

function printSummary(report) {
  const { summary: s } = report;
  console.log(`Findings: ${s.total}  (critical ${s.bySeverity.critical}, high ${s.bySeverity.high}, medium ${s.bySeverity.medium}, low ${s.bySeverity.low})`);
  console.log(`Risk score: ${s.score}/100  grade ${s.grade}`);
  for (const c of report.categories) console.log(`  ${c.id} ${c.name.padEnd(42)} ${String(c.count).padStart(2)}  ${c.rating}`);
  console.log('Open owasp-dashboard/index.html to see the dashboard.');
}

module.exports = { listFiles, ruleFindings, buildReport, writeReport, printSummary, ORDER };

if (require.main === module) {
  const target = path.resolve(__dirname, process.argv[2] || '../app');
  const { findings, files } = ruleFindings(target);
  const report = buildReport({ findings, files, target, tool: 'owasp-top10-lab mini scanner' });
  writeReport(report);
  console.log(`Scanned ${files.length} files in ${report.target} with ${RULES.length} rules.`);
  printSummary(report);
}
