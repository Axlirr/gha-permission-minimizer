#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import yaml from 'js-yaml';

const ALL_SCOPES = [
  'actions','checks','contents','deployments','discussions','id-token','issues','packages','pages','pull-requests','repository-projects','security-events','statuses'
];

const RULES = [
  { test: /actions\/checkout@/i, perms: { contents: 'read' }, reason: 'checkout reads repository contents' },
  { test: /(softprops\/action-gh-release@|gh\s+release\s+)/i, perms: { contents: 'write' }, reason: 'release creation writes repository releases/tags' },
  { test: /(gh\s+pr\s+comment|peter-evans\/create-or-update-comment@)/i, perms: { 'pull-requests': 'write', issues: 'write' }, reason: 'PR/issue comment actions require write access' },
  { test: /(docker\s+login\s+ghcr\.io|docker\s+push|ghcr\.io\/[\w\/-]+)/i, perms: { packages: 'write' }, reason: 'container publish requires packages:write' },
  { test: /(aws-actions\/configure-aws-credentials@|azure\/login@|google-github-actions\/auth@|id-token)/i, perms: { 'id-token': 'write' }, reason: 'OIDC federation requires id-token:write' },
  { test: /(codeql-action|github\/codeql-action)/i, perms: { 'security-events': 'write', contents: 'read', actions: 'read' }, reason: 'CodeQL uploads security events' },
  { test: /(actions\/upload-artifact@)/i, perms: { actions: 'write' }, reason: 'artifact upload writes workflow artifacts' },
  { test: /(actions\/download-artifact@)/i, perms: { actions: 'read' }, reason: 'artifact download reads workflow artifacts' },
];

function parseArgs(argv) {
  const args = { repo: '.', format: 'text', patch: false, includeNone: false };
  for (let i = 2; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--repo') args.repo = argv[++i];
    else if (a === '--format') args.format = argv[++i];
    else if (a === '--patch') args.patch = true;
    else if (a === '--include-none') args.includeNone = true;
    else if (a === '--help' || a === '-h') args.help = true;
  }
  return args;
}

function usage() {
  return `gha-permission-minimizer v0.1.0\n\nUsage:\n  gha-permission-minimizer --repo <path> [--format text|json] [--patch] [--include-none]\n\nOptions:\n  --repo <path>       Repository root (default: .)\n  --format <type>     Output format: text or json (default: text)\n  --patch             Write .github/permissions.recommended.yml with suggested workflow permissions\n  --include-none      Recommend explicit \"permissions: {}\" for workflows requiring no scopes\n  -h, --help          Show this help\n`;
}

function listWorkflowFiles(repoRoot) {
  const dir = path.join(repoRoot, '.github', 'workflows');
  if (!fs.existsSync(dir)) return [];
  return fs.readdirSync(dir)
    .filter((f) => /\.ya?ml$/i.test(f))
    .map((f) => path.join(dir, f));
}

function flattenJobContent(job = {}) {
  const bits = [];
  if (typeof job.uses === 'string') bits.push(job.uses);
  if (Array.isArray(job.steps)) {
    for (const step of job.steps) {
      if (typeof step.uses === 'string') bits.push(step.uses);
      if (typeof step.run === 'string') bits.push(step.run);
      if (step?.env && typeof step.env === 'object') bits.push(JSON.stringify(step.env));
    }
  }
  return bits.join('\n');
}

function mergePerms(base, add) {
  const out = { ...base };
  for (const [k, v] of Object.entries(add)) {
    const cur = out[k];
    if (!cur) out[k] = v;
    else if (cur === 'read' && v === 'write') out[k] = 'write';
  }
  return out;
}

function normalizeExplicitPermissions(p) {
  if (p == null) return null;
  if (typeof p === 'string') return p === 'read-all' || p === 'write-all' ? { _preset: p } : { _raw: p };
  if (typeof p !== 'object') return { _raw: String(p) };
  return p;
}

function analyzeWorkflow(filePath) {
  const raw = fs.readFileSync(filePath, 'utf8');
  const doc = yaml.load(raw) || {};
  const jobs = doc.jobs || {};

  let suggestedWorkflowPerms = {};
  const jobFindings = [];

  for (const [jobName, job] of Object.entries(jobs)) {
    const blob = flattenJobContent(job);
    let inferred = {};
    const reasons = [];
    for (const rule of RULES) {
      if (rule.test.test(blob)) {
        inferred = mergePerms(inferred, rule.perms);
        reasons.push(rule.reason);
      }
    }
    jobFindings.push({
      job: jobName,
      explicitPermissions: normalizeExplicitPermissions(job.permissions),
      inferred,
      reasons: [...new Set(reasons)]
    });
    suggestedWorkflowPerms = mergePerms(suggestedWorkflowPerms, inferred);
  }

  const explicitWorkflowPermissions = normalizeExplicitPermissions(doc.permissions);

  const risks = [];
  if (explicitWorkflowPermissions == null && jobFindings.every(j => j.explicitPermissions == null)) {
    risks.push('No explicit permissions found. GitHub defaults may be broader than necessary.');
  }
  if (explicitWorkflowPermissions?._preset === 'write-all') {
    risks.push('Workflow uses permissions: write-all (high risk).');
  }
  for (const jf of jobFindings) {
    if (jf.explicitPermissions?._preset === 'write-all') risks.push(`Job ${jf.job} uses permissions: write-all (high risk).`);
  }

  return {
    file: path.basename(filePath),
    path: filePath,
    explicitWorkflowPermissions,
    suggestedWorkflowPermissions: suggestedWorkflowPerms,
    jobs: jobFindings,
    risks
  };
}

function toText(result, includeNone) {
  const lines = [];
  lines.push(`# gha-permission-minimizer report`);
  lines.push(``);
  for (const wf of result.workflows) {
    lines.push(`## ${wf.file}`);
    if (wf.risks.length) {
      for (const r of wf.risks) lines.push(`- ⚠️ ${r}`);
    } else {
      lines.push(`- ✅ No high-risk anti-patterns detected.`);
    }

    lines.push(`- Explicit workflow permissions: ${wf.explicitWorkflowPermissions ? JSON.stringify(wf.explicitWorkflowPermissions) : 'none'}`);

    const suggested = Object.keys(wf.suggestedWorkflowPermissions).length
      ? JSON.stringify(wf.suggestedWorkflowPermissions)
      : (includeNone ? '{}' : 'none inferred');
    lines.push(`- Suggested workflow permissions: ${suggested}`);

    for (const job of wf.jobs) {
      lines.push(`  - Job ${job.job}`);
      lines.push(`    - explicit: ${job.explicitPermissions ? JSON.stringify(job.explicitPermissions) : 'none'}`);
      lines.push(`    - inferred: ${Object.keys(job.inferred).length ? JSON.stringify(job.inferred) : 'none'}`);
      if (job.reasons.length) lines.push(`    - reasons: ${job.reasons.join('; ')}`);
    }
    lines.push(``);
  }

  lines.push(`## Summary`);
  lines.push(`- Workflows scanned: ${result.summary.workflowsScanned}`);
  lines.push(`- Workflows with risk flags: ${result.summary.workflowsWithRisks}`);
  lines.push(`- Workflows missing explicit permissions: ${result.summary.withoutExplicitPermissions}`);
  return lines.join('\n');
}

function makePatch(result, includeNone) {
  const out = { workflows: {} };
  for (const wf of result.workflows) {
    const suggested = wf.suggestedWorkflowPermissions;
    if (Object.keys(suggested).length) out.workflows[wf.file] = { permissions: suggested };
    else if (includeNone) out.workflows[wf.file] = { permissions: {} };
  }
  return yaml.dump(out, { lineWidth: 120, noRefs: true });
}

function main() {
  const args = parseArgs(process.argv);
  if (args.help) {
    process.stdout.write(usage());
    process.exit(0);
  }

  const repoRoot = path.resolve(args.repo);
  const files = listWorkflowFiles(repoRoot);
  if (!files.length) {
    console.error('No workflow files found under .github/workflows');
    process.exit(1);
  }

  const workflows = files.map(analyzeWorkflow);
  const summary = {
    workflowsScanned: workflows.length,
    workflowsWithRisks: workflows.filter(w => w.risks.length).length,
    withoutExplicitPermissions: workflows.filter(w => w.explicitWorkflowPermissions == null && w.jobs.every(j => j.explicitPermissions == null)).length,
  };
  const result = { repo: repoRoot, workflows, summary };

  if (args.patch) {
    const patchPath = path.join(repoRoot, '.github', 'permissions.recommended.yml');
    fs.mkdirSync(path.dirname(patchPath), { recursive: true });
    fs.writeFileSync(patchPath, makePatch(result, args.includeNone), 'utf8');
  }

  if (args.format === 'json') {
    console.log(JSON.stringify(result, null, 2));
  } else {
    console.log(toText(result, args.includeNone));
  }
}

main();
