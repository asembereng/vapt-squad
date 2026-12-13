#!/usr/bin/env node
/*
 * vapt-squad installer. No dependencies.
 *
 *   npx github:asembereng/vapt-squad install            # detected agents, user-wide
 *   npx github:asembereng/vapt-squad install --project  # current repository only
 *   npx vapt-squad install --agent claude,codex --hooks # (once published to npm)
 *   npx vapt-squad doctor | uninstall | where | --version
 */
'use strict';
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const NAME = 'vapt-squad';
const SRC = path.resolve(__dirname, '..');
const PKG = JSON.parse(fs.readFileSync(path.join(SRC, 'package.json'), 'utf8'));
const HOME = os.homedir();
const SHIP = ['SKILL.md', 'README.md', 'LICENSE', 'CHANGELOG.md', 'references', 'scripts', 'assets', 'schemas'];

// Where each agent looks for skills (user-wide, project). Check your tool's docs if a path changes.
const AGENTS = {
  claude:   { name: 'Claude Code',   user: path.join(HOME, '.claude', 'skills'),             project: '.claude/skills',  detect: path.join(HOME, '.claude') },
  codex:    { name: 'OpenAI Codex',  user: path.join(HOME, '.codex', 'skills'),              project: '.agents/skills',  detect: path.join(HOME, '.codex') },
  gemini:   { name: 'Gemini CLI',    user: path.join(HOME, '.gemini', 'skills'),             project: '.gemini/skills',  detect: path.join(HOME, '.gemini') },
  opencode: { name: 'OpenCode',      user: path.join(HOME, '.config', 'opencode', 'skills'), project: '.agents/skills',  detect: path.join(HOME, '.config', 'opencode') },
  cursor:   { name: 'Cursor',        user: path.join(HOME, '.cursor', 'skills'),             project: '.agents/skills',  detect: path.join(HOME, '.cursor') },
  copilot:  { name: 'GitHub Copilot', user: null,                                             project: '.github/skills',  detect: null },
  agents:   { name: 'Shared (.agents)', user: path.join(HOME, '.agents', 'skills'),          project: '.agents/skills',  detect: null },
};

const c = (n, s) => (process.stdout.isTTY ? `\x1b[${n}m${s}\x1b[0m` : s);
const ok = (s) => console.log(c(32, '✔ ') + s);
const warn = (s) => console.log(c(33, '! ') + s);
const fail = (s) => { console.error(c(31, '✖ ') + s); process.exit(1); };

function parse(argv) {
  const a = { cmd: argv[0] && !argv[0].startsWith('-') ? argv[0] : 'help', agents: null, project: false, hooks: false, yes: false, dir: null };
  for (let i = 0; i < argv.length; i++) {
    const v = argv[i];
    if (v === '--project' || v === '-p') a.project = true;
    else if (v === '--hooks') a.hooks = true;
    else if (v === '-y' || v === '--yes') a.yes = true;
    else if ((v === '--agent' || v === '-a') && argv[i + 1]) a.agents = argv[++i].split(',').map((s) => s.trim().toLowerCase());
    else if (v === '--dir' && argv[i + 1]) a.dir = path.resolve(argv[++i]);
    else if (v === '--version' || v === '-v') a.cmd = 'version';
    else if (v === '--help' || v === '-h') a.cmd = 'help';
  }
  return a;
}

function copyDir(src, dst) {
  fs.mkdirSync(dst, { recursive: true });
  for (const e of fs.readdirSync(src, { withFileTypes: true })) {
    if (e.name === '__pycache__' || e.name === 'node_modules' || e.name.startsWith('.git')) continue;
    const s = path.join(src, e.name), d = path.join(dst, e.name);
    if (e.isDirectory()) copyDir(s, d);
    else { fs.copyFileSync(s, d); fs.chmodSync(d, fs.statSync(s).mode); }
  }
}

function targets(a) {
  let list = a.agents;
  if (list && list.includes('all')) list = Object.keys(AGENTS);
  if (!list) {
    list = Object.keys(AGENTS).filter((k) => AGENTS[k].detect && fs.existsSync(AGENTS[k].detect));
    list.push('agents');
    if (a.project) list = ['claude', 'agents', 'gemini'];
  }
  const out = new Map();
  for (const k of list) {
    const ag = AGENTS[k];
    if (!ag) fail(`Unknown agent '${k}'. Use: ${Object.keys(AGENTS).join(', ')}, all`);
    const base = a.project ? path.resolve(a.dir || process.cwd(), ag.project) : ag.user;
    if (!base) { warn(`${ag.name} has no user-wide skills folder; use --project`); continue; }
    if (!out.has(base)) out.set(base, []);
    out.get(base).push(ag.name);
  }
  return out;
}

function install(a) {
  const t = targets(a);
  if (!t.size) fail('No target folders. Pass --agent claude,codex,... or --project.');
  for (const [base, names] of t) {
    const dst = path.join(base, NAME);
    if (path.resolve(dst) === SRC) { warn(`skip ${dst} (source)`); continue; }
    fs.rmSync(dst, { recursive: true, force: true });
    fs.mkdirSync(dst, { recursive: true });
    for (const item of SHIP) {
      const s = path.join(SRC, item);
      if (!fs.existsSync(s)) continue;
      if (fs.statSync(s).isDirectory()) copyDir(s, path.join(dst, item));
      else fs.copyFileSync(s, path.join(dst, item));
    }
    ok(`${PKG.version} → ${dst}  (${names.join(', ')})`);
  }
  if (a.hooks) {
    const claudeDst = [...t.keys()].find((b) => b.includes('.claude'));
    const py = findPython();
    if (!claudeDst || !py) warn('--hooks needs a Claude Code target and Python 3.9+');
    else {
      const args = [path.join(claudeDst, NAME, 'scripts', 'install_hooks.py'), ...(a.project ? ['--workspace', a.dir || process.cwd()] : ['--user'])];
      const r = spawnSync(py, args, { stdio: 'inherit' });
      if (r.status !== 0) warn('hook installation failed; run install_hooks.py manually');
    }
  }
  console.log(`\nNext: ask your agent "/vapt-squad ./src --dry-run" or "run a security assessment of this repo".`);
  console.log(`Check prerequisites with: npx ${PKG.name === NAME ? 'github:asembereng/vapt-squad' : PKG.name} doctor`);
}

function uninstall(a) {
  let n = 0;
  for (const [base] of targets({ ...a, agents: a.agents || ['all'] })) {
    const dst = path.join(base, NAME);
    if (fs.existsSync(dst) && path.resolve(dst) !== SRC) { fs.rmSync(dst, { recursive: true, force: true }); ok(`removed ${dst}`); n++; }
  }
  if (!n) warn('nothing to remove');
}

function findPython() {
  for (const p of ['python3', 'python']) {
    const r = spawnSync(p, ['-c', 'import sys;print(sys.version_info[:2]>=(3,9))'], { encoding: 'utf8' });
    if (r.status === 0 && r.stdout.trim() === 'True') return p;
  }
  return null;
}

function doctor() {
  const py = findPython();
  py ? ok(`Python 3.9+ (${py})`) : warn('Python 3.9+ not found: the scripts need it');
  if (py) {
    for (const [mod, why] of [['docx', 'Word reports'], ['openpyxl', 'Excel register'], ['cvss', 'CVSS 4.0 score checks'], ['jsonschema', 'schema validation'], ['yaml', 'YAML config']]) {
      const r = spawnSync(py, ['-c', `import ${mod}`]);
      r.status === 0 ? ok(`python: ${mod}`) : warn(`python: ${mod} missing (${why}) → pip install ${mod === 'docx' ? 'python-docx' : mod === 'yaml' ? 'pyyaml' : mod}`);
    }
  }
  const core = ['git', 'semgrep', 'codeql', 'gitleaks', 'trivy', 'osv-scanner'];
  const byStack = {
    python: ['bandit', 'pip-audit'], node: ['npm'], php: ['composer', 'phpcs'], go: ['gosec', 'govulncheck'],
    rust: ['cargo-audit', 'cargo-deny'], java: ['dependency-check'], 'containers-iac': ['checkov', 'hadolint', 'docker'],
    dotnet: ['dotnet'], mobile: ['jadx', 'apktool'],
  };
  const has = (t) => spawnSync(process.platform === 'win32' ? 'where' : 'which', [t], { encoding: 'utf8' }).status === 0;
  for (const tname of core) has(tname) ? ok(`tool: ${tname}`) : warn(`tool: ${tname} not found (its checks become coverage gaps)`);
  for (const [stack, list] of Object.entries(byStack)) {
    const missing = list.filter((t) => !has(t));
    missing.length ? console.log(`  · ${stack}: missing ${missing.join(', ')} (only needed if you assess ${stack} code)`) : ok(`${stack} tools: ${list.join(', ')}`);
  }
  const rt = ['docker', 'podman', 'nerdctl'].find((t) => has(t) && spawnSync(t, ['info'], { stdio: 'ignore', timeout: 20000 }).status === 0);
  rt ? ok(`container runtime: ${rt} (the optional toolbox image can replace the scanners above: python scripts/toolbox.py doctor)`)
     : console.log('  · no working Docker/Podman: fine, the toolbox is optional (--sandbox none uses the tools above)');
  for (const [k, ag] of Object.entries(AGENTS)) {
    if (ag.user && fs.existsSync(path.join(ag.user, NAME, 'SKILL.md'))) ok(`installed for ${ag.name}: ${path.join(ag.user, NAME)}`);
  }
}

function where() {
  for (const [k, ag] of Object.entries(AGENTS)) console.log(`${k.padEnd(9)} user: ${ag.user || '—'}   project: ${ag.project}`);
}

function help() {
  console.log(`vapt-squad ${PKG.version}: independent multi-agent VAPT skill

Usage:
  npx github:asembereng/vapt-squad install [options]   install the skill
  npx github:asembereng/vapt-squad uninstall [options] remove it
  npx github:asembereng/vapt-squad doctor              check Python, packages and scanners
  npx github:asembereng/vapt-squad where               show skill folders per agent

Options:
  -a, --agent <list>   claude, codex, gemini, opencode, cursor, copilot, agents, all
                       (default: agents detected on this machine + ~/.agents/skills)
  -p, --project        install into the current repository instead of your home folder
      --dir <path>     repository folder for --project (default: current folder)
      --hooks          also install the Claude Code guardrail hooks
  -v, --version        print the version

Also works with the Agent Skills CLI:  npx skills add asembereng/vapt-squad`);
}

const a = parse(process.argv.slice(2));
({ install, uninstall, doctor, where, help, version: () => console.log(PKG.version) }[a.cmd] || help)(a);
