'use strict';
// Offline static parser and hygiene auditor for renv.lock, .Renviron, .Rprofile, _shiny.yml and rsconnect.json.

const SECRET_KEY_RE = /(secret|token|password|passwd|api[_-]?key|private[_-]?key|pat|access[_-]?key|auth|bearer|client[_-]?secret)/i;
const PLACEHOLDER_RE = /^(\$\{[^}]+\}|<[^>]+>|YOUR_|CHANGEME|EXAMPLE|DUMMY|TEST|""|''|)$/i;
const HTTP_URL_RE = /\bhttp:\/\/(?!localhost\b|127\.0\.0\.1\b)[^\s"'`)]+/i;
const ABS_USER_PATH_RE = /^(\/Users\/|\/home\/|[A-Za-z]:\\Users\\)/;
const OLD_R_RE = /^([0-2]\.|3\.[0-5]\.)/;

function findLine(lines, token) {
  if (!token) return 1;
  const needle = String(token);
  for (let i = 0; i < lines.length; i += 1) {
    if (lines[i].includes(needle)) return i + 1;
  }
  return 1;
}

function detectFormat(fileName, text) {
  const base = String(fileName || '').toLowerCase();
  if (base === 'renv.lock' || base.endsWith('.lock')) return 'renv.lock';
  if (base === '.renviron' || base.endsWith('.renviron')) return '.Renviron';
  if (base === '.rprofile' || base.endsWith('.rprofile')) return '.Rprofile';
  if (base.endsWith('.yml') || base.endsWith('.yaml')) return 'Shiny YAML';
  if (base.endsWith('.json')) return 'rsconnect JSON';
  if (text.trim().startsWith('{')) return 'renv.lock';
  return '.Renviron';
}

function parseRenvLock(text, lines) {
  let data;
  try {
    data = JSON.parse(text);
  } catch (e) {
    throw new Error(`Invalid JSON in renv.lock: ${e.message}`);
  }
  if (!data || typeof data !== 'object' || Array.isArray(data)) {
    throw new Error('renv.lock root must be a JSON object.');
  }

  const rInfo = data.R || {};
  const rVer = String(rInfo.Version || 'unknown');
  const reposRaw = Array.isArray(rInfo.Repositories) ? rInfo.Repositories : [];
  const pkgsObj = (data.Packages && typeof data.Packages === 'object') ? data.Packages : {};

  const meta = {
    format: 'renv.lock',
    rVersion: rVer,
    repoCount: reposRaw.length,
  };
  const packages = [];
  const repos = [];
  const envEntries = [];
  const findings = [];
  const rows = [];

  const pushFinding = (severity, category, rule, target, message, line) => {
    findings.push({ severity, category, rule, target, message, line: line || 1 });
  };

  if (OLD_R_RE.test(rVer)) {
    pushFinding('warning', 'Runtime', 'renv-old-r-version', 'R.Version', `Locked R version ${rVer} is older than R 3.6 and may lack security updates.`, findLine(lines, '"Version"'));
  }

  for (const repo of reposRaw) {
    const name = String((repo && repo.Name) || 'repo');
    const url = String((repo && repo.URL) || '');
    const ln = findLine(lines, url || name);
    const insecure = HTTP_URL_RE.test(url);
    if (insecure) {
      pushFinding('error', 'Supply Chain', 'renv-http-repo', name, `Repository "${name}" uses plaintext HTTP (${url}) instead of HTTPS.`, ln);
    }
    repos.push({ name, url, tls: insecure ? 'http' : 'https', line: ln });
    const f = findings.filter((x) => x.target === name);
    rows.push({
      index: rows.length,
      line: ln,
      name,
      scope: 'repository',
      kind: 'repo',
      value: url,
      security: insecure ? 'plaintext-http' : 'https',
      badge: 'repo',
      risk: f.length ? `${f.length} error(s)` : 'clean',
      errorCount: f.filter((x) => x.severity === 'error').length,
      warningCount: f.filter((x) => x.severity === 'warning').length,
      raw: JSON.stringify(repo, null, 2),
      findings: f,
      attrs: [
        { key: 'Repository', value: name },
        { key: 'URL', value: url },
        { key: 'TLS', value: insecure ? 'HTTP (insecure)' : 'HTTPS' },
      ],
    });
  }

  for (const [pkgName, info] of Object.entries(pkgsObj)) {
    const p = info || {};
    const version = String(p.Version || 'unknown');
    const source = String(p.Source || p.Repository || 'unknown');
    const hash = String(p.Hash || '');
    const remoteSha = String(p.RemoteSha || '');
    const remoteRef = String(p.RemoteRef || '');
    const ln = findLine(lines, `"${pkgName}"`);

    if (!hash) {
      pushFinding('warning', 'Integrity', 'renv-missing-hash', pkgName, `Package "${pkgName}" (${version}) has no integrity Hash recorded in renv.lock.`, ln);
    }
    if (/github|gitlab|bitbucket|git|url/i.test(source) && !remoteSha) {
      pushFinding('error', 'Supply Chain', 'renv-unpinned-remote', pkgName, `Remote package "${pkgName}" from ${source} (${remoteRef || 'HEAD'}) is missing a pinned RemoteSha commit.`, ln);
    }
    if (p.RemoteUrl && HTTP_URL_RE.test(String(p.RemoteUrl))) {
      pushFinding('error', 'Supply Chain', 'renv-http-repo', pkgName, `Package "${pkgName}" references plaintext HTTP RemoteUrl (${p.RemoteUrl}).`, ln);
    }

    packages.push({
      name: pkgName,
      version,
      source,
      hash: hash ? hash.slice(0, 12) : 'missing',
      line: ln,
    });
    const f = findings.filter((x) => x.target === pkgName);
    const errC = f.filter((x) => x.severity === 'error').length;
    const warnC = f.filter((x) => x.severity === 'warning').length;
    rows.push({
      index: rows.length,
      line: ln,
      name: pkgName,
      scope: source,
      kind: 'package',
      value: version,
      security: hash ? 'hashed' : 'no-hash',
      badge: 'pkg',
      risk: errC ? `${errC} error(s)` : (warnC ? `${warnC} warning(s)` : 'clean'),
      errorCount: errC,
      warningCount: warnC,
      raw: JSON.stringify(p, null, 2),
      findings: f,
      attrs: [
        { key: 'Package', value: pkgName },
        { key: 'Version', value: version },
        { key: 'Source', value: source },
        { key: 'Hash', value: hash || '(missing)' },
        { key: 'RemoteSha', value: remoteSha || '(none)' },
      ],
    });
  }

  return { meta, packages, repos, envEntries, findings, rows };
}

function parseRenviron(text, lines) {
  const meta = { format: '.Renviron', rVersion: 'n/a', repoCount: 0 };
  const packages = [];
  const repos = [];
  const envEntries = [];
  const findings = [];
  const rows = [];
  const pushFinding = (severity, category, rule, target, message, line) => {
    findings.push({ severity, category, rule, target, message, line: line || 1 });
  };

  for (let i = 0; i < lines.length; i += 1) {
    const raw = lines[i].trim();
    if (!raw || raw.startsWith('#')) continue;
    const eq = raw.indexOf('=');
    if (eq <= 0) continue;
    const key = raw.slice(0, eq).trim();
    const val = raw.slice(eq + 1).trim().replace(/^["']|["']$/g, '');
    const ln = i + 1;

    const isSecret = SECRET_KEY_RE.test(key) && val.length >= 6 && !PLACEHOLDER_RE.test(val);
    if (isSecret) {
      pushFinding('error', 'Secrets', 'renv-hardcoded-secret', key, `Environment variable ${key} contains a hardcoded credential or token in .Renviron.`, ln);
    }
    if (HTTP_URL_RE.test(val)) {
      pushFinding('warning', 'Transport', 'renv-http-repo', key, `${key} points to a plaintext HTTP URL (${val}).`, ln);
    }
    if (ABS_USER_PATH_RE.test(val)) {
      pushFinding('warning', 'Portability', 'renv-hardcoded-path', key, `${key} contains a machine-specific user path (${val}).`, ln);
    }

    const displayVal = isSecret ? `${val.slice(0, 3)}***` : val;
    envEntries.push({ key, value: displayVal, scope: '.Renviron', line: ln });
    const f = findings.filter((x) => x.target === key);
    const errC = f.filter((x) => x.severity === 'error').length;
    const warnC = f.filter((x) => x.severity === 'warning').length;
    rows.push({
      index: rows.length,
      line: ln,
      name: key,
      scope: '.Renviron',
      kind: 'env',
      value: displayVal,
      security: isSecret ? 'secret-exposed' : 'env',
      badge: 'env',
      risk: errC ? `${errC} error(s)` : (warnC ? `${warnC} warning(s)` : 'clean'),
      errorCount: errC,
      warningCount: warnC,
      raw: `${key}=${displayVal}`,
      findings: f,
      attrs: [
        { key: 'Variable', value: key },
        { key: 'Value', value: displayVal },
        { key: 'Line', value: String(ln) },
      ],
    });
  }

  return { meta, packages, repos, envEntries, findings, rows };
}

function parseRprofile(text, lines) {
  const meta = { format: '.Rprofile', rVersion: 'n/a', repoCount: 0 };
  const packages = [];
  const repos = [];
  const envEntries = [];
  const findings = [];
  const rows = [];
  const pushFinding = (severity, category, rule, target, message, line) => {
    findings.push({ severity, category, rule, target, message, line: line || 1 });
  };

  for (let i = 0; i < lines.length; i += 1) {
    const raw = lines[i].replace(/#.*$/, '').trim();
    if (!raw) continue;
    const ln = i + 1;

    const srcM = raw.match(/\bsource\s*\(\s*["'](https?:\/\/[^"']+)["']/i);
    if (srcM) {
      const url = srcM[1];
      pushFinding('error', 'Supply Chain', 'rprofile-remote-source', `source:${ln}`, `.Rprofile executes remote code via source("${url}").`, ln);
      envEntries.push({ key: 'source()', value: url, scope: '.Rprofile', line: ln });
      const f = findings.filter((x) => x.target === `source:${ln}`);
      rows.push({
        index: rows.length, line: ln, name: 'source()', scope: '.Rprofile', kind: 'env',
        value: url, security: 'remote-exec', badge: 'rprofile', risk: '1 error(s)',
        errorCount: 1, warningCount: 0, raw, findings: f,
        attrs: [{ key: 'Call', value: 'source()' }, { key: 'URL', value: url }, { key: 'Line', value: String(ln) }],
      });
      continue;
    }

    const httpM = raw.match(HTTP_URL_RE);
    if (httpM) {
      const url = httpM[0];
      pushFinding('error', 'Supply Chain', 'renv-http-repo', `repo:${ln}`, `Plaintext HTTP URL (${url}) configured in .Rprofile.`, ln);
      repos.push({ name: `line:${ln}`, url, tls: 'http', line: ln });
      meta.repoCount += 1;
      const f = findings.filter((x) => x.target === `repo:${ln}`);
      rows.push({
        index: rows.length, line: ln, name: `repo:${ln}`, scope: '.Rprofile', kind: 'repo',
        value: url, security: 'plaintext-http', badge: 'repo', risk: '1 error(s)',
        errorCount: 1, warningCount: 0, raw, findings: f,
        attrs: [{ key: 'URL', value: url }, { key: 'Line', value: String(ln) }],
      });
      continue;
    }

    if (/options\s*\([^)]*\bwarn\s*=\s*-1\b/.test(raw)) {
      pushFinding('warning', 'Hygiene', 'rprofile-suppressed-warnings', `options:${ln}`, 'options(warn = -1) globally suppresses all R runtime warnings.', ln);
      envEntries.push({ key: 'options(warn)', value: '-1', scope: '.Rprofile', line: ln });
      const f = findings.filter((x) => x.target === `options:${ln}`);
      rows.push({
        index: rows.length, line: ln, name: 'options(warn = -1)', scope: '.Rprofile', kind: 'env',
        value: '-1', security: 'suppressed', badge: 'option', risk: '1 warning(s)',
        errorCount: 0, warningCount: 1, raw, findings: f,
        attrs: [{ key: 'Option', value: 'warn' }, { key: 'Value', value: '-1' }, { key: 'Line', value: String(ln) }],
      });
    }
  }

  return { meta, packages, repos, envEntries, findings, rows };
}

function parseShinyConfig(text, lines, format) {
  const meta = { format, rVersion: 'n/a', repoCount: 0 };
  const packages = [];
  const repos = [];
  const envEntries = [];
  const findings = [];
  const rows = [];
  const pushFinding = (severity, category, rule, target, message, line) => {
    findings.push({ severity, category, rule, target, message, line: line || 1 });
  };

  for (let i = 0; i < lines.length; i += 1) {
    const raw = lines[i].replace(/#.*$/, '').trim();
    if (!raw) continue;
    const kv = raw.match(/^"?([A-Za-z0-9_.-]+)"?\s*:\s*(.+?)\s*,?$/);
    if (!kv) continue;
    const key = kv[1].trim();
    const val = kv[2].trim().replace(/^["']|["']$/g, '');
    const ln = i + 1;

    const isSecret = SECRET_KEY_RE.test(key) && val.length >= 6 && !PLACEHOLDER_RE.test(val);
    if (isSecret) {
      pushFinding('error', 'Secrets', 'renv-hardcoded-secret', key, `Hardcoded secret or token in ${format} key "${key}".`, ln);
    }
    if (/debug|devmode|reactlog/i.test(key) && /^(true|1|yes)$/i.test(val)) {
      pushFinding('warning', 'Shiny Security', 'shiny-debug-enabled', key, `Debug/dev flag "${key}: ${val}" should be disabled in production Shiny deployments.`, ln);
    }
    if (/cors|origin/i.test(key) && val === '*') {
      pushFinding('error', 'Shiny Security', 'shiny-wildcard-cors', key, `Wildcard CORS origin "*" configured on "${key}".`, ln);
    }
    if (HTTP_URL_RE.test(val)) {
      pushFinding('warning', 'Transport', 'renv-http-repo', key, `Plaintext HTTP endpoint configured on "${key}" (${val}).`, ln);
    }

    const displayVal = isSecret ? `${val.slice(0, 3)}***` : val;
    envEntries.push({ key, value: displayVal, scope: format, line: ln });
    const f = findings.filter((x) => x.target === key);
    const errC = f.filter((x) => x.severity === 'error').length;
    const warnC = f.filter((x) => x.severity === 'warning').length;
    rows.push({
      index: rows.length, line: ln, name: key, scope: format, kind: 'shiny',
      value: displayVal, security: errC ? 'risk' : (warnC ? 'warning' : 'ok'), badge: 'shiny',
      risk: errC ? `${errC} error(s)` : (warnC ? `${warnC} warning(s)` : 'clean'),
      errorCount: errC, warningCount: warnC, raw: `${key}: ${displayVal}`, findings: f,
      attrs: [{ key: 'Setting', value: key }, { key: 'Value', value: displayVal }, { key: 'Line', value: String(ln) }],
    });
  }

  return { meta, packages, repos, envEntries, findings, rows };
}

function parseRRenvShinyConfig(input, fileName = 'renv.lock') {
  const text = Buffer.isBuffer(input) ? input.toString('utf8') : String(input || '');
  const lines = text.split(/\r?\n/);
  const format = detectFormat(fileName, text);

  let core;
  if (format === 'renv.lock') core = parseRenvLock(text, lines);
  else if (format === '.Renviron') core = parseRenviron(text, lines);
  else if (format === '.Rprofile') core = parseRprofile(text, lines);
  else core = parseShinyConfig(text, lines, format);

  const hygieneItems = core.findings.map((f) => ({
    target: f.target,
    check: f.rule,
    status: f.severity,
    detail: f.message,
  }));

  const findingErrors = core.findings.filter((f) => f.severity === 'error').length;
  const findingWarnings = core.findings.filter((f) => f.severity === 'warning').length;

  return {
    meta: core.meta,
    totalLines: lines.length,
    packages: core.packages,
    repos: core.repos,
    envEntries: core.envEntries,
    hygieneItems,
    findings: core.findings,
    rows: core.rows,
    stats: {
      rowCount: core.rows.length,
      packageCount: core.packages.length,
      repoCount: core.repos.length,
      envCount: core.envEntries.length,
      hygieneCount: hygieneItems.length,
      findingErrors,
      findingWarnings,
    },
  };
}

function buildAuditMarkdown(entries) {
  const out = ['# R, renv & Shiny Config Hygiene Audit', ''];
  for (const e of entries) {
    const p = e.parsed;
    out.push(`## ${e.fileName}`);
    out.push('');
    out.push(`- Format: ${p.meta.format}`);
    out.push(`- R Version: ${p.meta.rVersion}`);
    out.push(`- Packages: ${p.stats.packageCount} | Repositories: ${p.stats.repoCount} | Env/Settings: ${p.stats.envCount}`);
    out.push(`- Findings: ${p.stats.findingErrors} error(s), ${p.stats.findingWarnings} warning(s)`);
    out.push('');
    if (p.findings.length) {
      out.push('| Severity | Rule | Target | Message |');
      out.push('| --- | --- | --- | --- |');
      for (const f of p.findings) {
        out.push(`| ${f.severity.toUpperCase()} | \`${f.rule}\` | \`${f.target}\` | ${f.message.replace(/\|/g, '\\|')} |`);
      }
      out.push('');
    } else {
      out.push('No supply-chain or hygiene findings.');
      out.push('');
    }
  }
  return out.join('\n');
}

function buildDiffMarkdown(leftName, left, rightName, right) {
  const out = [`# R & renv Config Diff: ${leftName} vs ${rightName}`, ''];
  out.push('| Metric | Left | Right |');
  out.push('| --- | --- | --- |');
  out.push(`| Format | ${left.meta.format} | ${right.meta.format} |`);
  out.push(`| R Version | ${left.meta.rVersion} | ${right.meta.rVersion} |`);
  out.push(`| Packages | ${left.stats.packageCount} | ${right.stats.packageCount} |`);
  out.push(`| Repositories | ${left.stats.repoCount} | ${right.stats.repoCount} |`);
  out.push(`| Errors / Warnings | ${left.stats.findingErrors} / ${left.stats.findingWarnings} | ${right.stats.findingErrors} / ${right.stats.findingWarnings} |`);
  out.push('');

  const leftMap = new Map(left.rows.map((r) => [`${r.kind}:${r.name}`, r.value]));
  const rightMap = new Map(right.rows.map((r) => [`${r.kind}:${r.name}`, r.value]));
  const keys = Array.from(new Set([...leftMap.keys(), ...rightMap.keys()])).sort();
  out.push('## Entry Changes');
  out.push('');
  out.push('| Item | Left | Right |');
  out.push('| --- | --- | --- |');
  let diffs = 0;
  for (const k of keys) {
    const lv = leftMap.has(k) ? leftMap.get(k) : '(absent)';
    const rv = rightMap.has(k) ? rightMap.get(k) : '(absent)';
    if (lv !== rv) {
      diffs += 1;
      out.push(`| \`${k}\` | \`${lv}\` | \`${rv}\` |`);
    }
  }
  if (!diffs) out.push('| (none) | identical | identical |');
  out.push('');
  return out.join('\n');
}

function buildInventoryMarkdown(parsed, fileName) {
  const out = [`# R & renv Config Inventory: ${fileName}`, ''];
  out.push(`Format: ${parsed.meta.format} | R Version: ${parsed.meta.rVersion} | Packages: ${parsed.stats.packageCount}`);
  out.push('');
  out.push('| Item | Scope | Kind | Value | Status | Line |');
  out.push('| --- | --- | --- | --- | --- | --- |');
  for (const r of parsed.rows) {
    out.push(`| \`${r.name}\` | \`${r.scope}\` | \`${r.kind}\` | \`${r.value}\` | ${r.risk} | ${r.line} |`);
  }
  out.push('');
  return out.join('\n');
}

function csvCell(v) {
  const s = String(v == null ? '' : v);
  return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function buildInventoryCsv(parsed) {
  const lines = ['name,scope,kind,value,security,risk,line'];
  for (const r of parsed.rows) {
    lines.push([r.name, r.scope, r.kind, r.value, r.security, r.risk, r.line].map(csvCell).join(','));
  }
  return lines.join('\n') + '\n';
}

module.exports = {
  parseRRenvShinyConfig,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryMarkdown,
  buildInventoryCsv,
};
