import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { isIP } from 'node:net';
import { fileURLToPath } from 'node:url';
const PKG_VERSION = JSON.parse(readFileSync(new URL('./package.json', import.meta.url), 'utf8')).version;
const PROJECT_DIR = fileURLToPath(new URL('.', import.meta.url));
const HOST = (process.env.WRANGLER_SMOKE_HOST || '127.0.0.1').trim();
const PORT = Number(process.env.WRANGLER_SMOKE_PORT || 8797);
// Wrangler's --ip option requires an IP literal, not an arbitrary DNS hostname.
// Zone-scoped IPv6 strings are accepted by Node's isIP(), but are not valid unescaped URL hosts
// and are not portable Wrangler --ip bind targets. Require an unscoped address literal.
const validHost = !HOST.includes('%') && isIP(HOST) !== 0;
const URL_HOST = isIP(HOST) === 6 ? `[${HOST}]` : HOST;
const BASE = `http://${URL_HOST}:${PORT}`;
if (!validHost || !Number.isInteger(PORT) || PORT < 1 || PORT > 65535) {
  console.error(`Invalid smoke-test host or port (host: ${JSON.stringify(HOST)}, port: ${process.env.WRANGLER_SMOKE_PORT || PORT}).`);
  process.exit(1);
}
// Invoke Wrangler's JavaScript CLI through the current Node executable. This avoids a shell
// wrapper on Windows and keeps validated IP/port arguments out of shell command parsing.
const wranglerCLI = join(PROJECT_DIR, 'node_modules', 'wrangler', 'bin', 'wrangler.js');
if (!existsSync(wranglerCLI)) {
  console.error('Wrangler is not installed locally. Run `npm ci` before `npm run test:wrangler`.');
  process.exit(1);
}
// Refuse to run against a server this script did not start. If the port already answers, the
// probes below would test that other process and could pass without Wrangler ever running.
const portInUse = await fetch(`${BASE}/health`, { signal: AbortSignal.timeout(2_000) }).then(() => true, () => false);
if (portInUse) {
  console.error(`Port ${PORT} is already serving HTTP. Stop that process or set WRANGLER_SMOKE_PORT.`);
  process.exit(1);
}
const child = spawn(process.execPath, [
  wranglerCLI,
  'dev',
  '--local',
  '--port',
  String(PORT),
  '--ip',
  HOST
], {
  cwd: PROJECT_DIR,
  stdio: ['ignore', 'pipe', 'pipe'],
  env: { ...process.env },
  detached: process.platform !== 'win32'
});
// Only the most recent output is kept. A chatty or looping Wrangler must not grow this buffer
// without limit, and the tail is what a start-up or probe failure needs to show.
const MAX_LOG_CHARS = 64 * 1024;
let logs = '';
let earlyExit = null;
const appendLog = (chunk) => {
  logs += chunk.toString();
  if (logs.length > MAX_LOG_CHARS) logs = logs.slice(-MAX_LOG_CHARS);
};
child.stdout.on('data', appendLog);
child.stderr.on('data', appendLog);
child.on('error', (err) => { earlyExit = `could not start Wrangler: ${err.message}`; });
child.on('exit', (code, signal) => { earlyExit = `Wrangler exited early (code ${code}, signal ${signal})`; });
async function waitForServer(timeoutMs = 20_000) {
  const deadline = Date.now() + timeoutMs;
  let lastError = null;
  while (Date.now() < deadline) {
    if (earlyExit) throw new Error(`${earlyExit}\n${logs}`);
    try {
      const res = await fetch(`${BASE}/health`, { signal: AbortSignal.timeout(2_000) });
      if (res.ok) return res;
      lastError = new Error(`health returned ${res.status}`);
    } catch (err) {
      lastError = err;
    }
    await new Promise((resolve) => setTimeout(resolve, 250));
  }
  throw new Error(`Wrangler dev server did not become ready: ${lastError?.message || 'unknown error'}\n${logs}`);
}
// Stop the complete Wrangler process group, not merely its leader. The leader may exit while
// workerd remains alive, so POSIX cleanup checks the group itself before escalating to SIGKILL.
function processGroupExists() {
  try {
    process.kill(-child.pid, 0);
    return true;
  } catch (err) {
    return err?.code === 'EPERM';
  }
}
async function waitForProcessGroupExit(timeoutMs) {
  const deadline = Date.now() + timeoutMs;
  while (processGroupExists() && Date.now() < deadline) {
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  return !processGroupExists();
}
function waitForChildExit(timeoutMs) {
  if (child.exitCode !== null || child.signalCode !== null) return Promise.resolve(true);
  return new Promise((resolve) => {
    const timer = setTimeout(() => finish(false), timeoutMs);
    const onExit = () => finish(true);
    function finish(exited) {
      clearTimeout(timer);
      child.off('exit', onExit);
      resolve(exited);
    }
    child.once('exit', onExit);
  });
}
async function stopWrangler() {
  if (!child.pid) return;
  if (process.platform === 'win32') {
    // child.kill() would only stop cmd.exe and leave node/workerd running.
    spawnSync('taskkill', ['/pid', String(child.pid), '/T', '/F'], { stdio: 'ignore' });
    if (!(await waitForChildExit(2_000))) {
      child.kill('SIGKILL');
      if (!(await waitForChildExit(2_000))) throw new Error('Wrangler process did not exit after taskkill.');
    }
    return;
  }
  try {
    process.kill(-child.pid, 'SIGTERM');
  } catch (err) {
    if (err?.code === 'ESRCH') return;
    throw err;
  }
  if (await waitForProcessGroupExit(5_000)) return;
  try {
    process.kill(-child.pid, 'SIGKILL');
  } catch (err) {
    if (err?.code !== 'ESRCH') throw err;
  }
  if (!(await waitForProcessGroupExit(2_000))) {
    throw new Error('Wrangler process group did not exit after SIGKILL.');
  }
}

// Keep the first failure. A cleanup error must not replace the probe failure that explains it.
let outcome = null;
try {
  const health = await (await waitForServer()).json();
  assert.equal(health.version, PKG_VERSION);
  assert.equal(health.maxSimultaneousUpstreams, 3);
  assert.equal(health.upstreamStrategy, 'parallel-race');
  const root = await fetch(`${BASE}/`, { signal: AbortSignal.timeout(5_000) });
  assert.equal(root.status, 200);
  assert.match(root.headers.get('content-type') || '', /^text\/html/i);
  // Served over plain HTTP by wrangler dev: the advertised endpoint must use the same scheme.
  assert.ok((await root.text()).includes(`value="${BASE}/dns-query"`), 'dashboard endpoint must match the served origin');
  const badDNS = await fetch(`${BASE}/dns-query?dns=not_base64!`, {
    headers: { 'CF-Connecting-IP': 'wrangler-smoke' },
    signal: AbortSignal.timeout(5_000)
  });
  assert.equal(badDNS.status, 400);
  const wrongMethod = await fetch(`${BASE}/dns-query`, {
    method: 'PUT',
    headers: { 'CF-Connecting-IP': 'wrangler-smoke-2' },
    signal: AbortSignal.timeout(5_000)
  });
  assert.equal(wrongMethod.status, 405);
  console.log('WRANGLER DEV SMOKE TEST: PASS');
} catch (err) {
  outcome = err;
}
try {
  await stopWrangler();
} catch (stopErr) {
  if (outcome === null) outcome = stopErr;
  else console.error(`Wrangler cleanup also failed: ${stopErr.message}`);
}
if (outcome !== null) throw outcome;