// Drives scripts/dns-ui-test.html in headless Edge through the DevTools protocol.
// Usage: node scripts/dns-ui-headless.mjs [--shots <dir>] [--light] [--pose NAME] [--quick]
//   --shots DIR  save screenshots of every tab and dialog into DIR
//   --light      light theme (the tab takes it from the parent window)
//   --pose NAME  screenshot only the named pose (overview, servers, compare, ...)
//   --quick      run the click-through scenario only
// Needs Edge, Node 22+ (global WebSocket, fetch) and nothing else. The browser
// runs with its own profile directory, so an open Edge window is not touched.
import { spawn } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { fileURLToPath, pathToFileURL } from 'node:url';

const EDGE = ['C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe', 'C:/Program Files/Microsoft/Edge/Application/msedge.exe']
  .find(file => existsSync(file));
if (!EDGE) throw new Error('Edge not found');
const args = process.argv.slice(2);
const option = (name, fallback) => {
  const index = args.indexOf(name);
  if (index < 0) return fallback;
  const value = args[index + 1];
  // --shots/--pose без значения раньше давали undefined и молча ломали прогон
  if (value === undefined || value.startsWith('--')) throw new Error(`опция ${name} требует значение`);
  return value;
};
const shots = option('--shots', '');
const light = args.includes('--light');
const only = option('--pose', '');
// --quick: только сценарный прогон (клики), без скриншотов
const quick = args.includes('--quick');
const page = pathToFileURL(path.join(path.dirname(fileURLToPath(import.meta.url)), 'dns-ui-test.html')).href;

const profile = path.join(tmpdir(), 'sentor-dns-ui-edge-' + process.pid);
mkdirSync(profile, { recursive: true });
const edge = spawn(EDGE, ['--headless=new', '--disable-gpu', '--no-first-run', '--no-default-browser-check', '--hide-scrollbars',
  '--remote-debugging-port=0', '--user-data-dir=' + profile, '--allow-file-access-from-files', '--window-size=1400,900', 'about:blank'], { stdio: 'ignore' });
let finished = false;
const cleanup = () => {
  if (finished) return;
  finished = true;
  try { edge.kill(); } catch {}
  try { rmSync(profile, { recursive: true, force: true }); } catch {}
};
process.on('exit', cleanup);

let port = 0;
for (let i = 0; i < 100 && !port; i++) {
  await sleep(100);
  const file = path.join(profile, 'DevToolsActivePort');
  if (existsSync(file)) port = Number(readFileSync(file, 'utf8').split('\n')[0]) || 0;
}
if (!port) throw new Error('Edge did not open the debugging port');
const targets = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json();
const socket = new WebSocket(targets.find(target => target.type === 'page').webSocketDebuggerUrl);
await new Promise((resolve, reject) => { socket.onopen = resolve; socket.onerror = reject; });
let seq = 0;
const pending = new Map(), problems = [];
socket.onmessage = ({ data }) => {
  const message = JSON.parse(data);
  if (message.id && pending.has(message.id)) { pending.get(message.id)(message); pending.delete(message.id); }
  if (message.method === 'Runtime.exceptionThrown') problems.push(message.params.exceptionDetails.exception?.description || message.params.exceptionDetails.text);
  if (message.method === 'Log.entryAdded' && message.params.entry.level === 'error') problems.push(message.params.entry.text);
};
// A command that the renderer never answers (a stuck page) must not hang the run
const send = (method, params = {}) => new Promise(resolve => {
  const id = ++seq;
  pending.set(id, resolve);
  socket.send(JSON.stringify({ id, method, params }));
  setTimeout(() => { if (pending.has(id)) { pending.delete(id); resolve({ timeout: true }); } }, 15000);
});
const evaluate = async expression => {
  const reply = await send('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true });
  return reply.result?.result?.value;
};
await send('Page.enable');
await send('Runtime.enable');
await send('Log.enable');
const open = async query => {
  await send('Page.navigate', { url: page + query });
  for (let i = 0; i < 200; i++) {
    if (await evaluate("document.getElementById('screen')?.contentDocument?.readyState === 'complete' && !!document.getElementById('screen').contentDocument.querySelector('#status, .empty-screen')")) break;
    await sleep(100);
  }
};

let failed = 0;
if (!only) {
  await open('?run=1' + (light ? '&theme=light' : ''));
  let title = '';
  for (let i = 0; i < 300 && !/^(PASS|FAIL)/.test(title); i++) { title = await evaluate('document.title'); await sleep(100); }
  const report = await evaluate("document.getElementById('report').textContent");
  console.log(report);
  failed = (report.match(/^FAIL /gm) || []).length;
  console.log(`\n${failed ? 'FAILED' : 'OK'}: ${report.split('\n').filter(line => line.startsWith('PASS')).length} passed, ${failed} failed`);
  if (problems.length) console.log('\nConsole problems:\n' + [...new Set(problems)].map(text => '  ' + text).join('\n'));
}

if (shots && !quick) {
  mkdirSync(shots, { recursive: true });
  const poses = light ? [['overview-light', 'tab=0'], ['filters-light', 'tab=2'], ['journal-light', 'tab=3']] : [
    ['overview', 'tab=0'], ['overview-off', 'tab=0&shot=off'], ['servers', 'tab=1'], ['server-dialog', 'tab=1&shot=server'],
    ['compare', 'tab=1&shot=compare'], ['filters', 'tab=2'], ['rules', 'tab=2&shot=rules'], ['journal', 'tab=3'],
    ['record', 'tab=3&shot=record'], ['journal-off', 'tab=3&shot=journalOff'], ['profiles', 'shot=profiles'], ['new-profile', 'shot=newProfile']
  ];
  for (const [name, query] of poses.filter(([name]) => !only || name === only)) {
    await open('?' + query + (light ? '&theme=light' : ''));
    await sleep(1200);
    const image = await send('Page.captureScreenshot', { format: 'png' });
    if (image.timeout) { console.error('pose ' + name + ': the page did not answer'); failed++; continue; }
    writeFileSync(path.join(shots, name + '.png'), Buffer.from(image.result.data, 'base64'));
  }
  console.log('screenshots: ' + shots);
}
cleanup();
process.exit(failed || problems.length ? 1 : 0);
