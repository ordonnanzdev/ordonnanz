// Run from the workspace root. The output directory must be new.
import fs from 'node:fs';
import path from 'node:path';
import {createRequire} from 'node:module';
import {fileURLToPath} from 'node:url';

const assets = fileURLToPath(new URL('../assets/', import.meta.url));
const require = createRequire(path.resolve('ui/panel/package.json'));
const {chromium} = require('playwright-core');
const [id, out] = process.argv.slice(2);
const lessons = JSON.parse(fs.readFileSync(path.join(assets, 'lessons.json'), 'utf8'));
if (!out || (id !== 'dns' && !Object.hasOwn(lessons, id))) {
  throw Error('Supply dns or an illustrated lesson ID and a new output directory');
}
fs.mkdirSync(out, {mode: 0o700});
const browser = await chromium.launch({
  executablePath: process.env.DEMO_BROWSER || undefined,
  args: ['--disable-background-networking'],
});
try {
  const page = await browser.newPage({
    viewport: {width: 1240, height: 840}, deviceScaleFactor: 1, colorScheme: 'light',
    serviceWorkers: 'block', locale: 'en-US', timezoneId: 'UTC',
  });
  page.setDefaultTimeout(5000);
  const dist = process.env.DEMO_DIST || 'ui/desktop/dist';
  const frames = [];
  let failed = false;
  page.on('pageerror', () => { failed = true; });
  await page.routeWebSocket('**/*', socket => socket.close());
  await page.route('**/*', route => {
    const url = new URL(route.request().url());
    if (id !== 'dns' || url.origin !== 'https://demo.invalid' ||
        !/^\/(assets\/[\w-]+\.[\w]+)?$/.test(url.pathname)) return route.abort();
    return route.fulfill({path: path.join(dist, url.pathname === '/' ? 'index.html' : url.pathname)});
  });
  async function frame(ticks) {
    const name = 'frame-' + frames.length + '.png';
    await page.screenshot({path: path.join(out, name)});
    frames.push({name, ticks});
  }
  if (id === 'dns') await desktop(page, frame);
  else await illustrate(page, frame, lessons[id]);
  if (failed) throw Error('Page error during capture');
  const last = frames.at(-1).name;
  const timeline = frames.map(f => 'file ' + f.name + '\nduration ' + f.ticks / 10 + '\n').join('');
  fs.writeFileSync(path.join(out, 'frames.txt'), timeline + 'file ' + last + '\n');
  fs.copyFileSync(path.join(out, id === 'dns' ? last : frames[0].name), path.join(out, 'poster.png'));
  console.log(id, frames.length, 'frames', frames.reduce((n, f) => n + f.ticks, 0) / 10, 'seconds');
} finally {
  await browser.close();
}

async function illustrate(page, frame, lesson) {
  await page.setContent(fs.readFileSync(path.join(assets, 'cards.html'), 'utf8'));
  for (let active = 0; active < 3; active++) {
    await page.evaluate(({title, steps, active}) => {
      document.querySelector('h1').textContent = title;
      document.querySelector('footer').style.width = (active + 1) * 100 / 3 + '%';
      const main = document.querySelector('main');
      main.replaceChildren();
      if (steps.length !== 3) throw Error('Expected three steps');
      steps.forEach(([line, hint], index) => {
        const row = document.createElement('section');
        row.classList.toggle('on', active === index);
        row.innerHTML = '<i></i><div><code></code><p></p></div>';
        row.querySelector('i').textContent = '0' + (index + 1);
        row.querySelector('code').textContent = line;
        row.querySelector('p').textContent = hint;
        main.append(row);
        if (row.scrollWidth > row.clientWidth || row.scrollHeight > row.clientHeight)
          throw Error('Shorten the lesson text');
      });
      if (document.querySelector('footer').getBoundingClientRect().bottom > 820)
        throw Error('Shorten the title');
    }, {...lesson, active});
    await frame(50);
  }
}

async function desktop(page, frame) {
  const json5 = createRequire(path.resolve('website/package.json'))('json5');
  const source = fs.readFileSync('ui/desktop/src/testFixtures.tsx', 'utf8');
  const settings = json5.parse(source.split('baseSettings: SettingsDocument = ')[1].split(';')[0]);
  settings.shortcuts.show_hints = false;
  settings.testing.url = 'https://check.example/';
  await page.addInitScript(settings => {
    localStorage.setItem('ordonnanz.desktop.onboarding', 'completed');
    localStorage.setItem('ordonnanz.desktop.uiMode', 'advanced');
    const replies = {
      '/v1/status': {state: 'active', profile: 'Demo Harbor', generation: 1, since: null,
        bytes_up: 0, bytes_down: 0, resolver: null, last_exit_reason: null},
      '/v1/settings': {settings, capabilities: []},
      '/v1/dns': {mode: 'system', servers: [{tag: 'demo', address: '192.0.2.53'}],
        final_server: 'demo', cache_entries: 4, generation: 1, udp_dns_available: true,
        encrypted_dns_fallback: false},
      '/v1/dns/query': {name: 'wiki.team.example', qtype: 'A', status: 'ok',
        answers: ['192.0.2.42'], source: 'demo', server: 'demo', cache_entries: 5},
    };
    window.__TAURI_INTERNALS__ = {async invoke(command, args) {
      if (command === 'set_window_behavior') return;
      const request = args?.command;
      if (command !== 'bridge_execute' || request?.command !== 'daemon' ||
          !Object.hasOwn(replies, request.path)) throw Error('Unsupported demo request');
      if (request.path === '/v1/dns/query' &&
          (request.body?.name !== 'wiki.team.example' || request.body?.qtype !== 'A'))
        throw Error('Unexpected demo query');
      return {kind: 'daemon', data: replies[request.path]};
    }};
  }, settings);
  await page.goto('https://demo.invalid/#dns');
  await page.getByText('192.0.2.53', {exact: true}).first().waitFor();
  await page.evaluate(() => {
    const bar = document.createElement('div');
    bar.style = 'position:fixed;bottom:0;left:0;width:100%;height:70px;background:#101d36;color:white;display:flex;align-items:center;gap:22px;padding:0 28px;font:550 23px system-ui;z-index:999999;pointer-events:none;border-top:3px solid #fcc457';
    bar.innerHTML = '<b style="font:800 16px system-ui;letter-spacing:2px;background:#ffcb5a;color:#101d36;padding:6px 14px;border-radius:7px">DEMO</b><span id="lesson"></span>';
    const ring = document.createElement('div');
    ring.id = 'ring';
    ring.style = 'position:fixed;z-index:999998;pointer-events:none;transform:translate(-50%,-50%);border:3px solid #ea6400;box-shadow:0 0 0 2px white,0 0 0 9px #ffb12f40;border-radius:50%;height:30px;width:30px;background:#ffaa2220';
    document.body.append(bar, ring);
  });
  let x = 120, y = 115;
  async function point(locator, text) {
    await locator.waitFor();
    const b = await locator.boundingBox();
    if (!b || b.y < 0 || b.y + b.height > 770) throw Error('Control outside capture area');
    const endX = b.x + b.width / 2, endY = b.y + b.height / 2;
    for (let i = 1; i <= 5; i++) {
      const t = (1 - Math.cos(i * Math.PI / 5)) / 2;
      await page.evaluate(([x, y, text]) => {
        document.querySelector('#lesson').textContent = text;
        Object.assign(document.querySelector('#ring').style, {left: x + 'px', top: y + 'px'});
      }, [x + (endX - x) * t, y + (endY - y) * t, text]);
      await frame(i === 5 ? 21 : 1);
    }
    x = endX;
    y = endY;
  }
  const domain = page.getByRole('textbox', {name: /Domain name/});
  const query = page.getByRole('button', {name: 'Query DNS', exact: true});
  await point(domain, 'Enter the sample domain and keep A for IPv4.');
  await domain.fill('wiki.team.example');
  await point(query, 'Query the active resolver.');
  await query.click();
  await point(page.getByText('192.0.2.42', {exact: true}), 'Read the sample IPv4 answer. Verify the route separately.');
  await page.locator("#ring").evaluate(el => el.hidden = true);
  await frame(30);
}
