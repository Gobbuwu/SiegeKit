// Records test account A on the write-replay gate's Next.js workspace
// pages (issues #95 and #96) in Chromium: A creates a workspace, renames
// it, archives it, sets its topic, adds B as a member, adds a note, sets a
// webhook, uses the files page (reached only by a link), reads the notes,
// sends feedback on the public page and opens
// the list, whose link to /latest the browser prefetches. Every write is
// a Server Action posted to the page's URL. It also logs B and C in and
// writes their cookies as session files. Each step must work, or the gate
// fails here rather than in the answer.
//
// Usage: node record-workspaces.js BASE A-EMAIL B-EMAIL C-EMAIL PASSWORD OUT.har B-SESSION C-SESSION
const { chromium } = require('playwright');
const fs = require('fs');

const [base, emailA, emailB, emailC, password, out, sessionB, sessionC] = process.argv.slice(2);

(async () => {
  const browser = await chromium.launch();
  const login = async (ctx, email) => {
    const p = await ctx.newPage();
    await p.goto(base + '/login');
    await p.fill('#email', email);
    await p.fill('#password', password);
    await Promise.all([p.waitForURL(base + '/'), p.click('button')]);
    return p;
  };
  const fail = async (what, e) => {
    console.error('recording failed at "' + what + '": ' + e.message.split('\n')[0]);
    await browser.close();
    process.exit(1);
  };
  for (const [email, file] of [[emailB, sessionB], [emailC, sessionC]]) {
    try {
      const c = await browser.newContext();
      await login(c, email);
      fs.writeFileSync(file, 'Cookie: ' + (await c.cookies()).map((k) => k.name + '=' + k.value).join('; ') + '\n', { mode: 0o600 });
      await c.close();
    } catch (e) { await fail('log in ' + email, e); }
  }
  const ctx = await browser.newContext({ recordHar: { path: out, content: 'embed' } });
  // Chromium sometimes drops a response body before Playwright reads it for
  // the HAR (Network.getResponseBody: "No resource with given identifier
  // found"), at random and more often on CI runners, also for a response
  // the route below fulfilled. SiegeKit compares a Server Action's answer
  // with the recorded one, so the gate fetches each action's answer itself,
  // hands it to the page whole, and writes any body the HAR lost back into
  // it after the recording.
  const bodies = [];
  // Each Server Action's form, so the gate names a finding by its form, not
  // by the action's ID, which a clean build changes.
  const forms = {};
  let form = '';
  await ctx.route((u) => u.origin === base, async (route) => {
    const req = route.request();
    if (!req.headers()['next-action']) return route.fallback();
    const response = await route.fetch();
    const body = await response.body();
    bodies.push({ url: req.url(), post: req.postData() || '', text: body.toString() });
    const a = req.headers()['next-action'];
    forms[a] = forms[a] && forms[a] !== form ? forms[a] + '+' + form : form;
    return route.fulfill({ response, body });
  });
  let p, id;
  const submit = async (id, values, wait) => {
    form = id;
    for (const [k, v] of Object.entries(values)) await p.fill(`#${id} input[name="${k}"]`, v);
    await p.click(`#${id} button`);
    await wait();
    await p.waitForTimeout(700);
  };
  const notice = (n) => () => p.waitForURL((u) => u.searchParams.get('notice') === n);
  const status = (form, text) => () => p.locator(`#${form} [role=status]`, { hasText: text }).waitFor();
  const steps = [
    ['log in', async () => { p = await login(ctx, emailA); }],
    ['create a workspace', async () => {
      await p.goto(base + '/ws');
      await submit('create', { name: 'Gate workspace alpha' }, notice('created'));
      id = new URL(p.url()).pathname.split('/')[2];
      if (!/^[0-9a-f-]{36}$/.test(id)) throw new Error('workspace page at ' + p.url());
    }],
    ['rename it', async () => { await p.goto(base + '/ws/' + id); await p.waitForTimeout(700); await submit('rename', { name: 'Gate workspace bravo' }, notice('renamed')); }],
    ['archive it', async () => { await submit('archive', {}, status('archive', 'archived')); }],
    ['set its topic', async () => { await submit('topic', { topic: 'quarterly plans' }, status('topic', 'saved')); }],
    ['add B', async () => { await submit('member', { email: emailB }, notice('member-added')); }],
    ['add a note', async () => { await submit('note', { note: 'private note' }, notice('note-added')); }],
    ['set the webhook', async () => { await submit('webhook', { url: 'http://127.0.0.1:9/hook' }, notice('webhook-saved')); }],
    // The pattern pages (ADR 0074): /z/ID's Server Actions answer in the
    // ways Next.js can (redirect, return value, state, nothing), and /y/ID's
    // compare pages: y1 and y3 are flawed (any account counts), y2 and y5
    // owner-only, and y4 and y5's counts are only in a client component's
    // props (shown after a click), so only in the page's streamed rows.
    ['use the pattern page', async () => {
      await p.goto(base + '/z/' + id); await p.waitForTimeout(700);
      for (const k of ['1', '2', '5']) await submit('z' + k, { ['a' + k]: 'x' }, notice('z' + k));
      for (const [k, f] of [['3', 'a3'], ['4', 'a4'], ['6', 'pref'], ['7', 'hidden'], ['8', 'a8'], ['9', 'a9'], ['10', 't10']]) await submit('z' + k, { [f]: 'x' }, status('z' + k, 'z' + k));
    }], ['use the page-comparison page', async () => {
      await p.goto(base + '/y/' + id); await p.waitForTimeout(700);
      await submit('y1', { b1: 'x' }, status('y1', 'y1'));
      for (const k of ['2', '3', '4', '5']) await submit('y' + k, { ['b' + k]: 'x' }, () => p.waitForLoadState('networkidle'));
      await p.reload(); await p.waitForTimeout(700);
      const t = await p.locator('ul').innerText();
      if (!/y2: 1/.test(t) || !/y3: 1/.test(t)) throw new Error('page shows ' + t);
      if (await p.locator('#details').count()) throw new Error('details shown before the click');
      await p.click('text=details'); const d = await p.locator('#details').innerText();
      if (d !== 'y4: 1, y5: 1') throw new Error('details show ' + d);
    }],
    // The files page (issue #119), reached only by the workspace page's
    // link, as Porchlet's project page: the recording has a Next.js
    // navigation request of it, never a page load. A adds two files, pins
    // one and deletes the other, which nothing can make again later.
    ['use the files page', async () => {
      await p.goto(base + '/ws/' + id); await p.waitForTimeout(700);
      await Promise.all([p.waitForURL(base + '/f/' + id), p.click('a[href="/f/' + id + '"]')]);
      await p.waitForTimeout(700);
      await submit('fadd', { fname: 'keep' }, notice('file-added'));
      await submit('fadd', { fname: 'scratch' }, () => p.locator('li[aria-label="scratch"]').waitFor());
      await submit('pin-keep', {}, status('pin-keep', 'pinned'));
      await submit('del-scratch', {}, notice('file-deleted'));
      if (await p.locator('li[aria-label="scratch"]').count()) throw new Error('scratch not deleted');
    }],
    ['read the notes', async () => { await p.goto(base + '/ws/' + id + '/notes'); await p.waitForTimeout(700); }],
    ['send feedback', async () => { await p.goto(base + '/p/' + id); await p.waitForTimeout(700); await submit('feedback', {}, notice('thanks')); }],
    ['open the list', async () => {
      await p.goto(base + '/ws');
      await p.waitForTimeout(2000); // the browser prefetches /latest and the workspace's page
      await Promise.all([p.waitForURL(base + '/latest'), p.click('a[href="/latest"]')]);
      await p.waitForTimeout(700);
    }],
  ];
  for (const [what, fn] of steps) {
    try { await fn(); } catch (e) { await fail(what, e); }
  }
  await ctx.close();
  await browser.close();
  const har = JSON.parse(fs.readFileSync(out, 'utf8'));
  let restored = 0;
  const actions = har.log.entries.filter((e) => e.request.headers.some((h) => h.name.toLowerCase() === 'next-action'));
  if (actions.length !== bodies.length) throw new Error(`HAR has ${actions.length} Server Actions, the route saw ${bodies.length}`);
  for (const e of actions) {
    const i = bodies.findIndex((b) => b.url === e.request.url && b.post === (e.request.postData?.text || ''));
    if (i < 0) throw new Error('the route did not see the HAR\'s Server Action to ' + e.request.url);
    const [b] = bodies.splice(i, 1);
    if (!e.response.content.text) { e.response.content.text = b.text; e.response.content.size = Buffer.byteLength(b.text); restored++; }
  }
  // The files page must be in the recording only as Next.js requests.
  const loads = har.log.entries.filter((e) => e.request.method === 'GET' && new URL(e.request.url).pathname.startsWith('/f/') &&
    !e.request.headers.some((h) => h.name.toLowerCase() === 'rsc'))
  if (loads.length) throw new Error('the files page was loaded as a page ' + loads.length + ' time(s)')
  fs.writeFileSync(out, JSON.stringify(har));
  fs.writeFileSync(out + '.forms.json', JSON.stringify(forms));
  console.log('recorded workspace ' + id + ' (' + restored + ' Server Action answer bodies the HAR lost were restored)');
})();
