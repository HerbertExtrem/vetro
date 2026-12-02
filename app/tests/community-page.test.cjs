'use strict';
// The App catalog page as the browser runs it: the same inline script the dashboard ships, in a small fake DOM,
// answering with what app/service/community-catalog.js answers. What is checked is what a person on the sofa sees —
// which action a row offers, what the page says when a certificate is missing, and what an install sends.
const assert = require('assert').strict;
const vm = require('vm');
const html = require('../service/dashboard.js')();

// 1. The page is part of the dashboard: one entry in the TV group, one section, one title.
const tvNav = /<nav aria-label="TV">([\s\S]*?)<\/nav>/.exec(html)[1];
assert.deepEqual([...tvNav.matchAll(/data-tab="(\w+)"/g)].map(m => m[1]), ['apps', 'community', 'dashboard', 'tvsettings'], 'the catalog sits next to the apps it installs');
assert.match(html, /<section id="community" hidden>/, 'the section exists');
assert.match(html, /community:\['App catalog'/, 'with a title and a subtitle');
assert.match(html, /if\(name==='community'\)loadCommunity\(\)/, 'and it is read when it is opened, not with every page');
assert.match(html, /id="communityAppsHint" hidden><\/p><div id="roleFilters"/, 'the hint sits inside Apps and processes, where the installed apps are listed');

const nodes = {};
function el(id) {
    if (nodes[id]) return nodes[id];
    const node = {id: id, value: '', hidden: true, textContent: '', innerHTML: '', disabled: false, checked: false,
        options: [], children: [], dataset: {}, style: {}, timer: 0, text: '',
        appendChild(child) { this.options.push(child); this.children.push(child); },
        addEventListener() {}, closest() { return null; }, focus() {}, querySelectorAll: () => []};
    nodes[id] = node;
    return node;
}
const calls = [];
let installAnswer = Promise.resolve({ok: true, version: '2.0'});
let confirmAnswer = true;
const catalogAnswer = {ready: true, shown: 4, total: 4, message: null, prefs: {showAdult: false, showBeta: false},
    categories: [{id: 'tools', label: 'Tools & system', color: '#5C677D'}],
    status: {running: false, tag: 'community-961', generatedAt: '2026-12-01T10:00:00Z', savedAt: Date.now(), maxPackage: 48 * 1024 * 1024,
        lastError: null, certificate: {configured: false, reason: 'no certificate yet'}},
    apps: [
        {file: 'Tiny.wgt', name: 'Tiny App', packageId: 'Tiny', version: '2.0', category: 'tools', categoryLabel: 'Tools & system', state: 'install', size: 12345, flags: ['root'], icon: true, description: 'a fixture app', repo: 'someone/tiny', host: 'github', requiredVersion: '4.0'},
        {file: 'Old.wgt', name: 'Old App', packageId: 'Old', version: '2.0', installed: '1.4', fromCatalog: true, category: 'tools', categoryLabel: 'Tools & system', state: 'update', size: 999},
        {file: 'Game.tpk', name: 'Game App', packageId: 'Game', version: '1.0', category: 'tools', categoryLabel: 'Tools & system', state: 'not-wgt', size: 500},
        {file: 'Gone.wgt', name: 'Gone App', packageId: 'Gone', version: '1.0', category: 'tools', categoryLabel: 'Tools & system', state: 'removed', size: 500}
    ]};
const sandbox = {document: {getElementById: el, createElement: tag => ({tagName: tag, value: '', textContent: ''}), querySelectorAll: () => [], addEventListener() {}, body: {}, documentElement: {}, activeElement: null, hidden: false},
    console, confirm: () => confirmAnswer, setTimeout(fn) { fn.timer = fn; return fn; }, clearTimeout() {}, setInterval() { return 0; },
    fetch: async (url, opts) => {
        const body = opts && opts.body ? JSON.parse(opts.body) : null;
        calls.push({url: url, body: body});
        let data;
        if (url.startsWith('/catalog/install')) data = await installAnswer;
        else if (url === '/catalog' || url.startsWith('/catalog?')) data = catalogAnswer;
        else if (url === '/catalog/updates') data = {updates: [{file: 'Old.wgt', name: 'Old App', appId: 'Old.App', from: '1.4', to: '2.0'}, {name: 'Left Behind', appId: 'Left.App', dropped: true}]};
        else if (url === '/catalog/job') data = {running: false, stage: 'idle', percent: 0};
        else if (url.startsWith('/apps')) data = {apps: [], summary: {total: 0}, source: 'fixture'};
        else data = {};
        return {ok: true, json: async () => data};
    }};
vm.runInNewContext(html.match(/<script>([\s\S]*?)<\/script>/)[1], sandbox);
const tick = () => new Promise(r => setImmediate(r));

(async function () {
    await sandbox.loadCommunity(true);
    for (let i = 0; i < 6; i++) await tick();

    const rows = el('communityRows').innerHTML;
    assert.match(rows, /data-community="Tiny\.wgt" data-kind="install">Install</, 'a catalog app offers Install');
    assert.match(rows, /data-community="Old\.wgt" data-kind="update"[^>]*>Update</, 'an older installed version offers Update');
    assert.match(rows, /\.tpk · use Apps2Samsung/, 'a .tpk says who installs it, with no button');
    assert.match(rows, /Removed from catalog/, 'a removed app says it is gone, with no button');
    assert.match(rows, /Asks for root access on the TV\./, 'the root flag is spelled out, not left as a word');
    assert.match(rows, /from catalog/, 'the app installed through this catalog is marked as such');
    assert.doesNotMatch(rows, /<script|onerror=[^>]*alert/, 'no script of its own in a row');
    // The size the catalog gives is shown as a size, and the icon is asked for by name.
    assert.match(rows, /12\.0 KB|12 KB/, 'the package size is readable');
    assert.match(rows, /src="\/catalog\/icon\?file=Tiny\.wgt"/, 'the icon comes from the service, which checks its checksum');

    // What the page says about the catalog itself.
    assert.match(el('communityStatus').textContent, /4 of 4 apps · catalog community-961/, 'how many apps, which release');
    assert.match(el('communityFoot').textContent, /never offered again/, 'the rule about removed apps is on the page');
    assert.match(el('communityFoot').textContent, /48(\.0)? MB/, 'and the size limit is named');
    // The certificate gate: without a profile nothing can be signed, and the page says so before any button.
    assert.equal(el('communityCert').hidden, false, 'the certificate notice is shown while none is stored');
    assert.equal(el('communityCertState').textContent, 'no certificate yet', 'with the reason the service gave');
    // Updates: the count in the sidebar, the banner, and an app the catalog dropped is named but not selectable alone.
    assert.equal(el('communityNavCount').hidden, false, 'the sidebar marks that updates are waiting');
    assert.equal(el('communityUpdates').hidden, false, 'and the page shows them');
    assert.equal(el('communityUpdateText').textContent, '2 updates waiting.', 'counted');
    assert.match(el('communityUpdateList').textContent, /Left Behind \(no longer in the catalog\)/, 'the app the catalog left out is named as such');
    assert.equal(el('communityUpdateAll').disabled, false, 'the ones that can be updated are offered');
    // The hint that leads here from the apps page.
    assert.equal(el('communityAppsHint').hidden, false, 'Apps and processes points at the update waiting here');
    assert.match(el('communityAppsHint').innerHTML, /1 catalog app can be updated/, 'naming the count, not a vague notice');

    // Typing filters the list already read (no request), and an empty result says so.
    sandbox.communityFilter.q = 'game';
    sandbox.renderCommunity();
    assert.equal((el('communityRows').innerHTML.match(/<tr>/g) || []).length, 1, 'one row matches the word');
    sandbox.communityFilter.q = 'nothing like this';
    sandbox.renderCommunity();
    assert.equal(el('communityEmpty').hidden, false, 'and the empty note appears');
    sandbox.communityFilter.q = '';
    sandbox.renderCommunity();

    // The progress line, in the words of the step the service reported.
    assert.equal(sandbox.communityJobLine({running: true, stage: 'sign', percent: 45, name: 'Tiny App'}), 'Signing it on the TV · 45% · Tiny App', 'the step is named while it runs');
    assert.equal(sandbox.communityJobLine({running: false, stage: 'sign', percent: 45}), '', 'a job that is not running leaves no line behind');
    assert.match(sandbox.communityJobLine({running: true, stage: 'install', percent: 60, error: 'install failed[118, -12]'}), /installer.*118/, 'an installer error rides on the same line');

    // An app that asks for root is asked about first; a "no" sends nothing.
    confirmAnswer = false;
    calls.length = 0;
    await sandbox.communityInstall('Tiny.wgt', 'install');
    for (let i = 0; i < 3; i++) await tick();
    assert.deepEqual(calls, [], 'a refused confirmation sends nothing to the service');
    confirmAnswer = true;
    await sandbox.communityInstall('Tiny.wgt', 'install');
    for (let i = 0; i < 3; i++) await tick();
    const sent = calls.filter(c => c.url === '/catalog/install');
    assert.equal(sent.length, 1, 'with a yes the install is asked for');
    assert.equal(sent[0].body.file, 'Tiny.wgt', 'the browser names only which app');
    assert.equal(sent[0].body.confirmRoot, true, 'and that the root question was answered');

    // A refusal from the service is shown as it was written, not smoothed over.
    installAnswer = Promise.reject(new Error('Tiny App asks for Tizen 8.0, this TV runs 6.0'));
    await sandbox.communityInstall('Tiny.wgt', 'install');
    for (let i = 0; i < 3; i++) await tick();
    assert.match(el('communityJob').textContent, /Tizen 8\.0, this TV runs 6\.0/, 'the reason is on the page');
    console.log('PASS app catalog page: nav and lazy load, one action per state, certificate gate, update count and dropped apps, filter without requests, root confirmation, service refusals shown');
})().catch(e => { console.error(e); process.exitCode = 1; });
