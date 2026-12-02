'use strict';
// app/service/community-catalog.js — the rules the Apps2Samsung catalog asks a client to keep, and the order an
// install runs them in. Network and TV are replaced: the fetch answers with bytes, the installer records what it was
// handed, and the app list answers what the TV "has". Everything else, including the signature check over the
// catalog, is the shipped code.
const assert = require('assert').strict;
const crypto = require('crypto'), fs = require('fs'), os = require('os'), path = require('path');
const catalog = require('../service/community-catalog.js');
const key = require('../service/catalog-key.js');
const zip = require('../service/wgt-zip.js');
const fixtures = require('./catalog-test-certs.cjs');

const CONFIG = name => '<?xml version="1.0" encoding="UTF-8"?><widget xmlns="http://www.w3.org/ns/widgets" xmlns:tizen="http://tizen.org/ns/widgets" id="http://example.invalid" version="1.0"><tizen:application id="' + name + '.App" package="' + name + '" required_version="2.4"/><content src="index.html"/><name>' + name + '</name><author>someone</author></widget>';
function packageBytes(name, extra) {
    const list = [{name: 'config.xml', data: Buffer.from(CONFIG(name), 'utf8')}, {name: 'index.html', data: Buffer.from('<html><body>' + name + '</body></html>', 'utf8')}];
    if (extra) list.push({name: 'js/keys.local.js', data: Buffer.from('var k = { tmdb: "", note: "x" };\n', 'utf8')});
    return zip.build(list);
}
const sha = buf => crypto.createHash('sha256').update(buf).digest('hex');
function workDir() { return fs.mkdtempSync(path.join(os.tmpdir(), 'vetro-catalog-')); }

// A snapshot in the catalog's own shape. `assets` and `catalog.apps` are the two halves the module joins.
function snapshotBody(apps, options) {
    options = options || {};
    return {schemaVersion: 1, generatedAt: new Date(options.generatedAt || Date.now()).toISOString(), manifestSchemaVersion: 2,
        providers: [{id: 'tizen-community', url: 'https://api.github.com/repos/Apps2Samsung/tizen-community-packages/releases', ok: true,
            latestTag: options.tag || 'community-1',
            releases: [{url: 'x', name: 'packages', tag_name: options.tag || 'community-1', published_at: new Date().toISOString(), draft: false, prerelease: !!options.prerelease,
                assets: apps.map(a => Object.assign({name: a.file, browser_download_url: 'https://download.invalid/' + a.file, size: a.size === undefined ? a._bytes.length : a.size, digest: 'sha256:' + sha(a._bytes),
                    package_version: a.version, app_id: a.app_id, package_id: a.package_id, required_version: a.required_version,
                    icon: a._icon ? 'https://icons.invalid/' + a.file + '.png' : undefined, icon_digest: a._icon ? 'sha256:' + sha(a._icon) : undefined}, a.asset || {}))}],
            catalog: {schemaVersion: 1, categories: options.categories || {media: 'Media servers & players', tools: 'Tools & system', other: 'Other'},
                category_colors: options.colors || {media: '#2B59FF', tools: '#5C677D'},
                apps: apps.map(a => Object.assign({}, a, {_bytes: undefined, _icon: undefined})),
                removed: options.removed || []}}]};
}
// The catalog's snapshot is signed by Apps2Samsung; anything else has to be refused, so the tests hand over a body
// signed by a test key (which must fail) and drive the cached path with the file the module would have written.
function unsignedText(body) { return JSON.stringify(body); }
function foreignSigned(body) {
    const keyPair = fixtures.keyPair();
    const bodyText = JSON.stringify(body);
    const signature = crypto.sign('RSA-SHA256', Buffer.from(bodyText, 'utf8'), keyPair.privateKey);
    return signature.toString('base64') + '\n' + bodyText;
}
function writeSnapshot(dir, snapshot) {
    fs.mkdirSync(path.join(dir, 'catalog'), {recursive: true});
    fs.writeFileSync(path.join(dir, 'catalog', 'snapshot.json'), JSON.stringify(snapshot));
}
function deps(over) {
    return Object.assign({workDir: workDir(), stageDir: null, tvVersion: () => Promise.resolve('6.0'),
        execute: () => Promise.resolve({stdout: '10485760 2048000 8388608 20% /opt\n', exit_code: 0}),
        inventory: () => Promise.resolve({apps: []}), invalidate: () => {}, submitInstall: () => Promise.resolve({ok: true})}, over || {});
}

(async function () {
    // 0. The built-in key is the one Apps2Samsung publishes: its fingerprint is recomputed from the PEM.
    const der = Buffer.from(key.pem.replace(/-----(BEGIN|END) PUBLIC KEY-----|\s/g, ''), 'base64');
    assert.equal(crypto.createHash('sha256').update(der).digest('hex'), key.fingerprint, 'the built-in catalog key matches its published fingerprint');

    const cat = new catalog.Catalog(deps());

    // 1. A snapshot is only a snapshot if the built-in key signed exactly these bytes.
    assert.throws(() => cat.parseSnapshot(unsignedText({schemaVersion: 1})), /signed snapshot/, 'a body with no signature line is refused');
    assert.throws(() => cat.parseSnapshot(foreignSigned(snapshotBody([{file: 'A.wgt', name: 'A', package_id: 'A', app_id: 'A.App', version: '1', required_version: '4.0', _bytes: packageBytes('A')},]))),
        /not signed by Apps2Samsung/, 'a snapshot signed by someone else is refused');
    const good = foreignSigned(snapshotBody([{file: 'A.wgt', name: 'A', package_id: 'A', app_id: 'A.App', version: '1', required_version: '4.0', _bytes: packageBytes('A')}]));
    const tampered = good.slice(0, good.indexOf('community-1')) + 'community-999' + good.slice(good.indexOf('community-1') + 'community-999'.length);
    assert.throws(() => cat.parseSnapshot(tampered), /not signed by Apps2Samsung/, 'and so is the same snapshot with one byte changed');
    // A wrong schema version is refused too, but only after the signature: nothing is read from a body the key did
    // not sign, so a test cannot reach that branch without the Apps2Samsung private key.

    // 2. The two halves joined, and the rules that decide what a row offers.
    const small = packageBytes('Tiny', true), big = Buffer.from('a package too big for Vetro to handle'), tpk = Buffer.from('tpk-bytes'), rooty = packageBytes('Rooty');
    const iconPng = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10, 9, 9, 9]);
    const apps = [
        {file: 'Tiny.wgt', name: 'Tiny App', description: 'a fixture with settings', category: 'tools', version: '2.0', app_id: 'Tiny.App', package_id: 'Tiny', required_version: '2.4', group: 'Tiny', user_settings: {file: 'js/keys.local.js', fields: [{key: 'tmdb', label: 'TMDB key', required: false, pattern: '^[A-Za-z0-9]+$', find: 'tmdb: "",', replace: 'tmdb: "{value}",'}]}, _bytes: small, _icon: iconPng},
        {file: 'Huge.wgt', name: 'Huge App', description: 'over the size Vetro will put through', category: 'tools', version: '1.0', app_id: 'Huge.App', package_id: 'Huge', required_version: '5.0', size: 52 * 1024 * 1024, _bytes: big},
        {file: 'Game.tpk', name: 'Game App', description: 'a tizen package', category: 'games', version: '1.0', app_id: 'Game.App', package_id: 'Game', required_version: '4.0', _bytes: tpk},
        {file: 'Rooty.wgt', name: 'Rooty', description: 'asks for root', category: 'tools', version: '1.0', app_id: 'Rooty.App', package_id: 'Rooty', required_version: '6.0', flags: ['root'], _bytes: rooty},
        {file: 'Adult.wgt', name: 'Adult App', description: 'grown-ups only', category: 'media', version: '1.0', app_id: 'Adult.App', package_id: 'Adult', required_version: '6.0', adult: true, _bytes: packageBytes('Adult')},
        {file: 'Old.wgt', name: 'Old TV App', description: 'needs a newer Tizen', category: 'other', version: '1.0', app_id: 'Old.App', package_id: 'Old', required_version: '8.0', _bytes: packageBytes('Old')},
        {file: 'Gone.wgt', name: 'Gone App', description: 'taken out of the catalog', category: 'tools', version: '1.0', app_id: 'Gone.App', package_id: 'Gone', required_version: '4.0', _bytes: packageBytes('Gone')},
        {file: 'Partnered.wgt', name: 'Partner App', description: 'published for a partner certificate', category: 'tools', version: '1.0', app_id: 'Partnered.App', package_id: 'Partnered', required_version: '4.0', cert_level: 'partner', _bytes: packageBytes('Partnered')}
    ];
    const body = snapshotBody(apps, {categories: {media: 'Media servers & players', games: 'Games & emulators', tools: 'Tools & system', other: 'Other'},
        removed: [{name: 'Gone App', reason: 'unlicensed-service', files: ['Gone.wgt'], since: '2026-11-01', package_ids: ['Gone'], app_ids: ['Gone.App']}]});
    // The join happens on the parsed body; the signature is checked separately (above), so the cached file is written here.
    const parsed = new catalog.Catalog(deps())._build(body.providers[0], {generatedAt: Date.now(), tag: 'community-1', prerelease: false, providerUrl: null});
    assert.deepEqual(parsed.categories.map(c => c.id), ['media', 'games', 'tools', 'other'], 'the category order is the catalog’s');
    assert.equal(parsed.apps.length, 8, 'every app is listed');
    assert.equal(parsed.apps[0].size, small.length, 'the size comes from the asset half');
    assert.equal(parsed.apps[0].digest, sha(small), 'the digest comes from the asset half');
    assert.equal(parsed.apps[0].color, '#5C677D', 'the category colour is carried to the row');
    assert.equal(parsed.removed[0].packageIds[0], 'Gone', 'the removed list keeps its package IDs');

    const c = new catalog.Catalog(deps({
        fetch: () => Promise.resolve({body: Buffer.from('nothing')}),
        // What this TV has: the module asks the app list, the same way the service answers /apps.
        inventory: () => Promise.resolve({apps: [{appId: 'Tiny.App', packageId: 'Tiny', version: '1.4', name: 'Tiny App'},
            {appId: 'Rooty.App', packageId: 'Rooty', version: '9.9', name: 'Rooty'}]})
    }));
    writeSnapshot(c.work, parsed);
    await c.restore();
    await c.checkVersions();
    const none = {};
    let view = c.view({installed: none});
    const byFile = {};
    view.apps.forEach(a => { byFile[a.file] = a; });
    assert.equal(view.apps.length, 7, 'the adult app is hidden until it is switched on');
    assert.equal(byFile['Game.tpk'].state, 'not-wgt', 'a .tpk is not offered (the TV door Vetro uses takes .wgt)');
    assert.equal(byFile['Huge.wgt'].state, 'too-large', 'a package over the cap is not offered');
    assert.equal(byFile['Gone.wgt'].state, 'removed', 'a removed app is never offered, even when its file is still in the catalog');
    assert.equal(byFile['Old.wgt'].state, 'needs-newer-tv', 'required_version is read against this TV (Tizen 6.0 here)');
    assert.equal(byFile['Adult.wgt'], undefined, 'and it is not in the list at all');
    await c.setPrefs({showAdult: true});
    assert.equal(c.view({installed: none}).apps.filter(a => a.file === 'Adult.wgt')[0].state, 'install', 'switching it on puts it in the list');

    // 3. What this TV has decides install, update or nothing.
    view = c.view({installed: {'Tiny.App': {appId: 'Tiny.App', packageId: 'Tiny', version: '1.4'}, 'Rooty.App': {appId: 'Rooty.App', packageId: 'Rooty', version: '9.9'}}});
    const seen = {};
    view.apps.forEach(a => { seen[a.file] = a.state; });
    assert.equal(seen['Tiny.wgt'], 'update', 'an older version installed means an update');
    assert.equal(seen['Rooty.wgt'], 'current', 'a newer version installed means nothing to do');
    assert.equal(seen['Huge.wgt'], 'too-large', 'and a size that will not fit is still named first, installed or not');
    const ups = await c.updates(false);
    assert.deepEqual(ups.updates.map(u => u.file), ['Tiny.wgt'], 'the update list names exactly that app');
    c.ledger['Missing.App'] = {file: 'Missing.wgt', packageId: 'Missing', name: 'Left Behind', version: '1.0', at: Date.now()};
    const ups2 = await c.updates(false);
    assert.ok(ups2.updates.some(u => u.dropped && u.appId === 'Missing.App'), 'an app the catalog no longer lists is reported, not offered');
    c.ledger = {};

    // 4. The gate before a download, in the order a person can act on: what the package is, what this TV is, and only
    //    then what the owner still has to supply.
    let err = await c.install('Tiny.wgt', {}).then(() => null, e => e);
    assert.equal(err.code, 'no-certificate', 'without a signing profile nothing starts');
    assert.equal(err.statusCode, 409, 'and the page is told it is a choice, not a fault');
    const profile = fixtures.profile('Public', 'CATTESTDUID');
    c.certs.import({author: {key: profile.author.key, certificate: profile.author.chain}, distributor: {key: profile.distributor.key, certificate: profile.distributor.chain}});
    err = await c.install('Rooty.wgt', {}).then(() => null, e => e);
    assert.equal(err.code, 'needs-root', 'an app that asks for root access is confirmed first');
    err = await c.install('Partnered.wgt', {confirmRoot: true}).then(() => null, e => e);
    assert.equal(err.code, 'wrong-cert-level', 'an app published for a partner certificate is refused with a public profile');
    err = await c.install('Huge.wgt', {}).then(() => null, e => e);
    assert.equal(err.code, 'too-large', 'the size cap refuses with the size and where to go instead');
    assert.match(err.message, /Apps2Samsung/);
    err = await c.install('Gone.wgt', {}).then(() => null, e => e);
    assert.equal(err.code, 'removed', 'a removed app cannot be talked into installing');
    err = await c.install('Old.wgt', {}).then(() => null, e => e);
    assert.equal(err.code, 'needs-newer-tv', 'and neither one can be installed past the TV’s version');

    // 5. The install itself: download, checksum, package ID, settings, signature, installer, verification.
    let submitted = null, invalidated = 0;
    const live = new catalog.Catalog(deps({
        fetch: u => Promise.resolve({body: u.indexOf('download.invalid') >= 0 ? small : Buffer.from('nothing'), tls: 'verified'}),
        submitInstall: (id, p) => { submitted = {id: id, path: p}; return Promise.resolve({ok: true}); },
        invalidate: () => { invalidated++; },
        inventory: force => Promise.resolve({apps: force ? [{appId: 'Tiny.App', packageId: 'Tiny', version: '2.0', name: 'Tiny App'}] : []})
    }));
    writeSnapshot(live.work, parsed);
    await live.restore();
    await live.checkVersions();
    live.certs.import({author: {key: profile.author.key, certificate: profile.author.chain}, distributor: {key: profile.distributor.key, certificate: profile.distributor.chain}});
    const result = await live.install('Tiny.wgt', {settings: {tmdb: 'abc123'}});
    assert.equal(result.ok, true, 'the install answers ok');
    assert.equal(result.verified, true, 'and says the TV now has it (the app list was read back, not assumed)');
    assert.equal(submitted.id, 'Tiny', 'the installer was handed the package ID the catalog named');
    assert.match(submitted.path, /Tiny\.wgt$/, 'and a package path the installer accepts');
    assert.equal(invalidated, 1, 'the app list was invalidated before it was read back');
    assert.equal(live.ledger['Tiny.App'].version, '2.0', 'the catalog ledger records what was installed');
    assert.deepEqual(fs.readdirSync(path.join(live.work, 'packages')), [], 'the staged package is cleaned up');
    const staged = JSON.parse(fs.readFileSync(path.join(live.work, 'catalog', 'installed.json'), 'utf8'));
    assert.equal(staged.entries['Tiny.App'].file, 'Tiny.wgt', 'and the ledger survives a restart');

    // 6. A file that is not the file the catalog signed never reaches the installer. Same length on purpose: this is
    //    about the checksum, not about the size the catalog announced.
    let handed = false;
    const other = Buffer.from(small);
    other[other.length - 5] = other[other.length - 5] ^ 0x20;
    const swapped = new catalog.Catalog(deps({
        fetch: () => Promise.resolve({body: other, tls: 'verified'}),
        submitInstall: () => { handed = true; return Promise.resolve({ok: true}); }}));
    writeSnapshot(swapped.work, parsed);
    await swapped.restore();
    await swapped.checkVersions();
    swapped.certs.import({author: {key: profile.author.key, certificate: profile.author.chain}, distributor: {key: profile.distributor.key, certificate: profile.distributor.chain}});
    err = await swapped.install('Tiny.wgt', {}).then(() => null, e => e);
    assert.equal(err.code, 'bad-digest', 'a mismatched checksum stops the install');
    assert.equal(handed, false, 'and nothing was given to the installer');

    // 7. A catalog that answers with something older than what is stored does not replace it.
    const stale = new catalog.Catalog(deps({fetch: () => Promise.resolve({body: Buffer.from('x')})}));
    const oldBody = snapshotBody(apps, {generatedAt: Date.now() - 86400000, tag: 'community-0'});
    const newBody = snapshotBody(apps, {generatedAt: Date.now(), tag: 'community-1'});
    const older = new catalog.Catalog(deps())._build(oldBody.providers[0], {generatedAt: Date.now() - 86400000, tag: 'community-0', prerelease: false, providerUrl: null});
    const newer = new catalog.Catalog(deps())._build(newBody.providers[0], {generatedAt: Date.now(), tag: 'community-1', prerelease: false, providerUrl: null});
    stale.snapshot = newer;
    const kept = await stale._keep(older);
    assert.equal(kept.tag, 'community-1', 'the newer snapshot is kept');
    assert.match(stale.lastError, /older snapshot/, 'and the situation is reported');

    // 8. The picture: the icon only arrives if it matches the digest the catalog signed, and it is then cached.
    let iconFetches = 0;
    const pictured = new catalog.Catalog(deps({fetch: () => { iconFetches++; return Promise.resolve({body: Buffer.from([137, 80, 78, 71, 1, 2, 3]), tls: 'verified'}); }}));
    writeSnapshot(pictured.work, parsed);
    await pictured.restore();
    err = await pictured.icon('Tiny.wgt').then(() => null, e => e);
    assert.equal(err.code, 'bad-icon', 'an icon that does not match its checksum is refused');
    let matchingFetches = 0;
    const matching = new catalog.Catalog(deps({fetch: () => { matchingFetches++; return Promise.resolve({body: iconPng, tls: 'verified'}); }}));
    writeSnapshot(matching.work, parsed);
    await matching.restore();
    const first = await matching.icon('Tiny.wgt');
    assert.equal(first.buffer.equals(iconPng), true, 'a matching icon is served');
    const again = await matching.icon('Tiny.wgt');
    assert.equal(again.cached, true, 'and served from the cache afterwards');
    assert.equal(matchingFetches, 1, 'fetched once');

    // 9. Small helpers with room to be wrong: versions and names.
    assert.equal(catalog.versionAtLeast('6.0', '5.5'), true, '6.0 is at least 5.5');
    assert.equal(catalog.versionAtLeast('4', '4.0'), true, '4 and 4.0 are the same version');
    assert.equal(catalog.versionAtLeast('6.5', '8.0'), false, '6.5 is not 8.0');
    assert.equal(catalog.versionAtLeast(null, '8.0'), null, 'unknown is unknown, not false');
    assert.equal(catalog.safeName('A B;c/../x.wgt'), 'ABc..x.wgt', 'a name is reduced to what the installer accepts');
    assert.equal(catalog.safeName('../../x.wgt'), 'x.wgt', 'a walk at the front is stripped away');
    assert.throws(() => catalog.safeName('..'), /unsafe/, 'and a name that is nothing but a walk is refused');
    assert.throws(() => catalog.safeName('!!!'), /unsafe/, 'as is a name that has nothing left after the strip');
    console.log('PASS community catalog: signed snapshot enforced, catalog rules on every row, gates before the download, install verified by the app list, stale and swapped answers refused, icons checksummed');
})().catch(e => { console.error(e); process.exitCode = 1; });
