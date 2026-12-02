'use strict';
// The Apps2Samsung community catalog: browse it, install from it, update what was installed from it.
//
// Why this is not just a download button. The catalog ships its packages unsigned, and a Samsung TV installs nothing
// it cannot sign-check: `vd_appinstall` refuses an unsigned .wgt, and it only updates a package with the same author
// certificate it was installed with. So an install here has four steps the TV forces on us — download, check the
// digest the catalog promised, sign the package with the owner's own certificate (cert-vault.js, tizen-sign.js),
// then hand it to the TV's installer. Apps2Samsung and TV-Store do the same thing; Vetro writes its own version of
// that machinery because both of those projects are GPL-3.0 and Vetro is MIT, so nothing of their code may be copied
// (see THIRD_PARTY_NOTICES.md and app/docs/APP-CATALOG.md).
//
// Trust model, stated plainly: the catalog is a signed snapshot, verified against a public key built into
// catalog-key.js — never against a key that arrives with the data. A package is installed only when its SHA-256
// matches the digest inside that signed snapshot, which is why the transport is not the security boundary: a TV's
// TLS trust store is old enough to fail on today's certificates, so a download that fails certificate verification is
// retried once without it and *reported* as such. The digest is what proves the bytes.
//
// Rules taken from the catalog's own documentation (docs/catalog.md) and honoured here: never install a package whose
// digest does not match; never offer an app the catalog has removed; hide adult entries until the owner switches them
// on; show the flags (`root`, `closed-source`, `self-updating`); keep the category order the catalog gives; treat
// `group` as display only; respect `required_version` against the Tizen version of this TV.
//
// ES5, Node 4.4 compatible, no npm modules. Everything is a promise chain over callback fs, like the rest of this folder.

var fs = require('fs');
var path = require('path');
var crypto = require('crypto');
var https = require('https');
var http = require('http');
var urlmod = require('url');
var wgt = require('./wgt-zip.js');
var tizenSign = require('./tizen-sign.js');
var packageInfo = require('./package-info.js');
var key = require('./catalog-key.js');
var certVault = require('./cert-vault.js');

// Compiled once at module load, not per call.
var SHA256_RE = /^sha256:([0-9a-f]{64})$/i;
var HEX_RE = /^[0-9a-f]{64}$/;
var ID_RE = /^[A-Za-z0-9_.-]{1,128}$/;
var SAFE_NAME_RE = /[^A-Za-z0-9._-]/g;
var DOT_DOT_RE = /(^|\/)\.\.(\/|$)/;
var VERSION_RE = /^\d+(?:\.\d+){0,3}$/;
var SNAPSHOT_JSON_RE = /"schemaVersion"\s*:\s*(\d+)/;
var DF_RE = /\s(\d+)\s+\d+\s+(\d+)\s/;
// The path shape the TV installer accepts, checked before anything is written: absolute, plain characters, .wgt.
var TV_PATH_RE = /^\/[A-Za-z0-9_./-]+\.wgt$/;

var PROVIDER = key.provider;
var MAX_SNAPSHOT = 8 * 1024 * 1024;         // signed JSON is ~0.5 MB today; the cap is for a hostile or broken answer
var MAX_PACKAGE = 48 * 1024 * 1024;         // wgt-zip.MAX_ZIP: two of 191 catalog files are larger, and those point at Apps2Samsung
var MAX_ICON = 512 * 1024;
var MAX_ICON_CACHE_BYTES = 8 * 1024 * 1024;
var CACHE_TTL = 30 * 60 * 1000;             // the catalog asks clients not to refresh more than about once per 30 minutes
var STALE_AFTER = 7 * 24 * 3600 * 1000;     // the snapshot says when it was built; older than this is shown as out of date
var REDIRECT_LIMIT = 4;
var DISK_MARGIN = 8 * 1024 * 1024;          // installing needs room for the file and for what the TV unpacks
var CATEGORIES_FALLBACK = {other: 'Other'};

function error(message, code, status) { var e = new Error(message); e.code = code; if (status) e.statusCode = status; return e; }
function fail(message, code, status) { throw error(message, code, status); }
function sha256(buf) { return crypto.createHash('sha256').update(buf).digest('hex'); }
function digestHex(text) { var m = SHA256_RE.exec(String(text || '')); return m ? m[1].toLowerCase() : null; }
function mkdirp(dir) {
    if (fs.existsSync(dir)) return;
    mkdirp(path.dirname(dir));
    try { fs.mkdirSync(dir); } catch (e) { if (!fs.existsSync(dir)) throw e; }
}
function readText(file) { return new Promise(function (resolve, reject) { fs.readFile(file, function (e, buf) { if (e) reject(e); else resolve(buf); }); }); }
function writeText(file, data, mode) {
    return new Promise(function (resolve, reject) {
        var temp = file + '.new';
        fs.writeFile(temp, data, mode === undefined ? {} : {mode: mode}, function (e) {
            if (e) return reject(e);
            fs.rename(temp, file, function (e2) { if (e2) { try { fs.unlink(temp); } catch (e3) {} reject(e2); } else resolve(true); });
        });
    });
}
function statSize(file) { return new Promise(function (resolve) { fs.stat(file, function (e, s) { resolve(e ? 0 : s.size); }); }); }
function rmrf(target) {
    return new Promise(function (resolve) {
        fs.lstat(target, function (e, st) {
            if (e) return resolve(false);
            if (!st.isDirectory()) { fs.unlink(target, function () { resolve(true); }); return; }
            fs.readdir(target, function (er, names) {
                if (er) return resolve(false);
                var left = names.length;
                if (!left) { fs.rmdir(target, function () { resolve(true); }); return; }
                names.forEach(function (n) {
                    rmrf(path.join(target, n)).then(function () { if (!--left) fs.rmdir(target, function () { resolve(true); }); });
                });
            });
        });
    });
}
// "5.5" against "6": plain numbers, missing parts read as zero, so "4" and "4.0" mean the same thing.
function versionParts(text) { return String(text || '').split('.').map(function (p) { return parseInt(p, 10) || 0; }); }
function versionAtLeast(have, need) {
    if (!have || !need) return null;                                  // unknown: the caller decides whether to go on
    var a = versionParts(have), b = versionParts(need);
    for (var i = 0; i < Math.max(a.length, b.length); i++) {
        var x = a[i] || 0, y = b[i] || 0;
        if (x > y) return true;
        if (x < y) return false;
    }
    return true;
}
function repoUrl(entry) {
    if (!entry.repo) return null;
    var host = entry.host === 'gitlab' ? 'https://gitlab.com/' : 'https://github.com/';
    return host + entry.repo;
}
// A name taken from the catalog, made safe for the filesystem and for the install path the TV accepts.
function safeName(name) {
    var base = String(name || '').replace(SAFE_NAME_RE, '').replace(/^\.+/, '').slice(0, 120);
    if (!base || DOT_DOT_RE.test(base)) fail('refusing an unsafe package name', 'bad-name', 400);
    return base;
}

// One HTTPS GET, followed through redirects, capped while it streams. TLS is verified first; a TV whose trust store
// is too old for today's certificates is retried once without verification, because the signature and the digest —
// not the connection — are what prove these bytes. `tls` says which path was taken, and the dashboard shows it.
function fetchUrl(rawUrl, maxBytes, insecure) {
    return new Promise(function (resolve, reject) {
        var parsed;
        try { parsed = urlmod.parse(rawUrl); } catch (e) { return reject(new Error('not a usable URL')); }
        if (parsed.protocol !== 'https:' && (!insecure || parsed.protocol !== 'http:')) {
            return reject(new Error('only https downloads are allowed'));
        }
        if (!parsed.hostname) return reject(new Error('not a usable URL'));
        var lib = parsed.protocol === 'https:' ? https : http;
        var options = {hostname: parsed.hostname, port: parsed.port || (parsed.protocol === 'https:' ? 443 : 80),
            path: (parsed.pathname || '/') + (parsed.search || ''), headers: {'user-agent': 'vetro-catalog', 'accept-encoding': 'identity'}};
        if (parsed.protocol === 'https:' && insecure) options.rejectUnauthorized = false;
        var req = lib.get(options, function (res) {
            var code = res.statusCode;
            if (code >= 300 && code < 400 && res.headers.location) {
                res.resume();
                var next = urlmod.resolve(rawUrl, res.headers.location);
                if (redirects >= REDIRECT_LIMIT) { reject(new Error('too many redirects')); return; }
                redirects++;
                fetchUrl(next, maxBytes, insecure).then(resolve, reject);
                return;
            }
            if (code !== 200) { res.resume(); reject(new Error('the download answered ' + code)); return; }
            var chunks = [], size = 0;
            res.on('data', function (c) {
                size += c.length;
                if (size > maxBytes) { req.abort(); reject(new Error('the download is larger than ' + maxBytes + ' bytes')); return; }
                chunks.push(c);
            });
            res.on('end', function () { resolve({body: Buffer.concat(chunks), tls: insecure ? 'insecure' : 'verified'}); });
            res.on('error', reject);
        });
        var redirects = 0;
        req.setTimeout(45000, function () { req.abort(); reject(new Error('the download timed out')); });
        req.on('error', function (e) { reject(e); });
    });
}
// A certificate-store failure on a TV is normal, not an attack; every other error stays an error.
function tlsFailure(e) {
    var code = String((e && (e.code || e.reason)) || '') + ' ' + String((e && e.message) || '');
    return /UNABLE_TO_VERIFY_LEAF_SIGNATURE|UNABLE_TO_GET_ISSUER_CERT|DEPTH_ZERO_SELF_SIGNED_CERT|SELF_SIGNED_CERT_IN_CHAIN|CERT_UNTRUSTED|CERT_HAS_EXPIRED|HOSTNAME_NOT_CERTIFIED|ERR_TLS_CERT_ALTNAME_INVALID|unable to verify the first certificate|socket hang up[ECONNRESET]/i.test(code)
        || (String((e && e.code) || '') === 'EPROTO');
}
function fetchVerified(rawUrl, maxBytes) {
    return fetchUrl(rawUrl, maxBytes, false).catch(function (e) {
        if (!tlsFailure(e)) throw e;
        return fetchUrl(rawUrl, maxBytes, true).then(function (r) { r.tlsNote = (e && e.code) || 'tls'; return r; });
    });
}

function Catalog(opts) {
    opts = opts || {};
    if (!opts.workDir) fail('a work folder is needed', 'no-work-dir');
    this.work = opts.workDir;
    this.dir = path.join(this.work, 'catalog');
    // Packages go where the TV's own installer looks for them, not into /tmp: /tmp is RAM on these sets.
    this.stage = opts.stageDir || path.join(this.work, 'packages');
    this.icons = path.join(this.dir, 'icons');
    this.certs = opts.certs || new certVault.Vault(this.work);
    this.fetch = opts.fetch || fetchVerified;
    this.execute = opts.execute || null;              // the root shell, only used to ask how much space is left
    this.submitInstall = opts.submitInstall || null;  // platform.install: the TV's own installer, last word
    this.readInventory = opts.inventory || null;
    this.invalidate = opts.invalidate || null;
    this.tvVersion = opts.tvVersion || null;          // () -> Promise<string|null>
    this.snapshot = null;
    this.prefs = {showAdult: false, showBeta: false};
    this.ledger = {};
    this.job = null;
    this.queue = [];
    this.results = [];
    this.lastError = null;
    this.lastErrorCode = null;
    this.lastFetch = null;
}
Catalog.prototype._file = function (name) { return path.join(this.dir, name); };
Catalog.prototype._readJson = function (name) {
    var self = this;
    return readText(this._file(name)).then(function (buf) { return JSON.parse(buf.toString('utf8')); }, function () { return null; });
};
Catalog.prototype._writeJson = function (name, value) {
    mkdirp(this.dir);
    // No mode here: nothing in these files is secret. The certificate folder is the guarded one (cert-vault.js).
    return writeText(this._file(name), JSON.stringify(value));
};

// The signed snapshot: one line of base64 RSA-SHA256 over the JSON that follows. The key is the built-in one.
Catalog.prototype.parseSnapshot = function (text) {
    var nl = String(text).indexOf('\n');
    if (nl < 0 || nl > 8192) fail('the catalog answer is not a signed snapshot', 'bad-format', 502);
    var signature = String(text).slice(0, nl).replace(/^\s+|\s+$/g, '');
    var body = String(text).slice(nl + 1);
    var ok = false;
    try { ok = crypto.createVerify('RSA-SHA256').update(body, 'utf8').verify(key.pem, signature, 'base64'); }
    catch (e) { fail('the catalog signature cannot be read: ' + (e && e.message || e), 'bad-signature', 502); }
    if (!ok) fail('the catalog is not signed by Apps2Samsung', 'bad-signature', 502);
    var data;
    try { data = JSON.parse(body); } catch (e) { fail('the catalog is not readable JSON', 'bad-format', 502); }
    var schema = data && data.schemaVersion;
    if (schema === undefined) { var m = SNAPSHOT_JSON_RE.exec(body); schema = m ? Number(m[1]) : null; }
    if (schema !== 1) fail('the catalog uses schema ' + schema + ', this Vetro understands 1', 'bad-schema', 502);
    var provider = null;
    (data.providers || []).forEach(function (p) { if (p && p.id === PROVIDER) provider = p; });
    if (!provider || !provider.catalog || !provider.releases || !provider.releases.length) {
        fail('the catalog answer has no ' + PROVIDER + ' provider', 'bad-format', 502);
    }
    var built = Date.parse(provider.releases[0].published_at || data.generatedAt || '');
    return this._build(provider, {generatedAt: Date.parse(data.generatedAt || '') || built, tag: provider.releases[0].tag_name || null,
        prerelease: !!provider.releases[0].prerelease, providerUrl: provider.url || null});
};
// Two lists in one: the descriptive entries under `catalog.apps` and the downloadable files under the release's
// `assets`, joined by file name. Either side alone would be a worse page.
Catalog.prototype._build = function (provider, meta) {
    var catalog = provider.catalog, release = provider.releases[0];
    if (!catalog.apps || !release.assets) fail('the catalog is missing its apps or files', 'bad-format', 502);
    var assets = {};
    release.assets.forEach(function (a) { if (a && a.name) assets[a.name] = a; });
    var categories = catalog.categories || CATEGORIES_FALLBACK, colors = catalog.category_colors || {};
    var order = Object.keys(categories), seen = {};
    var apps = catalog.apps.map(function (a) {
        var asset = assets[a.file] || {};
        var category = categories[a.category] ? a.category : 'other';
        var ext = /\.([A-Za-z0-9]+)$/.exec(a.file || '');
        var entry = {
            file: String(a.file), name: String(a.name || a.file), description: String(a.description || ''),
            category: category, categoryLabel: categories[category] || category, color: colors[category] || null,
            group: a.group || null, variant: a.variant || null, repo: a.repo || null, host: a.host || null,
            version: String(a.version || asset.package_version || ''), appId: a.app_id || null, packageId: a.package_id || null,
            requiredVersion: a.required_version || asset.required_version || null, certLevel: a.cert_level || null,
            flags: (a.flags || []).slice(0, 8), adult: !!a.adult, beta: !!a.beta || !!meta.prerelease,
            previewImage: a.preview_image || null, userSettings: a.user_settings || null,
            size: typeof asset.size === 'number' ? asset.size : null, digest: digestHex(asset.digest),
            url: asset.browser_download_url || null, icon: asset.icon || null, iconDigest: digestHex(asset.icon_digest),
            packageVersion: asset.package_version || null, webVersion: asset.web_version || null,
            kind: (ext && ext[1].toLowerCase()) || 'wgt', tag: meta.tag
        };
        if (!ID_RE.test(entry.packageId || '') || !entry.file) entry.unusable = 'the catalog entry has no usable package ID';
        if (!entry.digest || !HEX_RE.test(entry.digest)) entry.unusable = 'the catalog entry has no checksum';
        if (!entry.url) entry.unusable = entry.unusable || 'the catalog entry has no download';
        seen[a.file] = true;
        return entry;
    });
    var removed = (catalog.removed || []).map(function (r) {
        var keep = function (id) { return ID_RE.test(id); };
        return {name: r.name || (r.files && r.files[0]) || 'removed', reason: r.reason || null, files: (r.files || []).slice(0, 8),
            since: r.since || null, note: r.note || null, packageIds: (r.package_ids || []).filter(keep).slice(0, 8),
            appIds: (r.app_ids || []).filter(keep).slice(0, 8)};
    });
    return {savedAt: Date.now(), generatedAt: meta.generatedAt || null, tag: meta.tag, providerUrl: meta.providerUrl,
        categories: order.map(function (id) { return {id: id, label: categories[id], color: colors[id] || null}; }),
        apps: apps, removed: removed, fileIndex: seen};
};
// A cached snapshot is used only while it is not older than the one we already have: a catalog that goes backwards
// (a roll-back, or a provider answering from a stale mirror) must never replace what the page already showed.
Catalog.prototype._keep = function (next) {
    var prev = this.snapshot;
    if (prev && prev.savedAt && next.savedAt && prev.generatedAt && next.generatedAt && next.generatedAt < prev.generatedAt) {
        this.lastError = 'the catalog answered with an older snapshot than the one already stored; the stored one is kept';
        return prev;
    }
    this.snapshot = next;
    return this._writeJson('snapshot.json', next).then(function () { return next; }, function () { return next; });
};
// Read the saved snapshot at boot, so the page works before the network does.
Catalog.prototype.restore = function () {
    var self = this;
    return this._readJson('snapshot.json').then(function (saved) {
        if (saved && saved.apps && saved.categories) self.snapshot = saved;
        return self._readJson('installed.json');
    }).then(function (ledger) {
        if (ledger && ledger.entries) self.ledger = ledger.entries;
        return self._readJson('prefs.json');
    }).then(function (prefs) {
        if (prefs) self.prefs = {showAdult: !!prefs.showAdult, showBeta: !!prefs.showBeta};
        return self;
    });
};
Catalog.prototype.saveLedger = function () { return this._writeJson('installed.json', {entries: this.ledger}); };
Catalog.prototype.setPrefs = function (prefs) {
    this.prefs = {showAdult: !!(prefs && prefs.showAdult), showBeta: !!(prefs && prefs.showBeta)};
    return this._writeJson('prefs.json', this.prefs).then(function () { return this.prefs; }.bind(this));
};
Catalog.prototype.refresh = function (force) {
    var self = this;
    if (this.snapshot && !force && Date.now() - this.snapshot.savedAt < CACHE_TTL) {
        return Promise.resolve({fetched: false, reason: 'cache', snapshot: this.snapshot});
    }
    return this.fetch(key.url, MAX_SNAPSHOT).then(function (r) {
        var snapshot = self.parseSnapshot(r.body.toString('utf8'));
        snapshot.tls = r.tls || 'verified';
        self.lastFetch = {at: Date.now(), tls: r.tls || 'verified', bytes: r.body.length};
        return self._keep(snapshot);
    }).then(function (snapshot) { self.lastError = null; self.lastErrorCode = null; return {fetched: true, snapshot: snapshot}; }, function (e) {
        self.lastError = (e && e.message) || String(e);
        self.lastErrorCode = (e && e.code) || (e && e.statusCode === 502 ? 'bad-signature-or-format' : 'fetch-failed');
        if (self.snapshot) return {fetched: false, reason: 'kept-cache', error: self.lastError, snapshot: self.snapshot};
        var err = new Error(self.lastError); err.statusCode = e && e.statusCode || 502; throw err;
    });
};
Catalog.prototype.busy = function () { return !!(this.job || this.queue.length); };
// The page state: which categories exist, and what this TV has of them.
Catalog.prototype.view = function (filter) {
    filter = filter || {};
    var snap = this.snapshot;
    if (!snap) return {ready: false, categories: [], apps: [], removed: [], prefs: this.prefs,
        status: this.status(), message: 'the catalog has not been read yet'};
    var query = String(filter.query || '').toLowerCase().replace(/^\s+|\s+$/g, '');
    var category = filter.category || '';
    var showAdult = !!this.prefs.showAdult, showBeta = !!this.prefs.showBeta;
    var installed = filter.installed || {};
    var removedIds = {};
    snap.removed.forEach(function (r) { (r.packageIds || []).forEach(function (p) { removedIds[p] = r; }); (r.appIds || []).forEach(function (a) { removedIds[a] = r; }); });
    var apps = snap.apps.filter(function (a) {
        if (a.adult && !showAdult) return false;
        if (a.beta && !showBeta) return false;
        if (category && a.category !== category) return false;
        if (query && (a.name + ' ' + a.description + ' ' + a.packageId + ' ' + (a.group || '')).toLowerCase().indexOf(query) < 0) return false;
        return true;
    }).map(function (a) {
        var have = installed[a.appId] || installed[a.packageId] || null;
        var out = {file: a.file, name: a.name, description: a.description, category: a.category, categoryLabel: a.categoryLabel,
            color: a.color, group: a.group, variant: a.variant, version: a.version, appId: a.appId, packageId: a.packageId,
            size: a.size, icon: a.icon ? 1 : 0, preview: a.previewImage ? 1 : 0, flags: a.flags, adult: a.adult, beta: a.beta,
            requiredVersion: a.requiredVersion, certLevel: a.certLevel, kind: a.kind, settings: a.userSettings ? (a.userSettings.fields || []).length : 0,
            installed: have ? have.version || true : null, fromCatalog: !!this.ledger[a.appId],
            state: this._state(a, have, removedIds)};
        return out;
    }, this);
    return {ready: true, categories: snap.categories, apps: apps, total: snap.apps.length, shown: apps.length,
        removed: snap.removed, prefs: this.prefs, status: this.status(), generatedAt: snap.generatedAt, tag: snap.tag};
};
// What the row offers: nothing, an install, an update, or a reason why not. `removed` never becomes an offer.
Catalog.prototype._state = function (entry, have, removedIds) {
    if (entry.unusable) return 'unusable';
    if (removedIds[entry.packageId] || removedIds[entry.appId]) return 'removed';
    if (entry.kind !== 'wgt') return 'not-wgt';                     // the TV's installer door here takes .wgt only
    if (entry.size && entry.size > MAX_PACKAGE) return 'too-large';
    if (this.tvChecked && versionAtLeast(this.tvChecked, entry.requiredVersion) === false) return 'needs-newer-tv';
    if (!have) return 'install';
    if (entry.version && have.version && entry.version !== have.version) return versionAtLeast(have.version, entry.version) ? 'current' : 'update';
    return have ? 'current' : 'install';
};
// One entry, as much detail as the catalog gives, plus what this TV has.
Catalog.prototype.info = function (file, installed) {
    var snap = this.snapshot, entry = null;
    if (snap) snap.apps.forEach(function (a) { if (a.file === file) entry = a; });
    if (!entry) fail('that app is not in the catalog', 'not-found', 404);
    var have = installed && (installed[entry.appId] || installed[entry.packageId]) || null;
    return {entry: entry, repo: repoUrl(entry), installed: have, state: this._state(entry, have, {}),
        vault: this.certs.status(), size: entry.size, maxPackage: MAX_PACKAGE};
};
// Installed apps, keyed both ways, from Vetro's own inventory of the TV.
Catalog.prototype.installedIndex = function (force) {
    if (!this.readInventory) return Promise.resolve({});
    var self = this;
    return this.readInventory(force).then(function (list) {
        var out = {};
        (list && list.apps || []).forEach(function (row) {
            if (!row) return;
            var value = {appId: row.appId, packageId: row.packageId, version: row.version || null, name: row.name || null};
            if (row.appId) out[row.appId] = value;
            if (row.packageId) out[row.packageId] = value;
        });
        return out;
    }, function () { return {}; });
};
Catalog.prototype.checkVersions = function () {
    var self = this;
    if (!this.tvVersion) return Promise.resolve(null);
    return this.tvVersion().then(function (v) { self.tvChecked = VERSION_RE.test(String(v || '')) ? String(v) : null; return self.tvChecked; },
        function () { self.tvChecked = null; return null; });
};
// Everything the page's update box needs: what is newer in the catalog, and what the catalog no longer lists.
Catalog.prototype.updates = function (force) {
    var self = this;
    if (!this.snapshot) return Promise.resolve({ready: false, updates: [], dropped: []});
    return this.installedIndex(force).then(function (installed) {
        var listed = {}, updates = [];
        self.snapshot.apps.forEach(function (a) { listed[a.appId] = true; listed[a.packageId] = true; });
        Object.keys(self.ledger).forEach(function (appId) {
            var rec = self.ledger[appId];
            if (!listed[appId] && rec && rec.packageId && !listed[rec.packageId]) {
                updates.push({appId: appId, packageId: rec.packageId, name: rec.name || appId, dropped: true, reason: 'the catalog no longer lists it'});
            }
        });
        var removedIds = {};
        self.snapshot.removed.forEach(function (r) { (r.packageIds || []).forEach(function (p) { removedIds[p] = r; }); (r.appIds || []).forEach(function (a) { removedIds[a] = r; }); });
        var result = updates.length ? updates : [];
        self.snapshot.apps.forEach(function (a) {
            var state = self._state(a, installed[a.appId] || installed[a.packageId] || null, removedIds);
            if (state === 'update') {
                var have = installed[a.appId] || installed[a.packageId];
                result.push({file: a.file, appId: a.appId, packageId: a.packageId, name: a.name, from: have.version, to: a.version,
                    size: a.size, flags: a.flags, adult: a.adult, certLevel: a.certLevel});
            }
        });
        return {ready: true, updates: result, installedCount: Object.keys(self.ledger).length};
    });
};
// The picture next to the app: the catalog's icon, cached on the TV, and only after its checksum matched.
Catalog.prototype.icon = function (file) {
    var self = this, entry = null;
    if (this.snapshot) this.snapshot.apps.forEach(function (a) { if (a.file === file) entry = a; });
    if (!entry || !entry.icon) fail('the catalog has no icon for that app', 'no-icon', 404);
    var name = (entry.iconDigest || sha256(Buffer.from(entry.icon, 'utf8'))).slice(0, 40);
    var ext = /\.([A-Za-z0-9]+)$/.exec(entry.icon);
    var target = path.join(this.icons, name + (ext && ext[1].length <= 4 ? '.' + ext[1].toLowerCase().replace(SAFE_NAME_RE, '') : '.png'));
    return readText(target).then(function (buf) {
        if (!buf.length) throw new Error('empty icon cache');
        return {buffer: buf, type: /\.png$/i.test(target) ? 'image/png' : 'image/jpeg', cached: true};
    }).catch(function () {
        return self.fetch(entry.icon, MAX_ICON).then(function (r) {
            var got = sha256(r.body);
            if (entry.iconDigest && got !== entry.iconDigest) fail('the icon did not match the catalog checksum', 'bad-icon', 502);
            mkdirp(self.icons);
            return self._trimIconCache().then(function () {
                return writeText(target, r.body).then(function () { return {buffer: r.body, type: /\.png$/i.test(target) ? 'image/png' : 'image/jpeg', cached: false}; },
                    function () { return {buffer: r.body, type: /\.png$/i.test(target) ? 'image/png' : 'image/jpeg', cached: false}; });
            });
        });
    });
};
// Icons are nice to look at and not worth filling a nearly full /opt with: keep the cache under a few megabytes.
Catalog.prototype._trimIconCache = function () {
    var dir = this.icons;
    return new Promise(function (resolve) {
        fs.readdir(dir, function (e, names) {
            if (e || !names.length) return resolve(false);
            var left = names.length, total = 0, sizes = [];
            names.forEach(function (n) {
                statSize(path.join(dir, n)).then(function (s) {
                    total += s; sizes.push({name: n, size: s});
                    if (!--left) resolve({total: total, sizes: sizes});
                });
            });
        });
    }).then(function (stat) {
        if (!stat || stat.total <= MAX_ICON_CACHE_BYTES) return false;
        stat.sizes.sort(function (a, b) { return a.size - b.size; });
        var want = stat.total, left = [];
        for (var i = 0; i < stat.sizes.length && want > MAX_ICON_CACHE_BYTES * 0.8; i++) { want -= stat.sizes[i].size; left.push(stat.sizes[i].name); }
        return Promise.all(left.map(function (n) { return new Promise(function (res) { fs.unlink(path.join(dir, n), function () { res(true); }); }); }));
    });
};
Catalog.prototype.freeBytes = function () {
    var self = this;
    if (!this.execute) return Promise.resolve(null);
    return Promise.resolve(this.execute('df -kP "' + this.stage + '" 2>/dev/null | awk \'NR==2{print $2" "$4}\'', 8000)).then(function (r) {
        var out = String((r && (r.stdout || r.output)) || '');
        var m = DF_RE.exec(out);
        return m ? Number(m[2]) * 1024 : null;
    }, function () { return null; });
};
// The gate before anything is downloaded. Each refusal says what would have to change, because the TV would only
// say so later and in a language of its own.
Catalog.prototype.preflight = function (entry, options) {
    options = options || {};
    var notes = [];
    if (entry.unusable) fail('this catalog entry cannot be installed: ' + entry.unusable, 'unusable', 409);
    if (entry.kind !== 'wgt') fail('a .' + entry.kind + ' package cannot be installed by Vetro; Apps2Samsung installs those', 'not-wgt', 409);
    if (entry.size && entry.size > MAX_PACKAGE) {
        fail('this package is ' + Math.round(entry.size / 1048576) + ' MB, over the ' + Math.round(MAX_PACKAGE / 1048576) +
            ' MB Vetro will put through; install it with Apps2Samsung', 'too-large', 409);
    }
    var removed = (this.snapshot && this.snapshot.removed || []).filter(function (r) {
        return r.packageIds.indexOf(entry.packageId) >= 0 || r.appIds.indexOf(entry.appId) >= 0;
    });
    if (removed.length) fail('the catalog removed ' + entry.name + (removed[0].reason ? ' (' + removed[0].reason + ')' : '') + '; it is not offered', 'removed', 409);
    if (entry.adult && !this.prefs.showAdult) fail('this app is marked for adults; switch that under Catalog settings first', 'adult', 409);
    if (entry.beta && !options.allowBeta && !this.prefs.showBeta) fail('this is a beta release; confirm that you want it', 'beta', 409);
    if (entry.flags.indexOf('root') >= 0 && !options.confirmRoot) fail(entry.name + ' asks for root access on the TV; confirm that', 'needs-root', 409);
    if (!this.tvVersion) notes.push('the Tizen version of this TV was not known, so required_version was not checked');
    else if (versionAtLeast(this.tvChecked, entry.requiredVersion) === false) {
        fail(entry.name + ' asks for Tizen ' + entry.requiredVersion + ', this TV runs ' + this.tvChecked, 'needs-newer-tv', 409);
    }
    var vault = this.certs.status();
    if (!vault.configured) fail('no signing certificate on this TV: add an author and a distributor profile first', 'no-certificate', 409);
    if (vault.blocking.length) fail('the signing profile cannot be used: ' + vault.blocking.join('; '), 'bad-certificate', 409);
    if (entry.certLevel === 'partner' && vault.distributor && vault.distributor.level !== 'partner') {
        fail(entry.name + ' is published for a partner certificate; the profile here is ' + (vault.distributor.level || 'not a partner level'), 'wrong-cert-level', 409);
    }
    return {notes: notes, vault: vault};
};
// The optional values a catalog entry asks for (API keys and such) are written into one file of the package before it
// is signed, the way the catalog describes them in `user_settings`. An answer that does not fit the pattern is
// refused, and a package whose place to write is not there is refused rather than half-configured.
Catalog.prototype.applySettings = function (buffer, entry, values) {
    var spec = entry.userSettings;
    if (!spec || !spec.fields || !spec.fields.length) return buffer;
    values = values || {};
    var given = Object.keys(values);
    if (!given.length) return buffer;
    var entries = wgt.readEntries(buffer), target = null, name = String(spec.file || '');
    if (!name || DOT_DOT_RE.test(name) || /^\//.test(name)) fail('the catalog names an unsafe file to configure', 'bad-settings', 409);
    entries.forEach(function (e) { if (e.name === name) target = e; });
    if (!target) fail('the package has no ' + name + ' to put those values in', 'bad-settings', 409);
    var text = target.data.toString('utf8'), changed = 0;
    spec.fields.forEach(function (field) {
        var value = values[field.key];
        if (value === undefined || value === null || value === '') {
            if (field.required) fail(field.label + ' is required by this app', 'bad-settings', 409);
            return;
        }
        value = String(value).replace(/^\s+|\s+$/g, '');
        if (field.pattern && !(new RegExp(field.pattern).test(value))) fail((field.label || field.key) + ' does not look right', 'bad-settings', 409);
        if (value.length > 256 || /[<>&]/.test(value)) fail((field.label || field.key) + ' is not usable here', 'bad-settings', 409);
        if (!field.find || text.indexOf(field.find) < 0) fail('the package does not have the place this app expects for ' + (field.key || field.label), 'bad-settings', 409);
        text = text.split(field.find).join(String(field.replace || '').replace(/\{value\}/g, value));
        changed++;
    });
    if (!changed) return buffer;
    var rebuilt = entries.map(function (e) {
        return {name: e.name, data: e.name === name ? Buffer.from(text, 'utf8') : e.data, store: e.store};
    });
    return wgt.build(rebuilt);
};
Catalog.prototype._job = function (entry, stage, percent, notes, error) {
    this.job = {file: entry.file, name: entry.name, packageId: entry.packageId, appId: entry.appId, stage: stage,
        percent: percent, notes: notes || [], error: error || null, startedAt: this.job ? this.job.startedAt : Date.now(),
        updatedAt: Date.now(), queued: this.queue.length};
    return this.job;
};
// One install, start to finish. Every step that can say no does so before the next one starts, so a package is never
// signed and handed to the TV after something about it was already wrong.
Catalog.prototype.install = function (file, options) {
    if (this.job || this.queue.length) return Promise.reject(error('an install is already running on this TV', 'busy', 409));
    return this._install(file, options);
};
Catalog.prototype._install = function (file, options) {
    var self = this;
    options = options || {};
    var entry = null;
    if (this.snapshot) this.snapshot.apps.forEach(function (a) { if (a.file === file) entry = a; });
    if (!entry) return Promise.reject(error('that app is not in the catalog', 'not-found', 404));
    var gate, stagePath = null, signed = null;
    try {
        gate = this.preflight(entry, options);
    } catch (e) { return Promise.reject(e); }
    this._job(entry, 'check', 5, gate.notes.slice());
    return this.checkVersions().then(function () { return self.freeBytes(); }).then(function (free) {
        if (free !== null && entry.size && free < entry.size + DISK_MARGIN) {
            fail('not enough room left on the TV for ' + entry.name + ': ' + Math.round(free / 1048576) + ' MB free, ' +
                Math.round((entry.size + DISK_MARGIN) / 1048576) + ' MB wanted. Vetro › Storage can clear what installs left behind.', 'no-space', 507);
        }
        if (free !== null) self.job.notes.push(Math.round(free / 1048576) + ' MB free on the TV');
        self._job(entry, 'download', 20, self.job.notes);
        return self.fetch(entry.url, MAX_PACKAGE);
    }).then(function (r) {
        var got = sha256(r.body);
        if (r.tls === 'insecure') self.job.notes.push('the TV could not verify the download site; the checksum below is what proves the file');
        if (entry.size && r.body.length !== entry.size) fail('the download is ' + r.body.length + ' bytes, the catalog promised ' + entry.size, 'bad-size', 502);
        if (got !== entry.digest) fail('the downloaded file does not match the catalog checksum', 'bad-digest', 502);
        self.job.notes.push('checksum ' + got.slice(0, 12) + ' matches the signed catalog');
        self._job(entry, 'open', 32, self.job.notes);
        return packageInfo.fromBuffer(r.body).then(function (info) {
            if (info.packageId !== entry.packageId) {
                fail('the package inside says it is ' + info.packageId + ', the catalog says ' + entry.packageId, 'bad-package', 502);
            }
            return self.applySettings(r.body, entry, options.settings);
        });
    }).then(function (body) {
        self._job(entry, 'sign', 45, self.job.notes);
        var profile = self.certs.read();
        var out = tizenSign.sign(body, profile);
        signed = out.buffer;
        var check = tizenSign.verify(signed);
        if (!check.author.ok || !check.distributor.ok) {
            fail('Vetro signed the package but could not check its own signature: ' +
                (check.author.error || check.distributor.error || 'a file inside changed'), 'bad-signature', 500);
        }
        mkdirp(self.stage);
        stagePath = path.join(self.stage, safeName(entry.file));
        if (!/\.wgt$/i.test(stagePath)) stagePath += '.wgt';
        // The same rule the installer call applies (package-info.js, rooting/service/platform.js): an absolute path,
        // plain characters, ending in .wgt. A work folder with odd characters in it fails here instead of at the TV.
        // A Windows test folder is a drive path, and no TV installer is involved there, so the check is a TV check.
        if (!/^[A-Za-z]:[\\/]/.test(self.stage) && !TV_PATH_RE.test(stagePath)) {
            fail('the staging folder cannot hold a package the TV can install from', 'bad-stage', 500);
        }
        return writeText(stagePath, signed).then(function () { return stagePath; });
    }).then(function (pathOnTv) {
        if (!self.submitInstall) fail('this Vetro has no way to reach the TV installer', 'no-installer', 503);
        self._job(entry, 'install', 60, self.job.notes);
        return Promise.resolve(self.submitInstall(entry.packageId, pathOnTv)).then(function (r) {
            self._job(entry, 'verify', 85, self.job.notes.concat(['submitted to the TV installer']));
            return r;
        });
    }).then(function () {
        // The installer's own answer is not a verdict, so the package list is read back: an app only counts as
        // installed when the TV now shows it at the version the catalog named.
        if (self.invalidate) self.invalidate();
        return self.installedIndex(true).then(function (installed) {
            var row = installed[entry.appId] || installed[entry.packageId] || null;
            if (!row) fail('the TV did not take ' + entry.name + ': it is not in the app list afterwards. The installer said nothing else.', 'not-installed', 502);
            if (entry.version && row.version && row.version !== entry.version) {
                self.job.notes.push('the TV reports version ' + row.version + ', the catalog named ' + entry.version);
            }
            var now = Date.now();
            var rec = self.ledger[entry.appId || entry.packageId] || {at: now, updates: []};
            rec.file = entry.file; rec.packageId = entry.packageId; rec.name = entry.name; rec.version = row.version || entry.version;
            rec.updatedAt = now; rec.at = rec.at || now; rec.tag = entry.tag;
            self.ledger[entry.appId || entry.packageId] = rec;
            return self.saveLedger().then(function () { return row; });
        });
    }).then(function (row) {
        self._job(entry, 'done', 100, self.job.notes, null);
        self.job.ok = true; self.job.verified = true; self.job.version = row && row.version || null;
        return {ok: true, name: entry.name, packageId: entry.packageId, version: row && row.version || entry.version, verified: true, notes: self.job.notes};
    }).catch(function (e) {
        var message = self._explain(e, entry);
        self._job(entry, 'failed', self.job ? self.job.percent : 0, self.job ? self.job.notes : [], message);
        self.job.code = e.code || 'install-failed';
        self.lastError = message;
        self.lastErrorCode = e.code || 'install-failed';
        var err = new Error(message);
        err.statusCode = e.statusCode || 502; err.code = e.code || 'install-failed'; err.cause = (e && e.message) || '';
        return Promise.reject(err);
    }).then(function (result) {
        return (stagePath ? rmrf(stagePath).then(function () { return result; }) : Promise.resolve(result));
    });
};
// The installer answers in its own codes; translate the two that users actually hit.
Catalog.prototype._explain = function (e, entry) {
    var text = String((e && e.message) || e || '');
    if (/118,\s*-12|118012/.test(text)) {
        return entry.name + ' is already installed with a different certificate, so the TV refuses this one. Remove that app first (Vetro › Apps and processes), then install again here; the app data of the old copy is lost.';
    }
    if (/118,\s*-19/.test(text)) {
        return 'This TV is too old for ' + entry.name + ': the package asks for a newer Tizen than this set runs.';
    }
    if (/the file is NOT signed/.test(text)) return 'The TV refused the package as unsigned: the signing profile did not produce a signature it accepts.';
    return text;
};
// The update queue: one at a time, because the TV's installer is single-threaded and a failure should not lose the rest.
Catalog.prototype.installMany = function (files) {
    var self = this;
    if (this.job || this.queue.length) return Promise.reject(error('an install is already running on this TV', 'busy', 409));
    this.queue = (files || []).slice(0, 40);
    this.results = [];
    if (!this.queue.length) return Promise.resolve({ok: true, results: []});
    var run = function () {
        var file = self.queue.shift();
        if (!file) return Promise.resolve(self.results);
        return self._install(file, {allowBeta: true}).then(function (r) {
            self.results.push({file: file, ok: true, name: r.name, version: r.version});
        }, function (e) {
            self.results.push({file: file, ok: false, error: e.message});
        }).then(function () {
            if (self.job) self.job.stage = 'queued';
            return run();
        });
    };
    return run().then(function (results) { self.queue = []; return {ok: results.every(function (r) { return r.ok; }), results: results}; });
};
Catalog.prototype.jobState = function () {
    if (!this.job) return {running: false, queued: 0, results: this.results.slice(-12)};
    var job = {};
    Object.keys(this.job).forEach(function (k) { job[k] = this.job[k]; }, this);
    job.running = this.job.stage !== 'done' && this.job.stage !== 'failed';
    job.results = this.results.slice(-12);
    return job;
};
Catalog.prototype.status = function () {
    var snap = this.snapshot;
    return {ready: !!snap, apps: snap ? snap.apps.length : 0, removed: snap ? snap.removed.length : 0,
        tag: snap ? snap.tag : null, generatedAt: snap ? snap.generatedAt : null, savedAt: snap ? snap.savedAt : null,
        stale: snap ? (Date.now() - (snap.generatedAt || snap.savedAt) > STALE_AFTER) : true,
        installed: Object.keys(this.ledger).length, running: this.busy(), job: this.jobState(),
        lastError: this.lastError, lastErrorCode: this.lastErrorCode, lastFetch: this.lastFetch, prefs: this.prefs,
        certificate: this.certs.status(Date.now()), tvVersion: this.tvChecked || null, maxPackage: MAX_PACKAGE};
};

module.exports = {Catalog: Catalog, fetchUrl: fetchUrl, fetchVerified: fetchVerified, tlsFailure: tlsFailure,
    versionAtLeast: versionAtLeast, safeName: safeName, repoUrl: repoUrl, digestHex: digestHex,
    MAX_PACKAGE: MAX_PACKAGE, MAX_SNAPSHOT: MAX_SNAPSHOT, CACHE_TTL: CACHE_TTL, STALE_AFTER: STALE_AFTER};
