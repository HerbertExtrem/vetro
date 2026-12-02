'use strict';
// The signing certificates a catalog install needs, kept on the TV so Vetro can sign a package it downloaded itself.
// A Samsung TV only installs a signed package and only updates it with the same author certificate, so Vetro cannot
// install from the community catalog without these — and the community catalog ships its files unsigned (see
// tizen-sign.js and app/docs/APP-CATALOG.md).
//
// What is stored is the user's own profile, in five files under the Vetro work folder: author.key.pem,
// author.chain.pem, distributor.key.pem, distributor.chain.pem and meta.json, written 0600. The private keys stay in
// those files and never leave the TV: status() answers what the certificate is (its name, level, expiry, the TV it
// names), never what the key is, and no route sends key bytes to the browser — the browser sends them once, and the
// answer only confirms what was read. Losing the profile matters more than usual: an app installed with it can only be
// updated with it, so *Remove* says that too.
//
// ES5 on purpose (Node 4.4 on the TV). No npm modules, no PKCS#12: PEM in, PEM out, because Node reads PEM keys and
// the service ships no ASN.1 library (x509.js is Vetro's own, for reading certificates only).
var fs = require('fs');
var path = require('path');
var crypto = require('crypto');
var x509 = require('./x509.js');
// Regular expressions compiled once at module load, not on every call.
var PEM_PRIVATE_RE = /-----BEGIN (?:RSA )?PRIVATE KEY-----/;
var ENCRYPTED_RE = /ENCRYPTED PRIVATE KEY|Proc-Type:\s*4,ENCRYPTED|DEK-Info:/;
var PEM_CERT_RE = /-----BEGIN CERTIFICATE-----/;
var FILE_RE = /^[a-z]+\.(key|chain)\.pem$/;
var MAX_PEM = 64 * 1024;
var DAY = 86400000;
var ROLES = ['author', 'distributor'];
var FILES = {author: ['author.key.pem', 'author.chain.pem'], distributor: ['distributor.key.pem', 'distributor.chain.pem']};

function fail(message, code) { var e = new Error(message); if (code) e.code = code; throw e; }
function mkdirp(dir) {
    if (fs.existsSync(dir)) return;
    mkdirp(path.dirname(dir));
    try { fs.mkdirSync(dir); } catch (e) { if (!fs.existsSync(dir)) throw e; }
}
// Private material: 0600 from the start, and written through a name in the same folder so a reader never sees half a file.
// (parseInt, not a literal: strict mode refuses 0600 and Node 4.4 cannot parse 0o600.)
var MODE_PRIVATE = parseInt('600', 8);
function writePrivate(file, text) {
    var temp = file + '.new';
    fs.writeFileSync(temp, text, {mode: MODE_PRIVATE});
    try { fs.chmodSync(temp, MODE_PRIVATE); } catch (e) {}
    fs.renameSync(temp, file);
    try { fs.chmodSync(file, MODE_PRIVATE); } catch (e) {}
}
function readIf(file) { try { return fs.readFileSync(file, 'utf8'); } catch (e) { return null; } }

// What a certificate block is worth showing: who it is, who issued it, how long it is good for, which TV it names.
function describe(pemText, now) {
    if (!pemText) return null;
    var info;
    try { info = x509.parsePem(pemText); } catch (e) { return {error: e.message}; }
    var left = info.notAfter ? Math.round((info.notAfter - (now || Date.now())) / DAY) : null;
    return {cn: info.cnSubject || null, issuer: info.cnIssuer || null, level: info.level,
        notBefore: info.notBefore || null, notAfter: info.notAfter || null, daysLeft: left,
        expired: left !== null && left < 0, expiringSoon: left !== null && left >= 0 && left <= 30,
        deviceId: info.deviceId};
}
// The key must be a PEM RSA key that is not password protected: Node reads PEM, and the service has no PKCS#8 decoder
// for an encrypted one.
function checkKey(text) {
    if (typeof text !== 'string' || !text.length) fail('the private key is missing', 'no-key');
    if (Buffer.byteLength(text, 'utf8') > MAX_PEM) fail('the private key file is too large', 'bad-key');
    if (ENCRYPTED_RE.test(text)) fail('the private key is still password protected: export it without a password', 'encrypted-key');
    if (!PEM_PRIVATE_RE.test(text)) fail('expected a PEM private key', 'bad-key');
    try { crypto.createSign('RSA-SHA512').update('vetro').sign(text); }
    catch (e) { fail('the private key cannot sign: ' + (e && e.message || e), 'bad-key'); }
}
function checkChain(text) {
    if (typeof text !== 'string' || !PEM_CERT_RE.test(text)) fail('expected a PEM certificate', 'bad-certificate');
    if (Buffer.byteLength(text, 'utf8') > MAX_PEM) fail('the certificate is too large', 'bad-certificate');
    return describe(text, Date.now());
}

function Vault(workDir) {
    if (!workDir) fail('a work folder is needed', 'no-work-dir');
    this.dir = path.join(workDir, 'certificates');
}
Vault.prototype._file = function (name) {
    if (!FILE_RE.test(name)) fail('unknown certificate file', 'bad-name');
    return path.join(this.dir, name);
};
// What the dashboard shows. `{configured: false}` with a reason is the normal state before a profile was imported.
Vault.prototype.status = function (now) {
    var self = this, out = {configured: false, stored: false, author: null, distributor: null, folder: this.dir};
    var have = ROLES.every(function (role) { return FILES[role].every(function (f) { return fs.existsSync(path.join(self.dir, f)); }); });
    out.stored = have;
    if (!have) {
        out.reason = fs.existsSync(this.dir) ? 'incomplete: both an author and a distributor certificate are needed'
            : 'no certificate on this TV yet';
        return out;
    }
    out.configured = true;
    out.author = describe(readIf(path.join(this.dir, 'author.chain.pem')), now);
    out.distributor = describe(readIf(path.join(this.dir, 'distributor.chain.pem')), now);
    out.blocking = [];
    ['author', 'distributor'].forEach(function (role) {
        var c = out[role];
        if (!c) return;
        if (c.error) out.blocking.push(role + ': ' + c.error);
        else if (c.expired) out.blocking.push(role + ' certificate expired ' + new Date(c.notAfter).toISOString().slice(0, 10));
    });
    out.partner = !!(out.distributor && out.distributor.level === 'partner');
    return out;
};
// The profile as tizen-sign.js wants it. Only the signer calls this; it is never part of an HTTP answer.
Vault.prototype.read = function () {
    var out = {};
    for (var i = 0; i < ROLES.length; i++) {
        var role = ROLES[i];
        out[role] = {key: readIf(this._file(FILES[role][0])), certificate: readIf(this._file(FILES[role][1]))};
    }
    return out;
};
// A whole profile at once: an author certificate and key, and a distributor certificate and key. A profile that does
// not pass is never written, so a failed import cannot leave the TV half-configured.
Vault.prototype.import = function (profile) {
    var self = this;
    if (!profile || typeof profile !== 'object') fail('expected an author and a distributor certificate', 'bad-profile');
    var prepared = {}, shown = {};
    ROLES.forEach(function (role) {
        var part = profile[role] || {};
        var chain = part.certificate, key = part.key;
        if (typeof chain !== 'string' || !chain.trim()) fail(role + ': the certificate is missing', 'bad-profile');
        if (typeof key !== 'string' || !key.trim()) fail(role + ': the private key is missing', 'bad-profile');
        checkKey(key);
        shown[role] = checkChain(chain);
        prepared[role] = {key: key, chain: chain};
    });
    var both = [shown.author, shown.distributor].filter(function (c) { return c && !c.error; });
    if (both.some(function (c) { return c.expired; })) fail('the profile has expired; renew it in Tizen Studio or Apps2Samsung first', 'expired');
    mkdirp(this.dir);
    ROLES.forEach(function (role) {
        writePrivate(self._file(FILES[role][0]), prepared[role].key);
        writePrivate(self._file(FILES[role][1]), prepared[role].chain);
    });
    var meta = {importedAt: Date.now(), author: shown.author, distributor: shown.distributor};
    fs.writeFileSync(path.join(this.dir, 'meta.json'), JSON.stringify(meta, null, 1) + '\n');
    return {ok: true, author: shown.author, distributor: shown.distributor};
};
// Removing the profile does not remove anything installed with it, and those apps can no longer be updated from here:
// the caller confirms that, and the text says so.
Vault.prototype.remove = function () {
    var self = this, left = [];
    ROLES.forEach(function (role) {
        FILES[role].forEach(function (f) {
            var file = path.join(self.dir, f);
            try { fs.unlinkSync(file); } catch (e) { if (fs.existsSync(file)) left.push(f); }
        });
    });
    try { fs.unlinkSync(path.join(this.dir, 'meta.json')); } catch (e) {}
    return {ok: !left.length, left: left};
};

module.exports = {Vault: Vault, describe: describe, checkKey: checkKey, checkChain: checkChain, MODE_PRIVATE: MODE_PRIVATE};
