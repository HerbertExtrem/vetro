'use strict';
// app/service/cert-vault.js — the signing profile on the TV. The two rules the rest of the feature rests on: a
// profile that does not pass is never half-written, and no answer about the profile ever contains a private key.
const assert = require('assert').strict;
const fs = require('fs'), os = require('os'), path = require('path');
const vault = require('../service/cert-vault.js');
const sign = require('../service/tizen-sign.js');
const zip = require('../service/wgt-zip.js');
const fixtures = require('./catalog-test-certs.cjs');

function workDir() { return fs.mkdtempSync(path.join(os.tmpdir(), 'vetro-certs-')); }
const CONFIG = '<?xml version="1.0" encoding="UTF-8"?><widget xmlns:tizen="http://tizen.org/ns/widgets" xmlns="http://www.w3.org/ns/widgets" id="http://example.invalid" version="1"><tizen:application id="VaultPkg.App" package="VaultPkg" required_version="4.0"/><content src="index.html"/></widget>';

(async function () {
    const dir = workDir(), store = new vault.Vault(dir);

    let status = store.status();
    assert.equal(status.configured, false, 'a TV without a profile says so');
    assert.equal(status.stored, false, 'and says nothing is stored');
    assert.match(status.reason, /no certificate/, 'with a reason the page can show');

    const profile = fixtures.profile('Partner', 'VAULTTESTDUID');
    const imported = store.import({author: {key: profile.author.key, certificate: profile.author.chain},
        distributor: {key: profile.distributor.key, certificate: profile.distributor.chain}});
    assert.equal(imported.ok, true, 'a complete profile is accepted');
    assert.equal(imported.distributor.level, 'partner', 'the level the owner will see');

    status = store.status();
    assert.equal(status.configured, true, 'the profile is now ready');
    assert.equal(status.blocking.length, 0, 'nothing blocks an install');
    assert.equal(status.partner, true, 'a partner profile is recognised as partner');
    assert.equal(status.distributor.deviceId, 'VAULTTESTDUID', 'the page can show which TV the certificate names');
    assert.ok(status.author.daysLeft > 30 && !status.author.expired, 'the expiry is reported in whole days');
    // The answer a browser may see holds no key material, in any of its fields.
    const text = JSON.stringify(status);
    assert.doesNotMatch(text, /PRIVATE KEY/, 'no private key in the status');
    assert.doesNotMatch(text, /BEGIN CERTIFICATE/, 'not even the certificate text is echoed back');
    assert.ok(text.length < 2000, 'the status stays small enough to show on a TV screen');

    // The signer is the only reader of the keys, and it can do its job with what comes back.
    const signed = sign.sign(zip.build([{name: 'config.xml', data: Buffer.from(CONFIG, 'utf8')}, {name: 'index.html', data: Buffer.from('<html/>', 'utf8')}]), store.read());
    assert.equal(sign.verify(signed.buffer).author.signatureOk, true, 'the stored profile signs a package the verifier accepts');
    const files = fs.readdirSync(path.join(dir, 'certificates')).sort();
    assert.deepEqual(files, ['author.chain.pem', 'author.key.pem', 'distributor.chain.pem', 'distributor.key.pem', 'meta.json'], 'exactly the five files of a profile');
    if (process.platform !== 'win32') {
        const mode = fs.statSync(path.join(dir, 'certificates', 'author.key.pem')).mode & parseInt('777', 8);
        assert.equal(mode, parseInt('600', 8), 'the key on disk is readable by its owner only');
    }

    // A profile that is not usable never reaches the disk: a password-protected key, a missing half, an expired half.
    const second = new vault.Vault(workDir());
    assert.throws(() => second.import({author: {key: '-----BEGIN ENCRYPTED PRIVATE KEY-----\nabc\n-----END ENCRYPTED PRIVATE KEY-----\n', certificate: profile.author.chain},
        distributor: {key: profile.distributor.key, certificate: profile.distributor.chain}}), /password/, 'an encrypted key is refused with what to do about it');
    assert.equal(second.status().configured, false, 'and nothing was stored');
    assert.throws(() => second.import({author: {key: profile.author.key, certificate: profile.author.chain}}), /distributor/, 'a half profile is refused');
    assert.equal(second.status().stored, false, 'still nothing stored');
    // An expired certificate is refused before anything is written: a TV that installed with an expired profile gets
    // a refusal from the installer that is far harder to read.
    const expiredIssuer = fixtures.keyPair();
    const expiredCert = Buffer.from(fixtures.certificate({subjectPublicKey: fixtures.keyPair().publicKey, issuerKey: expiredIssuer.privateKey,
        issuerCn: 'VD DEVELOPER Partner CA Class (Vetro test)', subjectCn: 'TizenSDK',
        notBefore: Date.now() - 800 * 86400000, notAfter: Date.now() - 10 * 86400000})).toString('base64');
    const expiredPem = '-----BEGIN CERTIFICATE-----\n' + expiredCert.replace(/(.{64})/g, '$1\n') + '\n-----END CERTIFICATE-----\n';
    assert.throws(() => second.import({author: {key: profile.author.key, certificate: profile.author.chain},
        distributor: {key: profile.distributor.key, certificate: expiredPem}}), /expired/, 'an expired certificate is refused with what to do about it');
    assert.equal(second.status().configured, false, 'and nothing was stored');

    // Removing the profile leaves the apps installed with it where they are, and says so in the caller's hands.
    const removed = store.remove();
    assert.equal(removed.ok, true, 'the profile is removed');
    assert.equal(store.status().configured, false, 'the TV is back to needing a certificate');
    assert.deepEqual(store.read(), {author: {key: null, certificate: null}, distributor: {key: null, certificate: null}}, 'nothing is left to sign with');
    console.log('PASS cert vault: status without key material, complete profiles only, 0600 keys, encrypted and half profiles refused, removal clean');
})().catch(e => { console.error(e); process.exitCode = 1; });
