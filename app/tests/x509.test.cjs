'use strict';
// app/service/x509.js — what Vetro learns from a Tizen signing certificate, and what it refuses to learn. The
// certificates here are made for the test (app/tests/catalog-test-certs.cjs); Node's own X509 reader parses the same
// bytes, which is the check that the hand-written DER is real and not something only Vetro's reader accepts.
const assert = require('assert').strict;
const crypto = require('crypto');
const x509 = require('../service/x509.js');
const fixtures = require('./catalog-test-certs.cjs');

(async function () {
    const profile = fixtures.profile('Partner', 'TESTDUID42');
    const dist = x509.parsePem(profile.distributor.certificate);
    const nodeDist = new crypto.X509Certificate(profile.distributor.certificate);

    assert.equal(dist.cnSubject, 'TizenSDK', 'the distributor certificate is named for the SDK');
    assert.match(dist.cnIssuer, /VD DEVELOPER Partner CA Class/, 'the issuing CA is read');
    assert.equal(dist.level, 'partner', 'the level comes from the CA that issued it');
    assert.equal(dist.deviceId, 'TESTDUID42', 'the subjectAltName names the TV this certificate belongs to');
    assert.ok(dist.san.indexOf('URN:tizen:packageid=') >= 0, 'the package URN is kept as the catalog format gives it');
    assert.ok(dist.notAfter > Date.now(), 'the fixture is not expired');
    assert.ok(dist.notBefore < Date.now(), 'the fixture has started');
    // The public half is handed to Node's crypto as PEM, which is what the signature check needs.
    const key = crypto.createPublicKey(dist.publicPem);
    assert.equal(key.asymmetricKeyType, 'rsa', 'the public key inside the certificate is usable');

    const author = x509.parsePem(profile.author.certificate);
    assert.equal(author.cnSubject, 'Vetro Test Author', 'the author certificate is named for its owner');
    assert.equal(author.deviceId, null, 'an author certificate names no TV');
    assert.equal(author.level, 'partner', 'the same CA gives the same level');
    // A public CA is a different answer, and it is the reason a partner-only app cannot be installed with it.
    const publicProfile = fixtures.profile('Public', 'TESTDUID43');
    assert.equal(x509.parsePem(publicProfile.distributor.certificate).level, 'public', 'a public CA reads as public');

    // A chain is read as a chain: the first certificate is the one that signed the package.
    const chain = x509.parsePem(profile.distributor.chain);
    assert.equal(chain.cnSubject, 'TizenSDK', 'the chain begins with the certificate that matters');
    // Garbage stays garbage: nothing here trusts a certificate it cannot read.
    assert.throws(() => x509.parsePem('-----BEGIN CERTIFICATE-----\nnot base64 at all!\n-----END CERTIFICATE-----\n'), /base64|parse|certificate/, 'unreadable PEM is refused');
    assert.throws(() => x509.parsePem('-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA\n-----END PUBLIC KEY-----\n'), /certificate/, 'the wrong PEM kind is refused');
    console.log('PASS x509: names, level from the issuing CA, the TV a distributor certificate names, chain order, unreadable input refused');
})().catch(e => { console.error(e); process.exitCode = 1; });
