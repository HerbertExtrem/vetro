'use strict';
// Throwaway Tizen signing certificates for the catalog tests, made here so no key material of anyone is committed and
// no test depends on a fixture that can expire: a small CA whose names look like Samsung's ("… Public CA Class",
// "… Partner CA Class", which is how cert-vault.js learns the level), an author certificate, and a distributor
// certificate carrying the subjectAltName a real one holds (URN:tizen:packageid= and URN:tizen:deviceid=…).
//
// A minimal X.509 writer (DER by hand, RSA-SHA256), because Node can read certificates but cannot make them, and the
// service runs on a Node 4.4 TV where nothing can. Not security code: the certificates are only ever used by tests
// under app/tests, and app/tests/x509.test.cjs asks Node's own X509Certificate to parse what comes out of here.

var crypto = require('crypto');

function length(n) {
    if (n < 0x80) return Buffer.from([n]);
    if (n < 0x100) return Buffer.from([0x81, n]);
    return Buffer.from([0x82, (n >> 8) & 0xff, n & 0xff]);
}
function tlv(tag, content) { return Buffer.concat([Buffer.from([tag]), length(content.length), content]); }
function sequence() { return tlv(0x30, Buffer.concat(Array.prototype.slice.call(arguments))); }
function setOf() { return tlv(0x31, Buffer.concat(Array.prototype.slice.call(arguments))); }
function context(n, content) { return tlv(0xa0 | n, content); }
function octetString(b) { return tlv(0x04, b); }
function bitString(b) { return tlv(0x03, Buffer.concat([Buffer.from([0]), b])); }
function utf8(s) { return tlv(0x0c, Buffer.from(s, 'utf8')); }
function printable(s) { return tlv(0x13, Buffer.from(s, 'ascii')); }
function integer(bytes) {
    var b = Buffer.isBuffer(bytes) ? bytes : Buffer.from([bytes]);
    if (!b.length || (b[0] & 0x80)) b = Buffer.concat([Buffer.from([0]), b]);
    return tlv(0x02, b);
}
function oid(text) {
    var parts = String(text).split('.').map(Number), first = 40 * parts[0] + parts[1], out = [first];
    for (var i = 2; i < parts.length; i++) {
        var v = parts[i], chunk = [v & 0x7f];
        while ((v = v >> 7)) chunk.unshift((v & 0x7f) | 0x80);
        out = out.concat(chunk);
    }
    return tlv(0x06, Buffer.from(out));
}
function name(cn, email) {
    var sets = [setOf(sequence(oid('2.5.4.3'), utf8(cn)))];
    if (email) sets.unshift(setOf(sequence(oid('1.2.840.113549.1.9.1'), utf8(email))));
    return sequence.apply(null, sets);
}
// UTCTime, the form certificates below 2050 use.
function utcTime(when) {
    function two(n) { return (n < 10 ? '0' : '') + n; }
    var d = new Date(when);
    return tlv(0x17, Buffer.from(two(d.getUTCFullYear() % 100) + two(d.getUTCMonth() + 1) + two(d.getUTCDate()) +
        two(d.getUTCHours()) + two(d.getUTCMinutes()) + two(d.getUTCSeconds()) + 'Z', 'ascii'));
}
function algorithm() { return sequence(oid('1.2.840.113549.1.1.11'), Buffer.from([0x05, 0x00])); }   // sha256RSA
function subjectAlternativeName(uris) {
    return sequence.apply(null, uris.map(function (u) { return tlv(0x86, Buffer.from(u, 'ascii')); }));
}
function pem(type, der) {
    var b64 = der.toString('base64').replace(/(.{64})/g, '$1\n');
    return '-----BEGIN ' + type + '-----\n' + (b64.endsWith('\n') ? b64 : b64 + '\n') + '-----END ' + type + '-----\n';
}

function boolean(v) { return tlv(0x01, Buffer.from([v ? 0xff : 0x00])); }
// A certificate signed by `issuer` (default: itself). The subject's key only goes into the SubjectPublicKeyInfo;
// `signingKey` is the one that signs the TBSCertificate.
function certificate(opts) {
    var subjectKey = opts.subjectPublicKey, issuerKey = opts.issuerKey || opts.subjectPublicKey;
    var notBefore = opts.notBefore || Date.now() - 86400000, notAfter = opts.notAfter || notBefore + 730 * 86400000;
    var extensions = [];
    if (opts.ca) extensions.push(sequence(oid('2.5.29.19'), Buffer.from([0x01, 0x01, 0xff]), octetString(sequence(boolean(true)))));
    if (opts.uris) extensions.push(sequence(oid('2.5.29.17'), octetString(subjectAlternativeName(opts.uris))));
    // The TBSCertificate content is built first and wrapped once: a DER length sits in front of the body, so an
    // extension cannot be appended to an already-wrapped sequence.
    var content = Buffer.concat([
        context(0, integer(Buffer.from([2]))),                          // v3: [0] EXPLICIT INTEGER, no inner sequence
        integer(Buffer.from(opts.serial || crypto.randomBytes(8))),
        algorithm(),
        name(opts.issuerCn, opts.issuerEmail),
        sequence(utcTime(notBefore), utcTime(notAfter)),
        name(opts.subjectCn, opts.subjectEmail),
        subjectKey.export({type: 'spki', format: 'der'})]);
    if (extensions.length) content = Buffer.concat([content, context(3, sequence.apply(null, extensions))]);
    var tbs = tlv(0x30, content);
    var signature = crypto.sign('RSA-SHA256', tbs, issuerKey);
    return sequence(tbs, algorithm(), bitString(signature));
}

// The three pieces a catalog install needs, as PEM text.
function keyPair() { return crypto.generateKeyPairSync('rsa', {modulusLength: 2048, publicExponent: 65537}); }
function profile(level, deviceId) {
    var ca = keyPair(), author = keyPair(), distributor = keyPair();
    var cnIssuer = 'VD DEVELOPER ' + level + ' CA Class (Vetro test)';
    var caCert = certificate({subjectPublicKey: ca.publicKey, issuerKey: ca.privateKey, issuerCn: cnIssuer, subjectCn: cnIssuer, ca: true, serial: Buffer.from([1, 2, 3])});
    var authorCert = certificate({subjectPublicKey: author.publicKey, issuerKey: ca.privateKey, issuerCn: cnIssuer,
        subjectCn: 'Vetro Test Author', subjectEmail: 'vetro-test@example.invalid', serial: Buffer.from([4, 5, 6])});
    var distributorCert = certificate({subjectPublicKey: distributor.publicKey, issuerKey: ca.privateKey, issuerCn: cnIssuer,
        subjectCn: 'TizenSDK', subjectEmail: 'vetro-test@example.invalid', serial: Buffer.from([7, 8, 9]),
        uris: ['URN:tizen:packageid=', 'URN:tizen:deviceid=' + deviceId]});
    return {
        ca: pem('CERTIFICATE', caCert),
        author: {key: pem('PRIVATE KEY', author.privateKey.export({type: 'pkcs8', format: 'der'})),
            certificate: pem('CERTIFICATE', authorCert), chain: pem('CERTIFICATE', authorCert) + pem('CERTIFICATE', caCert)},
        distributor: {key: pem('PRIVATE KEY', distributor.privateKey.export({type: 'pkcs8', format: 'der'})),
            certificate: pem('CERTIFICATE', distributorCert), chain: pem('CERTIFICATE', distributorCert) + pem('CERTIFICATE', caCert)}
    };
}

module.exports = {profile: profile, certificate: certificate, pem: pem, keyPair: keyPair,
    der: {tlv: tlv, sequence: sequence, oid: oid, name: name}};
