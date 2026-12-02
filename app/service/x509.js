'use strict';
// Just enough X.509 to read a signing certificate: when it is valid, who issued it, which TV it names, and its
// public key as PEM for crypto.createVerify. Node's X509Certificate only exists from Node 15 on, and the service runs
// on Node 4.4 (Tizen 5.5) as well, so this reads the DER itself — a DER walk of about the fields the dashboard shows
// before Vetro signs anything with the certificate (cert-vault.js).
//
// What a Tizen signing certificate holds, read out of Vetro's own signed 0.7.3 package (2026-12-02): the subject is
// CN=TizenSDK with the owner's e-mail, the issuer is "CN=VD DEVELOPER Partner CA Class, …" for a Partner profile
// ("… Public CA Class" for a Public one), and the subjectAltName carries URN:tizen:deviceid=<the TV's DUID> — which
// is what binds a distributor certificate to one TV. Nothing here is parsed for trust: Vetro never decides to install
// a package because a certificate looks good; it shows what it found and the TV's own installer has the last word.
// ES5 on purpose (Node 4.4).

// Regular expressions compiled once at module load, not on every call.
var PEM_CERT_RE = /-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----/;
var COMMON_NAME = [0x06, 0x03, 0x55, 0x04, 0x03];        // OBJECT IDENTIFIER 2.5.4.3
var SUBJECT_ALT_NAME = [0x06, 0x03, 0x55, 0x1d, 0x11];   // OBJECT IDENTIFIER 2.5.29.17
var URI_NAME = 0x86;                                    // GeneralName uniformResourceIdentifier
var GENERAL_NAMES_OID = [0x30];                         // the SAN value is a SEQUENCE of GeneralName
var SEQUENCE = 0x30, INTEGER = 0x02, CONTEXT0 = 0xa0, CONTEXT3 = 0xa3;

function fail(message, code) { var e = new Error(message); if (code) e.code = code; throw e; }

// One TLV: {tag, start (the tag byte), contentStart (the first content byte), end (after the content),
// next (after the element)}. Only definite lengths, which is what certificates use.
function read(der, at) {
    if (at >= der.length) fail('truncated certificate');
    var tag = der[at], len = der[at + 1], head = at + 2;
    if (len === 0x80) fail('unsupported certificate encoding');
    if (len & 0x80) {
        var n = len & 0x7f;
        if (!n || n > 4) fail('unsupported certificate length');
        len = 0;
        for (var i = 0; i < n; i++) len = len * 256 + der[head++];
    }
    if (head + len > der.length) fail('truncated certificate');
    return {tag: tag, start: at, contentStart: head, end: head + len, next: head + len, content: der.slice(head, head + len)};
}
function children(der, from, to) {
    var out = [];
    for (var at = from; at < to;) { var n = read(der, at); if (n.next <= at) fail('cannot walk the certificate'); out.push(n); at = n.next; }
    return out;
}
function indexOfBytes(der, bytes, from) {
    outer: for (var i = from || 0; i + bytes.length <= der.length; i++) {
        for (var j = 0; j < bytes.length; j++) if (der[i + j] !== bytes[j]) continue outer;
        return i;
    }
    return -1;
}
// The first CN in a Name (or anywhere): RDNSequence is built of set/sequence/sequence elements, so scanning for the
// CN object identifier and taking the string that follows it needs no full parse of the DN.
function commonName(der, at, to) {
    var at2 = indexOfBytes(der, COMMON_NAME, at);
    if (at2 < 0 || at2 >= to) return '';
    var s = read(der, at2 + COMMON_NAME.length);
    return s.content.toString('utf8');
}
// UTCTime "YYMMDDHHMMSSZ" (RFC 5280: 0..49 is 20YY, 50..99 is 19YY) and GeneralizedTime "YYYYMMDDHHMMSSZ".
function parseTime(el) {
    var t = el.content.toString('ascii').replace(/Z$/, '');
    var m = /^(\d{2}|\d{4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)/.exec(t);
    if (!m) return null;
    var y = m[1].length === 2 ? (+m[1] <= 49 ? 2000 + (+m[1]) : 1900 + (+m[1])) : +m[1];
    return Date.UTC(y, +m[2] - 1, +m[3], +m[4], +m[5], +m[6]);
}
function sanStrings(der) {
    var at = indexOfBytes(der, SUBJECT_ALT_NAME);
    if (at < 0) return [];
    var octet = read(der, at + SUBJECT_ALT_NAME.length);      // the extension's OCTET STRING
    var seq = read(octet.content, 0);
    if (seq.tag !== SEQUENCE) return [];
    var out = [];
    children(octet.content, seq.contentStart, seq.end).forEach(function (name) {
        if (name.tag === URI_NAME) out.push(name.content.toString('utf8'));
    });
    return out;
}

// PEM text (one CERTIFICATE block) -> {subject, issuer, cnSubject, cnIssuer, notBefore, notAfter, san, publicPem, der, level}.
// `level` is what the issuing CA says the profile may do: 'partner' for the Samsung Partner CA, 'public' for the Public
// one, null for anything else (a profile a user made themself), which Vetro treats as Public like the catalog spec asks.
function parsePem(text) {
    var m = PEM_CERT_RE.exec(String(text || ''));
    if (!m) fail('not a PEM certificate', 'bad-pem');
    var der = Buffer.from(m[1].replace(/[^A-Za-z0-9+/=]/g, ''), 'base64');
    var cert = read(der, 0);
    if (cert.tag !== SEQUENCE) fail('not a certificate');
    var tbs = read(cert.content, 0);
    if (tbs.tag !== SEQUENCE) fail('cannot read the certificate body');
    var items = children(cert.content, tbs.contentStart, tbs.end);
    // In order: [0] version, serialNumber, signature AlgorithmIdentifier, issuer, validity, subject,
    // subjectPublicKeyInfo, then the extensions. An X.509 v1 certificate simply leaves the version out.
    var v = items[0] && items[0].tag === CONTEXT0 ? 1 : 0;
    if (items.length < v + 6) fail('certificate is missing its public key');
    var issuer = items[v + 2], validity = items[v + 3], subject = items[v + 4], spki = items[v + 5];
    var times = children(cert.content, validity.contentStart, validity.end);
    var publicPem = '-----BEGIN PUBLIC KEY-----\n' +
        cert.content.slice(spki.start, spki.end).toString('base64').replace(/(.{64})/g, '$1\n').replace(/\n$/, '') + '\n-----END PUBLIC KEY-----\n';
    var issuerCn = commonName(cert.content, issuer.start, issuer.end);
    var san = sanStrings(cert.content);
    var device = san.map(function (s) { var m2 = /^URN:tizen:deviceid=(.+)$/i.exec(s); return m2 ? m2[1] : null; }).filter(Boolean)[0] || null;
    return {
        der: der, cnSubject: commonName(cert.content, subject.start, subject.end),
        cnIssuer: issuerCn, notBefore: times.length ? parseTime(times[0]) : null, notAfter: times.length > 1 ? parseTime(times[1]) : null,
        san: san, deviceId: device, publicPem: publicPem,
        level: /partner/i.test(issuerCn) ? 'partner' : /public/i.test(issuerCn) ? 'public' : null
    };
}

module.exports = {parsePem: parsePem, read: read, children: children, sanStrings: sanStrings};
