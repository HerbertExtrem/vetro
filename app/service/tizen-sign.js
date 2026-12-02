'use strict';
// Signing a WGT the way a Samsung TV expects it, so a package Vetro downloaded can be installed through the TV's own
// developer door (`vd_appinstall` / `wascmd`). A Samsung TV refuses an unsigned package, and it only updates a package
// with the author certificate it was installed with, so this is not optional for a catalog install (Apps2Samsung and
// TV-Store sign the same way; the community catalog ships its files unsigned on purpose).
//
// Two XML signatures go into the archive (names and shape read out of Vetro's own signed 0.7.3 package on 2026-12-02,
// the one that installs on real TVs — the same two files Tizen Studio writes):
//   author-signature.xml   Id="AuthorSignature",   role-author,      one <Reference> per file of the package
//   signature1.xml         Id="DistributorSignature", role-distributor, the same files plus author-signature.xml
// Each: SignedInfo (exc-c14n, rsa-sha512) with a sha512 DigestValue per file, files sorted by name; then SignatureValue,
// then KeyInfo/X509Data with the certificate chain, then the widgets-digsig properties object. The SignedInfo is signed
// over the exact bytes written: this template has no namespace prefixes to reorder, no inherited namespaces and no
// comments, so exclusive canonical XML of it is the text itself — no canonicaliser is needed, and that is also why the
// bytes must be written exactly as the reference writer does (no line breaks inside SignedInfo or SignatureValue, the
// base64 of a certificate broken at 64 columns with a line break before and after it).
//
// ES5 on purpose (Node 4.4 on the TV). Everything is synchronous: one pass per install over a file Vetro fetched itself.
var crypto = require('crypto');
var wgt = require('./wgt-zip.js');
var x509 = require('./x509.js');
// Regular expressions compiled once at module load, not on every call.
var PEM_CERT_RE = /-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----/g;
var XML_AMP_RE = /&/g, XML_LT_RE = /</g, XML_GT_RE = />/g, XML_QUOT_RE = /"/g;
var SIGNED_INFO_OPEN = '<SignedInfo><CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#" />' +
    '<SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha512" />';
var REFERENCE_OPEN = '<Reference URI="', DIGEST_OPEN = '"><DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha512" /><DigestValue>';
var PROPS = '<Object Id="prop"><SignatureProperties xmlns:dsp="http://www.w3.org/2009/xmldsig-properties">';
// The two signature files of a package are over its files, so they never appear as a Reference of themselves.
var AUTHOR_FILE = 'author-signature.xml', DISTRIBUTOR_FILE = 'signature1.xml';
// The exclusive-canonical form of the SignedInfo written above: the namespace it inherits from <Signature> is repeated
// on SignedInfo itself, and an empty element is written open-and-closed rather than self-closed. That is what gets
// signed, while the file keeps the shape the reference tools write (self-closed, no repeated namespace). Proven against
// Vetro's own signed package: the bytes below are the ones its SignatureValue verifies over (2026-12-02).
var EMPTY_ELEMENT_RE = /<([A-Za-z_][\w.-]*)([^>]*?)\s*\/>/g;
var SIGNED_INFO_NS = '<SignedInfo xmlns="http://www.w3.org/2000/09/xmldsig#">';

function fail(message, code) { var e = new Error(message); if (code) e.code = code; throw e; }
function escapeAttr(s) { return String(s).replace(XML_AMP_RE, '&amp;').replace(XML_LT_RE, '&lt;').replace(XML_GT_RE, '&gt;').replace(XML_QUOT_RE, '&quot;'); }
function sha512(data) { return crypto.createHash('sha512').update(data).digest('base64'); }
// Safe for this template only: no attribute value in a SignedInfo holds '>' (they are URIs and base64).
function canonicalSignedInfo(signedInfo) {
    return signedInfo.replace(EMPTY_ELEMENT_RE, function (all, name, attrs) { return '<' + name + attrs + '></' + name + '>'; })
        .replace('<SignedInfo>', SIGNED_INFO_NS);
}

// The chain inside <X509Data>: every PEM certificate in the text, in the order given (the signer's own certificate
// first, then the CAs that vouch for it — as in a package Tizen Studio signed).
function certificateBlocks(chainPem) {
    var out = [], m;
    PEM_CERT_RE.lastIndex = 0;
    while ((m = PEM_CERT_RE.exec(String(chainPem || '')))) {
        var b64 = m[1].replace(/[^A-Za-z0-9+/=]/g, '');
        if (!b64) continue;
        out.push('<X509Certificate>\n' + b64.replace(/(.{64})/g, '$1\n').replace(/\n$/, '') + '\n</X509Certificate>');
    }
    if (!out.length) fail('no PEM certificate in the chain', 'bad-certificate');
    return out.join('');
}

function reference(name, data) {
    return REFERENCE_OPEN + escapeAttr(name) + DIGEST_OPEN + sha512(data) + '</DigestValue></Reference>';
}
function propertiesXml(id, role) {
    return PROPS + '<SignatureProperty Id="profile" Target="#' + id + '"><dsp:Profile URI="http://www.w3.org/ns/widgets-digsig#profile"></dsp:Profile></SignatureProperty>' +
        '<SignatureProperty Id="role" Target="#' + id + '"><dsp:Role URI="http://www.w3.org/ns/widgets-digsig#role-' + role + '"></dsp:Role></SignatureProperty>' +
        '<SignatureProperty Id="identifier" Target="#' + id + '"><dsp:Identifier></dsp:Identifier></SignatureProperty></SignatureProperties></Object>';
}
// One signature file. `entries` is what the signature covers, in Reference order.
function signatureXml(id, role, entries, keyPem, chainPem) {
    var signedInfo = SIGNED_INFO_OPEN + entries.map(function (e) { return reference(e.name, e.data); }).join('') + '</SignedInfo>';
    var value;
    try {
        value = crypto.createSign('RSA-SHA512').update(canonicalSignedInfo(signedInfo), 'utf8').sign(String(keyPem));
    } catch (e) {
        fail('the private key does not sign: ' + (e && e.message || e), 'bad-key');
    }
    return '<Signature Id="' + id + '" xmlns="http://www.w3.org/2000/09/xmldsig#">' + signedInfo +
        '<SignatureValue>' + Buffer.from(value).toString('base64') + '</SignatureValue>' +
        '<KeyInfo><X509Data>' + certificateBlocks(chainPem) + '</X509Data></KeyInfo>' + propertiesXml(id, role) + '</Signature>';
}

// buf: the unsigned (or previously signed) package. certs: {author: {key, certificate}, distributor: {key, certificate}},
// each `certificate` the PEM chain (own certificate first, then its CA). Returns {buffer, files, author, distributor}.
function sign(buf, certs) {
    if (!certs || !certs.author || !certs.distributor) fail('an author and a distributor certificate are needed', 'no-certificate');
    if (!certs.author.key || !certs.author.certificate || !certs.distributor.key || !certs.distributor.certificate) fail('a certificate needs its key and its chain', 'no-certificate');
    var files = wgt.withoutSignatures(wgt.readEntries(buf));
    if (!files.length) fail('the package holds no files');
    var hasConfig = files.some(function (e) { return e.name === 'config.xml'; });
    if (!hasConfig) fail('the package holds no config.xml');
    var byName = wgt.byName(files);
    var author = Buffer.from(signatureXml('AuthorSignature', 'author', byName, certs.author.key, certs.author.certificate), 'utf8');
    var distributor = Buffer.from(signatureXml('DistributorSignature', 'distributor',
        byName.concat([{name: AUTHOR_FILE, data: author}]), certs.distributor.key, certs.distributor.certificate), 'utf8');
    // The two signature files first, as in a package signed by the reference tools; the rest in the archive's own order.
    var buffer = wgt.build([{name: AUTHOR_FILE, data: author}, {name: DISTRIBUTOR_FILE, data: distributor}].concat(files));
    return {buffer: buffer, files: byName.length, author: author.length, distributor: distributor.length};
}

// Reads one signature file back and proves it: every DigestValue against the bytes in the archive, and SignatureValue
// against the public key of the certificate it carries. Not a trust decision — the certificate's own issuer is not
// checked here — but it catches a signer that wrote the wrong bytes before a TV has to.
function verifySignatureFile(packageBuffer, entries, file, id) {
    var row = entries.filter(function (e) { return e.name === file; })[0];
    if (!row) return {present: false};
    var xml = row.data.toString('utf8');
    var open = xml.indexOf('<SignedInfo>'), close = xml.indexOf('</SignedInfo>');
    var value = /<SignatureValue>([^<]*)<\/SignatureValue>/.exec(xml);
    var refs = [], re = /<Reference URI="([^"]*)"><DigestMethod Algorithm="http:\/\/www\.w3\.org\/2001\/04\/xmlenc#sha512" \/><DigestValue>([^<]*)<\/DigestValue><\/Reference>/g, m;
    while ((m = re.exec(xml))) refs.push({name: m[1], digest: m[2]});
    var certs = [], cre = /<X509Certificate>([\s\S]*?)<\/X509Certificate>/g, c;
    while ((c = cre.exec(xml))) certs.push(c[1]);
    if (open < 0 || close < 0 || !value || !refs.length || !certs.length) return {present: true, ok: false, error: 'cannot read ' + file};
    // '</SignedInfo>' is 13 characters: the element, closing tag included.
    var signedInfo = xml.slice(open, close + 13);
    var byName = {};
    entries.forEach(function (e) { byName[e.name] = e.data; });
    var mismatch = refs.filter(function (r) { var data = byName[r.name]; return !data || sha512(data) !== r.digest; }).map(function (r) { return r.name; });
    var signed = false, error = null;
    try {
        var cert = x509.parsePem('-----BEGIN CERTIFICATE-----\n' + String(certs[0]).replace(/^\s+|\s+$/g, '') + '\n-----END CERTIFICATE-----\n');
        signed = crypto.createVerify('RSA-SHA512').update(canonicalSignedInfo(signedInfo), 'utf8').verify(cert.publicPem, value[1], 'base64');
    } catch (e) { error = e && e.message || String(e); }
    return {present: true, ok: !mismatch.length && signed === true, digests: refs.length, mismatch: mismatch, signatureOk: signed,
        id: new RegExp('Id="' + id + '"').test(xml) ? id : null, certificates: certs.length, error: error};
}

// {author: {…}, distributor: {…}} as verifySignatureFile describes them.
function verify(buffer) {
    var entries = wgt.readEntries(buffer);
    return {author: verifySignatureFile(buffer, entries, AUTHOR_FILE, 'AuthorSignature'),
        distributor: verifySignatureFile(buffer, entries, DISTRIBUTOR_FILE, 'DistributorSignature')};
}

module.exports = {sign: sign, verify: verify, sha512: sha512, canonicalSignedInfo: canonicalSignedInfo,
    AUTHOR_FILE: AUTHOR_FILE, DISTRIBUTOR_FILE: DISTRIBUTOR_FILE};
