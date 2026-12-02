'use strict';
// app/service/tizen-sign.js — the WGT signature a Samsung TV expects, written by Vetro itself. The round trip here is
// the proof that matters: what Vetro signs, Vetro can verify; what someone changes afterwards, Vetro refuses.
const assert = require('assert').strict;
const zip = require('../service/wgt-zip.js');
const sign = require('../service/tizen-sign.js');
const info = require('../service/package-info.js');
const fixtures = require('./catalog-test-certs.cjs');

const CONFIG = '<?xml version="1.0" encoding="UTF-8"?><widget xmlns="http://www.w3.org/ns/widgets" xmlns:tizen="http://tizen.org/ns/widgets" id="http://example.invalid" version="1.0.0"><tizen:application id="SignPkg.App" package="SignPkg" required_version="4.0"/><content src="index.html"/><icon src="icon.png"/><name>Sign fixture</name></widget>';

function packageBytes() {
    return zip.build([
        {name: 'config.xml', data: Buffer.from(CONFIG, 'utf8')},
        {name: 'index.html', data: Buffer.from('<html><body>signed fixture</body></html>', 'utf8')},
        {name: 'icon.png', data: Buffer.from([137, 80, 78, 71, 13, 10, 26, 10, 1, 2, 3])},
        {name: 'js/app.js', data: Buffer.from('console.log("app");', 'utf8')}
    ]);
}

(async function () {
    const profile = fixtures.profile('Partner', 'SIGNTESTDUID');
    const certs = {author: {key: profile.author.key, certificate: profile.author.chain},
        distributor: {key: profile.distributor.key, certificate: profile.distributor.chain}};

    const out = sign.sign(packageBytes(), certs);
    assert.equal(out.files, 4, 'the author signature covers the four files of the package');
    assert.ok(out.author > 500 && out.distributor > out.author, 'both signature files were written, the distributor one larger because it references one more file');
    // The installer reads the archive in order: the two signature entries come first, as a package from Tizen Studio has them.
    const names = zip.readEntries(out.buffer).map(e => e.name);
    assert.deepEqual(names.slice(0, 2), ['author-signature.xml', 'signature1.xml'], 'the signatures are the first two entries');
    // What the certificate is, the caller learns from the store (cert-vault.js); the signer reports sizes.
    const check = sign.verify(out.buffer);
    assert.ok(check.author.present && check.distributor.present, 'both signature files are found');
    assert.equal(check.author.signatureOk, true, 'the author signature verifies against its own certificate');
    assert.equal(check.distributor.signatureOk, true, 'the distributor signature verifies against its own certificate');
    assert.deepEqual(check.author.mismatch, [], 'no file of the package disagrees with its digest');
    // The distributor signature also covers the author signature, which is why its count is one higher.
    assert.equal(check.distributor.digests, check.author.digests + 1, 'the distributor reference includes author-signature.xml');
    assert.equal(check.author.id, 'AuthorSignature', 'the ids the profile expects are there');
    assert.equal(check.distributor.id, 'DistributorSignature', 'the distributor id is there');

    // A package signed twice is still one signed package: the old signature files are replaced, not stacked.
    const again = sign.sign(out.buffer, certs);
    assert.deepEqual(zip.readEntries(again.buffer).map(e => e.name).slice(0, 2), ['author-signature.xml', 'signature1.xml'], 're-signing replaces the old signatures');
    assert.equal(sign.verify(again.buffer).author.ok, true, 'the re-signed package verifies');

    // A file changed after signing is caught: here the page is edited inside the archive.
    const entries = zip.readEntries(out.buffer);
    const page = entries.filter(e => e.name === 'index.html')[0];
    const edited = zip.build(entries.map(e => e.name === 'index.html'
        ? {name: e.name, data: Buffer.from(String(page.data).replace('fixture', 'someone-else'), 'utf8')} : {name: e.name, data: e.data}));
    const broken = sign.verify(edited);
    assert.equal(broken.author.ok, false, 'a changed file breaks the author signature');
    assert.deepEqual(broken.author.mismatch, ['index.html'], 'and names the file that changed');

    // The package stays installable: the manifest still says who it is, and the reader Vetro's install path uses accepts it.
    const read = await info.fromBuffer(out.buffer);
    assert.equal(read.packageId, 'SignPkg', 'the signed package still reads as the same package');

    // A key that cannot sign is refused before anything is written, and a missing profile says so plainly.
    assert.throws(() => sign.sign(packageBytes(), {author: {key: 'not a key', certificate: profile.author.chain},
        distributor: certs.distributor}), /private key|sign/, 'an unusable private key is refused');
    assert.throws(() => sign.sign(packageBytes(), {author: {key: certs.author.key, certificate: 'no certificate here'},
        distributor: certs.distributor}), /certificate/, 'an unusable certificate is refused');
    console.log('PASS tizen sign: both signature files in place, digests and values verify, tampering named, re-signing replaces, manifest survives');
})().catch(e => { console.error(e); process.exitCode = 1; });
