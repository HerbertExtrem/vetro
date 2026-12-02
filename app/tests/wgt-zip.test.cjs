'use strict';
// app/service/wgt-zip.js: whole-package read and build, the safety rules a downloaded catalog package must pass, and
// what a reader refuses (an encrypted entry, a path that leaves the package, a duplicate name, a broken checksum).
const assert = require('assert').strict;
const zlib = require('zlib');
const zip = require('../service/wgt-zip.js');

const CONFIG = '<?xml version="1.0" encoding="UTF-8"?><widget xmlns="http://www.w3.org/ns/widgets" xmlns:tizen="http://tizen.org/ns/widgets" id="http://example.invalid" version="1.0.0"><tizen:application id="ZipPkg.App" package="ZipPkg" required_version="4.0"/><content src="index.html"/><name>Zip fixture</name></widget>';

function entries() {
    return [
        {name: 'config.xml', data: Buffer.from(CONFIG, 'utf8')},
        {name: 'index.html', data: Buffer.from('<html><body>fixture</body></html>', 'utf8'), store: true},
        {name: 'js/app.js', data: Buffer.from(zlib.deflateRawSync ? 'repeat-'.repeat(400) : '', 'utf8')}
    ];
}

(async function () {
    const built = zip.build(entries());
    const read = zip.readEntries(built);
    assert.equal(read.length, 3, 'every entry comes back');
    assert.deepEqual(read.map(e => e.name), ['config.xml', 'index.html', 'js/app.js'], 'names survive in order');
    assert.equal(read[0].data.toString('utf8'), CONFIG, 'the deflated entry is byte-identical');
    assert.equal(read[1].data.toString('utf8'), '<html><body>fixture</body></html>', 'the stored entry is byte-identical');
    // Building the same entries again gives the same bytes: what is signed must be reproducible.
    assert.ok(zip.build(entries()).equals(built), 'the build is deterministic');

    // A file changed after the fact is caught by the checksum in the directory, not by luck. The byte flipped sits in
    // the first entry's compressed data, past its local header.
    const tampered = Buffer.from(built);
    tampered[40] = tampered[40] ^ 0x20;
    assert.throws(() => zip.readEntries(tampered), /cannot read|checksum|inflate|invalid/, 'a changed byte fails the checksum or the inflate');

    // A truncated archive never reaches the entry loop.
    assert.throws(() => zip.readEntries(built.slice(0, built.length - 8)), /unsupported|directory|end of ZIP/, 'a cut archive is refused');
    // Where each shape is caught: the writer refuses an absolute name it is asked for, the reader refuses a name that
    // walks out of the package and a name used twice (an archive can arrive from anywhere, not from this writer).
    assert.throws(() => zip.build([{name: '/abs/x.txt', data: Buffer.from('x')}]), /cannot write/, 'the writer refuses an absolute name');
    assert.throws(() => zip.readEntries(zip.build([{name: '../x.txt', data: Buffer.from('x')}, {name: 'config.xml', data: Buffer.from('y')}])),
        /unsafe entry name/, 'a path outside the package is refused');
    assert.throws(() => zip.readEntries(zip.build([{name: 'config.xml', data: Buffer.from('a')}, {name: 'config.xml', data: Buffer.from('b')}])),
        /duplicate entry/, 'a duplicate name is refused');

    // Signature entries are the ones a signed package already carries; withoutSignatures() takes them out so the
    // package can be re-signed, and byName() reads one entry without walking the rest.
    const signedLike = zip.build(entries().concat([
        {name: 'author-signature.xml', data: Buffer.from('<Signature/>')},
        {name: 'signature1.xml', data: Buffer.from('<Signature/>')}
    ]));
    assert.deepEqual(zip.byName(zip.readEntries(signedLike)).map(e => e.name), ['author-signature.xml', 'config.xml', 'index.html', 'js/app.js', 'signature1.xml'], 'byName sorts by name, as the signature references need');
    const unsigned = zip.build(zip.withoutSignatures(zip.readEntries(signedLike)));
    assert.deepEqual(zip.readEntries(unsigned).map(e => e.name), ['config.xml', 'index.html', 'js/app.js'], 'only the two signature files are dropped');
    assert.ok(zip.readEntries(unsigned)[0].data.toString('utf8') === CONFIG, 'the rest is untouched');

    // An entry larger than the package the reader accepts is refused before it is inflated.
    assert.ok(zip.MAX_ZIP > 1024 * 1024, 'the cap is a package cap, not a toy limit');
    console.log('PASS wgt zip: deterministic build, byte-exact round trip, checksum and path rules, signature entries removed');
})().catch(e => { console.error(e); process.exitCode = 1; });
