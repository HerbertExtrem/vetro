'use strict';
// Reading a whole WGT (a ZIP) and writing one back, with Node's built-ins only: the service ships no npm modules
// (README, "no runtime dependencies"), and the package signer in tizen-sign.js has to see every file's bytes and
// put two signature files back into the same archive.
//
// Same strictness as package-info.js, which reads only config.xml out of the same kind of file: sizes come from the
// central directory, every offset is checked against the buffer, a checksum has to match, and a name that could walk
// out of a folder is refused. Data descriptors (flag bit 3) are tolerated: like Tizen Studio's own writer, an entry's
// sizes and CRC may live only in the central directory, so the local header is used for its name length alone.
//
// ES5 on purpose (Node 4.4 on a Tizen 5.5 TV). Everything here is synchronous: it runs once per install, on a file
// Vetro downloaded itself, and a TV install blocks the same way the root agent's commands do.
var zlib = require('zlib');
var crc32 = require('./package-info.js').crc32;
// Regular expressions compiled once at module load, not on every call.
var ENTRY_NAME_RE = /^[A-Za-z0-9_+.,'@ -][A-Za-z0-9_+.,'@ \/()-]{0,254}$/;
var SIGNATURE_NAMES = ['author-signature.xml', 'signature1.xml'];
var EOCD = 0x06054b50, CENTRAL = 0x02014b50, LOCAL = 0x04034b50;
var MAX_ENTRIES = 4096, MAX_CENTRAL = 1024 * 1024;
// A WGT bigger than this is not signed or installed here (the largest app in the Apps2Samsung catalog is 79 MB;
// community-catalog.js names the size and points at Apps2Samsung instead of pushing a TV's RAM that far).
var MAX_ZIP = 48 * 1024 * 1024;
// Expanded size of one entry, and of the whole archive: a small file that unpacks to gigabytes is a zip bomb, not an app.
var MAX_EXPANDED = MAX_ZIP * 4;

function fail(message, code) { var e = new Error(message); if (code) e.code = code; throw e; }

function findEnd(zip) {
    for (var at = zip.length - 22; at >= Math.max(0, zip.length - 65557); at--) {
        if (zip.readUInt32LE(at) === EOCD && at + 22 + zip.readUInt16LE(at + 20) === zip.length) return at;
    }
    return -1;
}

// Every file in the archive, unpacked. Directory entries are left out: they carry no bytes and a signed package
// lists files only. Returns [{name, data, method, crc, dosTime, dosDate, external}] in the archive's own order.
function readEntries(zip) {
    if (!Buffer.isBuffer(zip) || zip.length < 22 || zip.length > MAX_ZIP) fail('invalid WGT size');
    var end = findEnd(zip);
    if (end < 0 || zip.readUInt16LE(end + 4) || zip.readUInt16LE(end + 6)) fail('unsupported WGT ZIP');
    var count = zip.readUInt16LE(end + 10), size = zip.readUInt32LE(end + 12), offset = zip.readUInt32LE(end + 16);
    if (!count || count > MAX_ENTRIES || zip.readUInt16LE(end + 8) !== count || size > MAX_CENTRAL || offset + size !== end) fail('invalid ZIP directory');
    var out = [], seen = {}, total = 0, pos = offset;
    for (var i = 0; i < count; i++) {
        if (pos + 46 > end || zip.readUInt32LE(pos) !== CENTRAL) fail('invalid ZIP entry');
        var nameLen = zip.readUInt16LE(pos + 28), extra = zip.readUInt16LE(pos + 30), comment = zip.readUInt16LE(pos + 32);
        var next = pos + 46 + nameLen + extra + comment;
        if (next > end) fail('truncated ZIP directory');
        var name = zip.slice(pos + 46, pos + 46 + nameLen).toString('utf8');
        var flags = zip.readUInt16LE(pos + 8), method = zip.readUInt16LE(pos + 10);
        var packed = zip.readUInt32LE(pos + 20), unpacked = zip.readUInt32LE(pos + 24), sum = zip.readUInt32LE(pos + 16), local = zip.readUInt32LE(pos + 42);
        if (name.slice(-1) !== '/' && !ENTRY_NAME_RE.test(name)) fail('unsupported entry name in the package');
        if (name.split('/').some(function (s) { return s === '' || s === '.' || s === '..'; })) fail('unsafe entry name in the package');
        if (flags & 1) fail('encrypted packages are not supported');
        if (method !== 0 && method !== 8) fail('unsupported compression in the package');
        if (!seen[name]) seen[name] = true; else if (name.slice(-1) !== '/') fail('duplicate entry in the package: ' + name);
        if (unpacked > MAX_EXPANDED || total + unpacked > MAX_EXPANDED) fail('package expands beyond its own size');
        if (name.slice(-1) !== '/') {
            if (local + 30 > offset || zip.readUInt32LE(local) !== LOCAL) fail('invalid entry header');
            var localNameLen = zip.readUInt16LE(local + 26), start = local + 30 + localNameLen + zip.readUInt16LE(local + 28);
            if (zip.slice(local + 30, local + 30 + nameLen).toString('utf8') !== name) fail('entry name differs between headers');
            if (start + packed > offset) fail('truncated entry in the package');
            var raw = zip.slice(start, start + packed), data;
            if (method === 8) {
                // inflateRawSync throws on a broken stream; the CRC below is what says the bytes are the ones the
                // archive was built with. A TV that got half a package must not be signed and installed.
                try { data = zlib.inflateRawSync(raw); } catch (e) { fail('cannot read a file in the package: ' + name); }
            } else data = raw;
            if (data.length !== unpacked || crc32(data) !== sum) fail('checksum or size mismatch: ' + name);
            total += data.length;
            out.push({name: name, data: data, method: method, crc: sum,
                dosTime: zip.readUInt16LE(pos + 12), dosDate: zip.readUInt16LE(pos + 14), external: zip.readUInt32LE(pos + 38)});
        }
        pos = next;
    }
    if (pos !== end) fail('truncated ZIP directory');
    return out;
}

// The two signature files of a package, as raw archive entries would be: readEntries drops them so a re-sign starts clean.
function withoutSignatures(entries) {
    return entries.filter(function (e) { return SIGNATURE_NAMES.indexOf(e.name) < 0; });
}

// A ZIP from the given entries, each {name, data, [dosTime, dosDate, external]}. Stored or deflated, whichever is
// smaller; sizes in the local header, so no data descriptor. Deterministic for equal entries, which is what makes it testable.
function build(entries) {
    var parts = [], central = [], at = 0, count = 0;
    entries.forEach(function (e) {
        if (!ENTRY_NAME_RE.test(e.name) || e.name.slice(-1) === '/') fail('cannot write an entry named ' + e.name);
        var name = Buffer.from(e.name, 'utf8'), raw = zlib.deflateRawSync(e.data, {level: 6});
        var method = 8, packed = raw;
        if (raw.length >= e.data.length) { method = 0; packed = e.data; }
        var sum = crc32(e.data), head = Buffer.alloc(30);
        head.writeUInt32LE(LOCAL, 0); head.writeUInt16LE(20, 4); head.writeUInt16LE(0, 6); head.writeUInt16LE(method, 8);
        head.writeUInt16LE(e.dosTime || 0, 10); head.writeUInt16LE(e.dosDate || 0, 12);
        head.writeUInt32LE(sum, 14); head.writeUInt32LE(packed.length, 18); head.writeUInt32LE(e.data.length, 22);
        head.writeUInt16LE(name.length, 26); head.writeUInt16LE(0, 28);
        parts.push(head, name, packed);
        var dir = Buffer.alloc(46);
        dir.writeUInt32LE(CENTRAL, 0); dir.writeUInt16LE(20, 4); dir.writeUInt16LE(20, 6); dir.writeUInt16LE(0, 8);
        dir.writeUInt16LE(method, 10); dir.writeUInt16LE(e.dosTime || 0, 12); dir.writeUInt16LE(e.dosDate || 0, 14);
        dir.writeUInt32LE(sum, 16); dir.writeUInt32LE(packed.length, 20); dir.writeUInt32LE(e.data.length, 24);
        dir.writeUInt16LE(name.length, 28); dir.writeUInt32LE(e.external || 0, 38); dir.writeUInt32LE(at, 42);
        central.push(Buffer.concat([dir, name]));
        at += head.length + name.length + packed.length;
        count++;
    });
    var directory = Buffer.concat(central);
    var end = Buffer.alloc(22);
    end.writeUInt32LE(EOCD, 0); end.writeUInt16LE(count, 8); end.writeUInt16LE(count, 10);
    end.writeUInt32LE(directory.length, 12); end.writeUInt32LE(at, 16);
    return Buffer.concat(parts.concat([directory, end]));
}

// Sort for the signature: the reference tools list the files by name, and Vetro's own signed package reads that way
// (config.xml, index.html, icon.png, native/…). Plain code-point order, which is what a byte sort of the UTF-8 names gives.
function byName(entries) {
    return entries.slice().sort(function (a, b) { return a.name < b.name ? -1 : a.name > b.name ? 1 : 0; });
}

module.exports = {readEntries: readEntries, build: build, withoutSignatures: withoutSignatures, byName: byName,
    SIGNATURE_NAMES: SIGNATURE_NAMES, MAX_ZIP: MAX_ZIP, MAX_ENTRIES: MAX_ENTRIES};
