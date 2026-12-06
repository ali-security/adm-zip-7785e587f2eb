"use strict";

const { expect } = require("chai");
const zlib = require("zlib");
const Zip = require("../adm-zip");
const Utils = require("../util");

// Regression test for CVE-2026-39244:
// adm-zip allocated the entry output buffer from the attacker-declared
// uncompressed size (central-directory / local-header size field) before any
// validation. A tiny crafted archive could declare a ~4 GB size and force a
// matching Buffer.alloc, OOM-killing the process. The allocation must be bound
// by the data actually present in the archive, not by the declared size.

const u16 = (n) => {
    const b = Buffer.alloc(2);
    b.writeUInt16LE(n >>> 0);
    return b;
};
const u32 = (n) => {
    const b = Buffer.alloc(4);
    b.writeUInt32LE(n >>> 0);
    return b;
};

// Build a single-entry zip that declares `declaredSize` uncompressed bytes while
// only carrying `content` bytes of payload. The crc defaults to 0, which is
// deliberately wrong: alloc used to happen before the crc check.
function craftBomb(declaredSize, method, content, crc) {
    const name = Buffer.from("a");
    crc = crc || 0;
    const lfh = Buffer.concat([
        u32(0x04034b50),
        u16(20),
        u16(0),
        u16(method),
        u16(0),
        u16(0),
        u32(crc),
        u32(content.length),
        u32(declaredSize),
        u16(name.length),
        u16(0),
        name,
        content
    ]);
    const cd = Buffer.concat([
        u32(0x02014b50),
        u16(20),
        u16(20),
        u16(0),
        u16(method),
        u16(0),
        u16(0),
        u32(crc),
        u32(content.length),
        u32(declaredSize),
        u16(name.length),
        u16(0),
        u16(0),
        u16(0),
        u16(0),
        u32(0),
        u32(0),
        name
    ]);
    const eocd = Buffer.concat([u32(0x06054b50), u16(0), u16(0), u16(1), u16(1), u32(cd.length), u32(lfh.length), u16(0)]);
    return Buffer.concat([lfh, cd, eocd]);
}

describe("decompression bomb (declared size) - CVE-2026-39244", () => {
    const DECLARED = 3 * 1024 * 1024 * 1024; // ~3 GB, far above any plausible RSS budget

    it("does not allocate the declared size for a STORED entry", () => {
        const zip = new Zip(craftBomb(DECLARED, 0 /* STORED */, Buffer.from("A")));
        const before = process.memoryUsage().rss;
        // invalid crc -> must throw, but crucially without committing gigabytes
        expect(() => zip.getEntries()[0].getData()).to.throw(/CRC32/);
        const grewMB = (process.memoryUsage().rss - before) / (1024 * 1024);
        expect(grewMB, "RSS growth must stay bounded by real data, not declared size").to.be.below(256);
    });

    it("does not allocate the declared size for a DEFLATED entry", () => {
        const zip = new Zip(craftBomb(DECLARED, 8 /* DEFLATED */, Buffer.from([0x00])));
        const before = process.memoryUsage().rss;
        // bogus deflate stream / crc -> must throw without a huge eager allocation
        expect(() => zip.getEntries()[0].getData()).to.throw();
        const grewMB = (process.memoryUsage().rss - before) / (1024 * 1024);
        expect(grewMB, "RSS growth must stay bounded by real data, not declared size").to.be.below(256);
    });

    it("still reads a legitimate STORED entry", () => {
        const zip = new Zip();
        zip.addFile("s.bin", Buffer.from([1, 2, 3, 4, 5]));
        const round = new Zip(zip.toBuffer());
        expect([...round.readFile("s.bin")]).to.eql([1, 2, 3, 4, 5]);
    });

    it("still reads a legitimate DEFLATED entry", () => {
        const zip = new Zip();
        const payload = Buffer.from("hello world ".repeat(5000));
        zip.addFile("d.txt", payload);
        const round = new Zip(zip.toBuffer());
        expect(round.readFile("d.txt").equals(payload)).to.equal(true);
    });
});

// Regression test for GHSA-c6fg-446q-cg94:
// the synchronous getData() path caps the inflated output at the entry's
// declared uncompressed size (maxOutputLength), but getDataAsync() streamed the
// data through zlib.createInflateRaw(), which ignores maxOutputLength, and
// returned however many bytes the DEFLATE stream expanded to. An archive whose
// entry declares 1 (or 0) uncompressed bytes could therefore make the async
// path materialise megabytes of output with no error.
describe("decompression bomb (async output cap) - GHSA-c6fg-446q-cg94", () => {
    const nodeMajor = +process.versions.node.split(".")[0];
    const BOMB_SIZE = 8 * 1024 * 1024; // real inflated size, far above the declared size
    const bombPayload = Buffer.alloc(BOMB_SIZE, 0x41);
    const bombDeflated = zlib.deflateRawSync(bombPayload);
    // valid crc, so only the size cap can stop the read
    const bombCrc = Utils.crc32(bombPayload);

    // Read the single entry asynchronously and assert the size cap rejected it,
    // with the callback invoked exactly once.
    function expectAsyncCapped(zip, done) {
        let calls = 0;
        zip.getEntries()[0].getDataAsync(function (data, err) {
            calls++;
            if (calls !== 1) return;
            try {
                expect(err, "async read must fail instead of returning the inflated bomb").to.be.an("error");
                expect(err.message).to.match(/exceeds the declared uncompressed size/);
                expect(data.length).to.equal(0);
            } catch (e) {
                return done(e);
            }
            // the inflate stream is torn down: no later success callback may follow
            setTimeout(function () {
                try {
                    expect(calls).to.equal(1);
                    done();
                } catch (e) {
                    done(e);
                }
            }, 50);
        });
    }

    it("rejects an entry declaring 1 byte that inflates to megabytes", (done) => {
        expectAsyncCapped(new Zip(craftBomb(1, 8 /* DEFLATED */, bombDeflated, bombCrc)), done);
    });

    it("rejects an entry declaring 0 bytes that inflates to megabytes", (done) => {
        expectAsyncCapped(new Zip(craftBomb(0, 8 /* DEFLATED */, bombDeflated, bombCrc)), done);
    });

    it("surfaces the cap through readFileAsync and readAsTextAsync", (done) => {
        const zip = new Zip(craftBomb(1, 8 /* DEFLATED */, bombDeflated, bombCrc));
        zip.readFileAsync("a", function (data, err) {
            try {
                expect(err, "readFileAsync must fail").to.be.an("error");
                expect(err.message).to.match(/exceeds the declared uncompressed size/);
                expect(data.length).to.equal(0);
            } catch (e) {
                return done(e);
            }
            zip.readAsTextAsync("a", function (text, err2) {
                try {
                    expect(err2, "readAsTextAsync must fail").to.be.an("error");
                    expect(err2.message).to.match(/exceeds the declared uncompressed size/);
                    done();
                } catch (e) {
                    done(e);
                }
            });
        });
    });

    it("does not let a 0-byte declared size disable the synchronous cap", () => {
        const zip = new Zip(craftBomb(0, 8 /* DEFLATED */, bombDeflated, bombCrc));
        // zlib's maxOutputLength is only applied on Node >= 15 (see methods/inflater.js)
        if (nodeMajor >= 15) {
            expect(() => zip.getEntries()[0].getData()).to.throw();
        }
    });

    it("still reads asynchronously an entry inflating to exactly its declared size", (done) => {
        const zip = new Zip(craftBomb(BOMB_SIZE, 8 /* DEFLATED */, bombDeflated, bombCrc));
        zip.getEntries()[0].getDataAsync(function (data, err) {
            try {
                expect(err).to.equal(undefined);
                expect(data.length).to.equal(BOMB_SIZE);
                expect(data.equals(bombPayload)).to.equal(true);
                done();
            } catch (e) {
                done(e);
            }
        });
    });

    it("still reads an empty DEFLATED entry declaring 0 bytes", (done) => {
        const zip = new Zip(craftBomb(0, 8 /* DEFLATED */, zlib.deflateRawSync(Buffer.alloc(0)), 0));
        expect(zip.getEntries()[0].getData().length).to.equal(0);
        zip.getEntries()[0].getDataAsync(function (data, err) {
            try {
                expect(err).to.equal(undefined);
                expect(data.length).to.equal(0);
                done();
            } catch (e) {
                done(e);
            }
        });
    });

    it("still reads a legitimate DEFLATED entry asynchronously", (done) => {
        const zip = new Zip();
        const payload = Buffer.from("hello world ".repeat(5000));
        zip.addFile("d.txt", payload);
        const round = new Zip(zip.toBuffer());
        round.readFileAsync("d.txt", function (data, err) {
            try {
                expect(err).to.equal(undefined);
                expect(data.equals(payload)).to.equal(true);
                done();
            } catch (e) {
                done(e);
            }
        });
    });
});
