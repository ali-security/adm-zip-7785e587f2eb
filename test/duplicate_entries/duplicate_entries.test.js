"use strict";

// Regression test for GHSA-p634-w6r4-rjp2:
// A ZIP archive can declare the same entry name more than once. adm-zip kept
// every entry in its entry list but only the last one in its name lookup table,
// so getEntry()/readFile() (table) and extractAllTo() (list) resolved the same
// name to different content: an application that validates an entry via
// getEntry() before extracting could approve one file while a different one is
// written to disk under that name. Such archives are now rejected.

const assert = require("assert");
const fs = require("fs");
const pth = require("path");
const rimraf = require("rimraf");
const Zip = require("../../adm-zip");
const Utils = require("../../util");

const { LOCHDR, CENHDR, ENDHDR, ENDOFF } = Utils.Constants;

// Builds an archive holding two entries both named "b.txt": the first one (in
// central directory order) carries `first`, the second one carries `second`.
// Mirrors the advisory PoC: create "a.txt" + "b.txt", then rename "a.txt" to
// "b.txt" in the raw bytes (same length, so no offset changes).
function craftDuplicateArchive(first, second) {
    const zip = new Zip();
    zip.addFile("a.txt", Buffer.from(first));
    zip.addFile("b.txt", Buffer.from(second));
    const buf = Buffer.from(zip.toBuffer());

    const from = Buffer.from("a.txt");
    const to = Buffer.from("b.txt");

    // entries are sorted, so "a.txt" is the first local header (offset 0)
    const locName = LOCHDR;
    // archive has no comment, so the END header is the trailing ENDHDR bytes
    const cenName = buf.readUInt32LE(buf.length - ENDHDR + ENDOFF) + CENHDR;

    for (const pos of [locName, cenName]) {
        assert.ok(buf.slice(pos, pos + from.length).equals(from), "unexpected archive layout");
        to.copy(buf, pos);
    }
    return buf;
}

describe("ADM-ZIP - duplicate entry names (GHSA-p634-w6r4-rjp2)", () => {
    const destination = pth.resolve("./test/xxx_duplicate_entries");
    const FIRST = "FIRST - not what was validated";
    const SECOND = "SECOND - the validated content";

    afterEach((done) => rimraf(destination, done));

    it("crafted archive really declares the same name twice", () => {
        const buf = craftDuplicateArchive(FIRST, SECOND);
        // a raw count of the two central directory names, independent of the parser
        const cdOffset = buf.readUInt32LE(buf.length - ENDHDR + ENDOFF);
        const cd = buf.slice(cdOffset);
        const name = Buffer.from("b.txt");
        let count = 0;
        for (let pos = cd.indexOf(name); pos !== -1; pos = cd.indexOf(name, pos + 1)) count++;
        assert.strictEqual(count, 2);
    });

    it("getEntry() rejects the archive instead of returning one of the duplicates", () => {
        const zip = new Zip(craftDuplicateArchive(FIRST, SECOND));
        assert.throws(() => zip.getEntry("b.txt"), /Duplicate entry name/);
    });

    it("readFile() / readAsText() reject the archive", () => {
        assert.throws(() => new Zip(craftDuplicateArchive(FIRST, SECOND)).readFile("b.txt"), /Duplicate entry name/);
        assert.throws(() => new Zip(craftDuplicateArchive(FIRST, SECOND)).readAsText("b.txt"), /Duplicate entry name/);
    });

    it("getEntries() rejects the archive", () => {
        const zip = new Zip(craftDuplicateArchive(FIRST, SECOND));
        assert.throws(() => zip.getEntries(), /Duplicate entry name/);
    });

    it("loading with readEntries: true rejects the archive up front", () => {
        assert.throws(() => new Zip(craftDuplicateArchive(FIRST, SECOND), { readEntries: true }), /Duplicate entry name/);
    });

    it("extractAllTo() rejects the archive and writes nothing", () => {
        const zip = new Zip(craftDuplicateArchive(FIRST, SECOND));
        assert.throws(() => zip.extractAllTo(destination, true), /Duplicate entry name/);
        assert.strictEqual(fs.existsSync(pth.join(destination, "b.txt")), false);
    });

    it("extractAllToAsync() rejects the archive and writes nothing", () => {
        const zip = new Zip(craftDuplicateArchive(FIRST, SECOND));
        return zip.extractAllToAsync(destination, true).then(
            () => assert.fail("extractAllToAsync should have rejected"),
            (err) => {
                assert.ok(/Duplicate entry name/.test(err.message), err.message);
                assert.strictEqual(fs.existsSync(pth.join(destination, "b.txt")), false);
            }
        );
    });

    it("validate-then-extract cannot approve one file while another lands on disk", () => {
        // exploit flow from the advisory: the application inspects the named entry
        // and only extracts when it is the content it expects
        const zip = new Zip(craftDuplicateArchive(FIRST, SECOND));
        let validated = null;
        assert.throws(() => {
            const entry = zip.getEntry("b.txt");
            validated = entry && entry.getData().toString();
            if (validated === SECOND) zip.extractAllTo(destination, true);
        }, /Duplicate entry name/);
        assert.strictEqual(validated, null);
        assert.strictEqual(fs.existsSync(pth.join(destination, "b.txt")), false);
    });

    it("archives with unique names still load, including names shadowing Object.prototype", () => {
        const zip = new Zip();
        zip.addFile("b.txt", Buffer.from("B"));
        zip.addFile("constructor", Buffer.from("C"));
        zip.addFile("toString", Buffer.from("T"));
        zip.addFile("hasOwnProperty", Buffer.from("H"));
        const reopened = new Zip(zip.toBuffer(), { readEntries: true });
        assert.deepStrictEqual(
            reopened
                .getEntries()
                .map((e) => e.entryName)
                .sort(),
            ["b.txt", "constructor", "hasOwnProperty", "toString"]
        );
        assert.strictEqual(reopened.readAsText("b.txt"), "B");
        assert.strictEqual(reopened.readAsText("constructor"), "C");
        assert.strictEqual(reopened.readAsText("toString"), "T");
        assert.strictEqual(reopened.readAsText("hasOwnProperty"), "H");
    });
});
