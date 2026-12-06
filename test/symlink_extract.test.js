"use strict";

const { expect } = require("chai");
const fs = require("fs");
const os = require("os");
const pth = require("path");
const rimraf = require("rimraf");
const Zip = require("../adm-zip");
const Utils = require("../util/utils");

// Regression tests for CVE-2026-76845 (symlink attack):
// sanitize() only proves that the textual entry path stays under the extraction
// root. When a component of that path already exists on disk as a symlink
// (e.g. "<target>/link" -> "/somewhere/else"), open()/mkdir() follow it and the
// archive writes outside the extraction root. Extraction must refuse to write
// through any pre-existing symlink located strictly below the target directory.

const FILE_IN_THE_WAY = /There is a file in the way/;

// Directory links are created as junctions: on Windows they need no special
// privilege (the type argument is ignored on other platforms). Junctions need
// absolute targets, so always link to an absolute path.
function linkDir(target, path) {
    fs.symlinkSync(pth.resolve(target), path, "junction");
}

// File symlinks need a privilege on Windows; report whether we could make one.
function tryLinkFile(target, path) {
    try {
        fs.symlinkSync(pth.resolve(target), path, "file");
        return true;
    } catch (e) {
        if (e.code === "EPERM" || e.code === "EACCES" || e.code === "ENOSYS") return false;
        throw e;
    }
}

function makeZip(entries) {
    const zip = new Zip();
    for (const name of Object.keys(entries)) {
        const content = entries[name];
        zip.addFile(name, content === null ? null : Buffer.from(content));
    }
    return new Zip(zip.toBuffer());
}

describe("symlink extraction (CVE-2026-76845)", () => {
    let base, target, outside;

    beforeEach(() => {
        base = fs.mkdtempSync(pth.join(os.tmpdir(), "adm-zip-symlink-"));
        target = pth.join(base, "target");
        outside = pth.join(base, "outside");
        fs.mkdirSync(target);
        fs.mkdirSync(outside);
    });

    afterEach(() => {
        rimraf.sync(base);
    });

    describe("extractAllTo", () => {
        it("refuses to write a file through a symlinked directory inside the target", () => {
            linkDir(outside, pth.join(target, "link"));
            const zip = makeZip({ "link/evil.txt": "pwned" });

            expect(() => zip.extractAllTo(target, true)).to.throw(FILE_IN_THE_WAY);
            expect(fs.existsSync(pth.join(outside, "evil.txt"))).to.equal(false);
        });

        it("refuses to create a directory through a symlinked directory inside the target", () => {
            linkDir(outside, pth.join(target, "link"));
            const zip = makeZip({ "link/newdir/": null });

            expect(() => zip.extractAllTo(target, true)).to.throw(FILE_IN_THE_WAY);
            expect(fs.existsSync(pth.join(outside, "newdir"))).to.equal(false);
        });

        it("refuses to write through a nested symlinked directory", () => {
            fs.mkdirSync(pth.join(target, "a"));
            linkDir(outside, pth.join(target, "a", "link"));
            const zip = makeZip({ "a/link/deeper/evil.txt": "pwned" });

            expect(() => zip.extractAllTo(target, true)).to.throw(FILE_IN_THE_WAY);
            expect(fs.existsSync(pth.join(outside, "deeper"))).to.equal(false);
        });

        it("refuses to write a file through a dangling file symlink inside the target", function () {
            const victim = pth.join(outside, "created.txt");
            if (!tryLinkFile(victim, pth.join(target, "evil.txt"))) this.skip();
            const zip = makeZip({ "evil.txt": "pwned" });

            // overwrite=false: existsSync() follows the dangling link and reports false
            expect(() => zip.extractAllTo(target, false)).to.throw(FILE_IN_THE_WAY);
            expect(fs.existsSync(victim)).to.equal(false);
        });

        it("still extracts into a regular directory and into a root that is itself a symlink", () => {
            const real = pth.join(base, "real");
            const rootLink = pth.join(base, "rootlink");
            fs.mkdirSync(real);
            fs.mkdirSync(pth.join(real, "sub"));
            linkDir(real, rootLink);
            const zip = makeZip({ "sub/": null, "sub/file.txt": "content", "other/file.txt": "content" });

            zip.extractAllTo(rootLink, true);
            expect(fs.readFileSync(pth.join(real, "sub", "file.txt"), "utf8")).to.equal("content");
            expect(fs.readFileSync(pth.join(real, "other", "file.txt"), "utf8")).to.equal("content");
        });
    });

    describe("extractEntryTo", () => {
        it("refuses to write a file entry through a symlinked directory inside the target", () => {
            linkDir(outside, pth.join(target, "link"));
            const zip = makeZip({ "link/evil.txt": "pwned" });

            expect(() => zip.extractEntryTo("link/evil.txt", target, true, true)).to.throw(FILE_IN_THE_WAY);
            expect(fs.existsSync(pth.join(outside, "evil.txt"))).to.equal(false);
        });

        it("refuses to write a renamed file entry through a symlinked directory inside the target", () => {
            linkDir(outside, pth.join(target, "link"));
            const zip = makeZip({ "safe.txt": "pwned" });

            expect(() => zip.extractEntryTo("safe.txt", target, true, true, false, "link/evil.txt")).to.throw(FILE_IN_THE_WAY);
            expect(fs.existsSync(pth.join(outside, "evil.txt"))).to.equal(false);
        });

        it("refuses to write directory children through a symlinked directory inside the target", () => {
            linkDir(outside, pth.join(target, "link"));
            const zip = makeZip({ "link/": null, "link/evil.txt": "pwned" });

            expect(() => zip.extractEntryTo("link/", target, true, true)).to.throw(FILE_IN_THE_WAY);
            expect(fs.existsSync(pth.join(outside, "evil.txt"))).to.equal(false);
        });

        it("still extracts a file entry into a root that is itself a symlink", () => {
            const real = pth.join(base, "real");
            const rootLink = pth.join(base, "rootlink");
            fs.mkdirSync(real);
            linkDir(real, rootLink);
            const zip = makeZip({ "dir/file.txt": "content" });

            expect(zip.extractEntryTo("dir/file.txt", rootLink, true, true)).to.equal(true);
            expect(fs.readFileSync(pth.join(real, "dir", "file.txt"), "utf8")).to.equal("content");
        });
    });

    describe("extractAllToAsync", () => {
        it("rejects writing a file through a symlinked directory inside the target", () => {
            linkDir(outside, pth.join(target, "link"));
            const zip = makeZip({ "link/evil.txt": "pwned" });

            return zip.extractAllToAsync(target, true, false).then(
                () => {
                    throw new Error("extraction through a symlink should have failed");
                },
                (err) => {
                    expect(err.message).to.match(FILE_IN_THE_WAY);
                    expect(fs.existsSync(pth.join(outside, "evil.txt"))).to.equal(false);
                }
            );
        });

        it("rejects creating a directory through a symlinked directory inside the target", () => {
            linkDir(outside, pth.join(target, "link"));
            const zip = makeZip({ "link/newdir/": null });

            return zip.extractAllToAsync(target, true, false).then(
                () => {
                    throw new Error("extraction through a symlink should have failed");
                },
                (err) => {
                    expect(err).to.be.an("error");
                    expect(fs.existsSync(pth.join(outside, "newdir"))).to.equal(false);
                }
            );
        });

        it("still extracts into a root that is itself a symlink", () => {
            const real = pth.join(base, "real");
            const rootLink = pth.join(base, "rootlink");
            fs.mkdirSync(real);
            linkDir(real, rootLink);
            const zip = makeZip({ "sub/": null, "sub/file.txt": "content" });

            return zip.extractAllToAsync(rootLink, true, false).then(() => {
                expect(fs.readFileSync(pth.join(real, "sub", "file.txt"), "utf8")).to.equal("content");
            });
        });
    });

    describe("Utils.assertPathSafe", () => {
        it("throws when a component below the root is a symlink", () => {
            linkDir(outside, pth.join(target, "link"));
            const utils = new Utils();

            expect(() => utils.assertPathSafe(target, pth.join(target, "link"))).to.throw(FILE_IN_THE_WAY);
            expect(() => utils.assertPathSafe(target, pth.join(target, "link", "x", "y.txt"))).to.throw(FILE_IN_THE_WAY);
        });

        it("accepts the root itself, missing paths, regular directories and a symlinked root", () => {
            const rootLink = pth.join(base, "rootlink");
            linkDir(target, rootLink);
            fs.mkdirSync(pth.join(target, "sub"));
            const utils = new Utils();

            expect(() => utils.assertPathSafe(target, target)).to.not.throw();
            expect(() => utils.assertPathSafe(target, pth.join(target, "sub", "file.txt"))).to.not.throw();
            expect(() => utils.assertPathSafe(target, pth.join(target, "missing", "file.txt"))).to.not.throw();
            expect(() => utils.assertPathSafe(rootLink, pth.join(rootLink, "sub", "file.txt"))).to.not.throw();
        });
    });
});
