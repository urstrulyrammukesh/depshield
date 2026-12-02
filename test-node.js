// Same checks as test.html, for Node (used by the publish workflow before releasing).
const assert = require("assert");
const K = require("./parsers.js");

let r = K.parseFile("# comment\nFlask==1.0\nrequests[socks]==2.19.0  # inline\nnumpy>=1.0\n-r other.txt\nurllib3==1.24.1; python_version>'3'\n", "requirements.txt");
assert.deepStrictEqual(r.deps.map((d) => d.name + "@" + d.version), ["flask@1.0", "requests@2.19.0", "urllib3@1.24.1"]);
assert.deepStrictEqual(r.skipped, ["numpy>=1.0"]);

r = K.parseFile('{"dependencies":{"lodash":"^4.17.15","x":"latest","axios":"~0.21.0"},"devDependencies":{"jest":"29.0.0"}}');
assert.strictEqual(r.type, "package.json");
assert.deepStrictEqual(r.deps.map((d) => d.name + "@" + d.version), ["lodash@4.17.15", "axios@0.21.0", "jest@29.0.0"]);

r = K.parseFile('{"lockfileVersion":3,"packages":{"":{"name":"app"},"node_modules/minimist":{"version":"1.2.0"},"node_modules/a/node_modules/minimist":{"version":"1.2.0"},"node_modules/@scope/pkg":{"version":"2.0.0"}}}');
assert.deepStrictEqual(r.deps.map((d) => d.name + "@" + d.version), ["minimist@1.2.0", "@scope/pkg@2.0.0"]);

assert.throws(() => K.parseFile('{"lockfileVersion":1,"dependencies":{}}'), /v1/);

r = K.parseFile("module example.com/app\n\ngo 1.21\n\nrequire (\n\tgithub.com/gin-gonic/gin v1.6.0\n)\n", "go.mod");
assert.deepStrictEqual(r.deps.map((d) => d.name + "@" + d.version), ["github.com/gin-gonic/gin@1.6.0"]);

const v = K.summarizeVuln({ id: "GHSA-1", aliases: ["CVE-2020-1"], database_specific: { severity: "MODERATE" },
  affected: [{ package: { name: "Flask" }, ranges: [{ events: [{ fixed: "1.0.1" }] }] }] }, "flask");
assert.deepStrictEqual([v.severity, v.cve, v.fixed], ["medium", "CVE-2020-1", ["1.0.1"]]);

console.log("all DepShield parser tests passed");
