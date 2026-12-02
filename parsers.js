/* DepShield: turn a dependency file into a list of {name, version, ecosystem}.
   Pure functions, no network. Supported:
   - requirements.txt (Python, pinned with ==)
   - package.json (npm; ^ and ~ ranges use their lowest version)
   - package-lock.json (npm v2/v3 lockfiles: exact versions)
   - go.mod (Go modules) */
(function (root) {
  "use strict";

  function cleanVersion(v) {
    if (typeof v !== "string") return null;
    v = v.trim().replace(/^[\^~=v]+/, "").replace(/^>=\s*/, "");
    return /^\d+(\.\d+){0,3}([-.+][0-9A-Za-z.-]+)?$/.test(v) ? v : null;
  }

  function parseRequirements(text) {
    const out = [], skipped = [];
    for (let line of text.split(/\r?\n/)) {
      line = line.replace(/\s+#.*$/, "").trim();
      if (!line || line.startsWith("#") || line.startsWith("-")) continue;
      line = line.split(";")[0].trim();                           // drop environment markers
      const m = line.match(/^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*==\s*([^\s,]+)$/);
      if (m) out.push({ name: m[1].toLowerCase(), version: m[3], ecosystem: "PyPI" });
      else skipped.push(line);
    }
    return { deps: out, skipped };
  }

  function parsePackageJson(obj) {
    const out = [], skipped = [];
    for (const key of ["dependencies", "devDependencies", "optionalDependencies"]) {
      for (const [name, range] of Object.entries(obj[key] || {})) {
        const v = cleanVersion(range);
        if (v) out.push({ name, version: v, ecosystem: "npm", dev: key === "devDependencies" });
        else skipped.push(name + "@" + range);
      }
    }
    return { deps: out, skipped };
  }

  function parsePackageLock(obj) {
    const out = [], seen = new Set();
    for (const [path, info] of Object.entries(obj.packages || {})) {
      if (!path || !info || !info.version) continue;
      const name = info.name || path.split("node_modules/").pop();
      const key = name + "@" + info.version;
      if (seen.has(key)) continue;
      seen.add(key);
      out.push({ name, version: info.version, ecosystem: "npm", dev: !!info.dev });
    }
    return { deps: out, skipped: [] };
  }

  function parseGoMod(text) {
    const out = [], skipped = [];
    let inBlock = false;
    for (let line of text.split(/\r?\n/)) {
      line = line.replace(/\/\/.*$/, "").trim();
      if (!line) continue;
      if (/^require\s*\($/.test(line)) { inBlock = true; continue; }
      if (inBlock && line === ")") { inBlock = false; continue; }
      const m = (inBlock ? line : line.replace(/^require\s+/, "")).match(/^(\S+)\s+v(\S+)$/);
      if ((inBlock || /^require\s/.test(line)) && m) out.push({ name: m[1], version: m[2].replace(/\+incompatible$/, ""), ecosystem: "Go" });
    }
    return { deps: out, skipped };
  }

  /* Detect the file type from its name or content. */
  function parseFile(text, filename) {
    const name = (filename || "").toLowerCase();
    const trimmed = text.trim();
    if (name.endsWith("go.mod") || /^module\s+\S+/m.test(trimmed) && /^go\s+\d/m.test(trimmed)) return { type: "go.mod", ...parseGoMod(text) };
    if (trimmed.startsWith("{")) {
      let obj;
      try { obj = JSON.parse(trimmed); } catch (e) { throw new Error("That looks like JSON but it does not parse: " + e.message); }
      if (obj.lockfileVersion && obj.packages) return { type: "package-lock.json", ...parsePackageLock(obj) };
      if (obj.lockfileVersion) throw new Error("This is an old (v1) package-lock.json. Run `npm install` with npm 7+ to update it, or paste package.json instead.");
      return { type: "package.json", ...parsePackageJson(obj) };
    }
    return { type: "requirements.txt", ...parseRequirements(text) };
  }

  /* Pull the useful facts out of one OSV vulnerability record. */
  function summarizeVuln(v, pkgName) {
    const sev = (v.database_specific && v.database_specific.severity) || "";
    const fixed = [];
    for (const a of v.affected || []) {
      if (a.package && a.package.name && a.package.name.toLowerCase() !== pkgName.toLowerCase()) continue;
      for (const r of a.ranges || []) for (const e of r.events || []) if (e.fixed) fixed.push(e.fixed);
    }
    const cve = (v.aliases || []).find((x) => x.startsWith("CVE-"));
    return {
      id: v.id,
      cve: cve || null,
      summary: v.summary || (v.details || "").split("\n")[0].slice(0, 160) || "No summary given",
      severity: normalizeSeverity(sev),
      fixed: [...new Set(fixed)],
      url: "https://osv.dev/vulnerability/" + encodeURIComponent(v.id),
    };
  }

  function normalizeSeverity(s) {
    s = String(s).toUpperCase();
    if (s === "CRITICAL") return "critical";
    if (s === "HIGH") return "high";
    if (s === "MODERATE" || s === "MEDIUM") return "medium";
    if (s === "LOW") return "low";
    return "unknown";
  }

  const api = { parseFile, parseRequirements, parsePackageJson, parsePackageLock, parseGoMod, summarizeVuln, cleanVersion };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.DepShield = api;
})(this);
