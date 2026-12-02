# 🛡️ DepShield

**DepShield** is a free website that checks your project's dependencies for known security vulnerabilities and tells you which version to upgrade to.

**Live:** https://urstrulyrammukesh.github.io/depshield/

![DepShield scan results](screenshots/results.jpg)

## What it does

1. Drop or paste a **`requirements.txt`**, **`package.json`**, **`package-lock.json`** or **`go.mod`**.
2. DepShield sends only the package **names and versions** to the open [OSV.dev](https://osv.dev) database (used by GitHub, Google and PyPI). Your code never leaves your browser.
3. You get every package at risk, sorted by severity (critical → low), with the CVE, a summary, a link to the advisory, and **the version that fixes it**.
4. Download the result as a Markdown report for your team or your pull request.

## Why I built it

I studied the repos of 25 top developers ([learning-from-the-greats](https://github.com/urstrulyrammukesh/learning-from-the-greats)). DepShield is my own idea built from three of their lessons:

| Lesson | From |
|---|---|
| Check your dependencies for known CVEs, locally | fabpot's *local-php-security-checker* (PHP only, command line) |
| Keep it small, fast and dependency-free | paulirish's *lite-youtube-embed*, sindresorhus's small modules |
| Make the smallest version that works, then explain it | karpathy's *nanoGPT* |

What is new in DepShield: it works for **Python, npm and Go** in one place, runs in a **browser with zero install**, and suggests the **exact upgrade** that fixes every listed issue.

## How it works (for interviews)

- **No backend, no framework.** One HTML page + one `parsers.js` file (~150 lines).
- **Parsing:** each file type has a pure function that returns `{name, version, ecosystem}`. Unpinned lines (like `numpy>=1.0`) are skipped and reported, not guessed.
- **One batch request** to `api.osv.dev/v1/querybatch` for all packages, then advisory details are fetched 6 at a time and cached.
- **Duplicate advisories** (the same CVE published by GitHub and PyPI) are merged.
- **Fix suggestion:** for each advisory, the smallest fixed version *newer than yours*; the overall suggestion is the highest of those, so one upgrade fixes everything listed.
- **Security of the page itself:** advisory text is written with `textContent`, never as HTML, so a malicious advisory cannot inject script.

## Run locally

```bash
python3 -m http.server 8000
```

Open http://localhost:8000. Parser tests: open http://localhost:8000/test.html (12 checks, all should say PASS).

## Use it as a library (GitHub Packages)

The parsers are published as an npm package on GitHub Packages: [`@urstrulyrammukesh/depshield`](https://github.com/urstrulyrammukesh/depshield/pkgs/npm/depshield).

```bash
echo "@urstrulyrammukesh:registry=https://npm.pkg.github.com" >> .npmrc
npm install @urstrulyrammukesh/depshield
```

```js
const { parseFile } = require("@urstrulyrammukesh/depshield");
const { type, deps, skipped } = parseFile("flask==1.0\nrequests==2.19.0\n");
// deps -> [{ name: "flask", version: "1.0", ecosystem: "PyPI" }, ...]  ready to send to api.osv.dev
```

GitHub Packages asks for a GitHub token to install, even for public packages (a token with `read:packages` in your `~/.npmrc`).

New versions are published by the [publish workflow](.github/workflows/publish.yml) when a tag like `v1.0.1` is pushed; it runs the tests first.

## Limits

DepShield is a helper, not a full audit. It only knows about **published** vulnerabilities, and for `package.json` ranges like `^4.17.0` it checks the lowest version in the range. For a full picture, scan your lockfile.

---

Made by **Ram Mukesh Yadav**, CSE @ NIT Srinagar · [Portfolio](https://urstrulyrammukesh.github.io) · Data: [OSV.dev](https://osv.dev) (CC-BY 4.0) · MIT License
