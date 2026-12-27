# Client Vault (demo)

A small client list that runs from a single folder, refuses to store secrets and exports only encrypted files.

| Desktop | Mobile |
|---|---|
| ![Desktop: a pasted key is refused](docs/desktop.png) | <img src="docs/mobile.png" width="260" alt="Mobile layout"> |

## Problem
Small businesses keep client notes in spreadsheets: keys and passwords end up in them, and copies travel unencrypted.

## Solution
- Text that looks like a password or API key is refused.
- Export is encrypted with a passphrase (PBKDF2-SHA-256, 600,000 iterations, AES-256-GCM).
- An opened file is rebuilt from known fields only; prototype keys are dropped and all text is escaped.
- A Content Security Policy blocks every network request.

## Architecture
```
index.html + app.css    page
app.js                  events and rendering
vault.js                cleaning, secret detection, encryption (browser and Node)
test.mjs                tests for vault.js
```

## Technologies
HTML, CSS, JavaScript, Web Crypto API, `node:test`. No dependencies, no build step, no server.

## Run
Open `index.html` in a browser. Tests (Node 20+): `node test.mjs`

## Test results (19 December 2026)
- `node test.mjs`: 6 passed, 0 failed (Node 24.20.0).
- In a Chromium browser over localhost: export, re-open with the right passphrase and refusal of a wrong one worked.

## Limitations
- A demonstration: the list is not saved and is reset on reload.
- Secret detection is pattern based and will miss some secrets.
- Protection depends on the strength of the passphrase. No independent security review.
- Only checked in Chromium-based browsers.

## Our contribution
A reduced demonstration derived from the safety functions of an internal MyWebgenix tool. The commercial parts of that tool are not included. All data is invented. Developed with AI assistance (Claude Code), directed, reviewed and tested by Dimitris Panagos.

## Licence
All rights reserved. See [LICENSE](LICENSE).

## Contact
Questions about this sample, or a similar small task: mywebgenix@gmail.com
