# Suspicious Link Detector

Inspect a pasted URL without opening it and review its real host, encoding, redirects, credentials, port, and lookalike-domain signals.

[Features](#features) · [Usage](#usage) · [Run locally](#run-locally) · [Contributing](./.github/CONTRIBUTING.md) · [Licence](./LICENSE)

## Features

- Accepts complete links or hostnames and normalizes the address for inspection
- Separates scheme, credentials, hostname, port, path, query, and fragment details
- Displays both Unicode and ASCII or punycode hostname forms
- Checks for embedded credentials, unusual ports, risky protocols, excessive encoding, and confusing host structure
- Finds nested URLs and common redirect parameters without following them
- Explainable lookalike-domain indicators with a structural warning score
- Copyable normalized addresses, hostnames, and nested destinations plus a hostname-reading guide

## Screenshot

![Suspicious Link Detector screenshot](./public/tool-preview.webp)

## Usage

1. Paste a complete link or hostname, or load one of the included examples.
2. Confirm the normalized address and read the true hostname from right to left.
3. Review credentials, protocol, port, path, query, Unicode or punycode form, and the structural warning score.
4. Inspect every highlighted finding and any nested or redirect destination without opening it.
5. Copy the relevant address details and use them with the source and context of the message before deciding what to do.

## Browser support

Works with current versions of Chrome/Chromium, Firefox, and Safari.

- Clipboard copying may require a user gesture or clipboard permission.
- The inspector analyses URL structure and lookalike signals; it does not provide a live reputation verdict.

## Run locally

You’ll need Git, Corepack, and Node.js 22.13.x or 24.x.

```bash
git clone https://github.com/mjibulu/suspicious-link-detector.git
cd suspicious-link-detector
corepack enable
pnpm install --frozen-lockfile
pnpm run dev
```

Open the local URL shown in the terminal.

## Checks

```bash
pnpm run check
pnpm run verify
```

## Build

```bash
pnpm run build
```

The production files are created in `dist/` and can be hosted on GitHub Pages, Netlify, Cloudflare Pages, Vercel, or any static host.

## Privacy

The app runs in your browser and does not include analytics, ads, or telemetry.

This tool does not require persistent browser storage.

This tool uses: URL parser, Clipboard API. Availability may vary by browser.

## Contributing

Issues and pull requests are welcome. See the [contribution guide](./.github/CONTRIBUTING.md) before submitting changes.

## Credits

Created by Mujeeb for [eBURP](https://eburp.com/).

## Licence

Licensed under the [MIT Licence](./LICENSE). Third-party dependencies keep their respective licences.
