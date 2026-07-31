# Suspicious Link Detector

Inspect a pasted URL without opening it and review its real host, encoding, redirects, credentials, port, and lookalike-domain signals.

## Features

- Accepts complete links or hostnames and normalizes the address for inspection
- Separates scheme, credentials, hostname, port, path, query, and fragment details
- Displays both Unicode and ASCII or punycode hostname forms
- Checks for embedded credentials, unusual ports, risky protocols, excessive encoding, and confusing host structure
- Finds nested URLs and common redirect parameters without following them
- Explainable lookalike-domain indicators with a structural warning score
- Copyable normalized addresses, hostnames, and nested destinations plus a hostname-reading guide

## Screenshot

![Suspicious Link Detector interface](./public/tool-preview.webp)

## How to use

1. Paste a complete link or hostname, or load one of the included examples.
2. Confirm the normalized address and read the true hostname from right to left.
3. Review credentials, protocol, port, path, query, Unicode or punycode form, and the structural warning score.
4. Inspect every highlighted finding and any nested or redirect destination without opening it.
5. Copy the relevant address details and use them with the source and context of the message before deciding what to do.

## Browser support and limitations

The current stable releases of Chromium, Firefox, and Safari are supported.

- Clipboard copying may require a user gesture or clipboard permission.
- The inspector analyses URL structure and lookalike signals; it does not provide a live reputation verdict.

## Clone and run locally

Requirements:

- Git
- Node.js 22.13.x or Node.js 24.x (recommended)
- Corepack

```bash
git clone https://github.com/mjibulu/suspicious-link-detector.git
cd suspicious-link-detector
corepack enable
pnpm install --frozen-lockfile
pnpm run dev
```

The development server prints the local URL to open in your browser.

## Verify

Fast checks:

```bash
pnpm run check
```

Complete browser verification:

```bash
pnpm run verify
```

## Build and host

```bash
pnpm run build
```

Upload the contents of `dist/` to a static host. The application supports both
root and subdirectory hosting and needs no environment variables.

The same output can be deployed with GitHub Pages, Netlify, Cloudflare Pages,
Vercel static hosting, or an ordinary file upload.

## Data and network behaviour

The application ships without analytics or telemetry. Tool processing occurs
in the browser, and the primary browser tests fail unexpected external
requests. See [PRIVACY.md](./PRIVACY.md) for the storage and browser API
inventory.

## Contributing

Issues and pull requests are welcome. Read
[CONTRIBUTING.md](./CONTRIBUTING.md) before submitting a change.

## Credits

Created by M. Jibulu for [eBURP](https://eburp.com/).

## Licence

Original code is available under the [MIT Licence](./LICENSE). Dependencies and
assets retain their own licences; see
[THIRD_PARTY_NOTICES.md](./THIRD_PARTY_NOTICES.md).
