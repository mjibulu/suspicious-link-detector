const PUNYCODE_BASE = 36;
const PUNYCODE_TMIN = 1;
const PUNYCODE_TMAX = 26;
const PUNYCODE_SKEW = 38;
const PUNYCODE_DAMP = 700;
const PUNYCODE_INITIAL_BIAS = 72;
const PUNYCODE_INITIAL_N = 128;

function punycodeDigit(character: string): number {
  const code = character.codePointAt(0) ?? 0;
  if (code >= 48 && code <= 57) return code - 22;
  if (code >= 65 && code <= 90) return code - 65;
  if (code >= 97 && code <= 122) return code - 97;
  return PUNYCODE_BASE;
}

function adaptPunycode(deltaValue: number, points: number, first: boolean) {
  let delta = first ? Math.floor(deltaValue / PUNYCODE_DAMP) : deltaValue >> 1;
  delta += Math.floor(delta / points);
  let k = 0;
  while (delta > ((PUNYCODE_BASE - PUNYCODE_TMIN) * PUNYCODE_TMAX) >> 1) {
    delta = Math.floor(delta / (PUNYCODE_BASE - PUNYCODE_TMIN));
    k += PUNYCODE_BASE;
  }
  return (
    k +
    Math.floor(
      ((PUNYCODE_BASE - PUNYCODE_TMIN + 1) * delta) /
        (delta + PUNYCODE_SKEW),
    )
  );
}

export function decodePunycodeLabel(label: string): string {
  if (!label.toLowerCase().startsWith("xn--")) return label;
  const input = label.slice(4);
  const output: number[] = [];
  const delimiter = input.lastIndexOf("-");
  let index = 0;
  if (delimiter >= 0) {
    for (const character of input.slice(0, delimiter)) {
      output.push(character.codePointAt(0)!);
    }
    index = delimiter + 1;
  }
  let n = PUNYCODE_INITIAL_N;
  let i = 0;
  let bias = PUNYCODE_INITIAL_BIAS;
  while (index < input.length) {
    const oldI = i;
    let weight = 1;
    for (let k = PUNYCODE_BASE; ; k += PUNYCODE_BASE) {
      if (index >= input.length) throw new Error("Invalid punycode hostname.");
      const digit = punycodeDigit(input[index]);
      index += 1;
      if (digit >= PUNYCODE_BASE) throw new Error("Invalid punycode hostname.");
      i += digit * weight;
      const threshold =
        k <= bias + PUNYCODE_TMIN
          ? PUNYCODE_TMIN
          : k >= bias + PUNYCODE_TMAX
            ? PUNYCODE_TMAX
            : k - bias;
      if (digit < threshold) break;
      weight *= PUNYCODE_BASE - threshold;
    }
    const length = output.length + 1;
    bias = adaptPunycode(i - oldI, length, oldI === 0);
    n += Math.floor(i / length);
    i %= length;
    if (n > 0x10ffff) throw new Error("Invalid punycode hostname.");
    output.splice(i, 0, n);
    i += 1;
  }
  return String.fromCodePoint(...output);
}

export function hostnameToUnicode(hostname: string): string {
  return hostname
    .split(".")
    .map((label) => {
      try {
        return decodePunycodeLabel(label);
      } catch {
        return label;
      }
    })
    .join(".");
}

export type LinkRiskLevel = "info" | "caution" | "danger";

export interface LinkFinding {
  code: string;
  level: LinkRiskLevel;
  title: string;
  detail: string;
}

export interface LinkInspection {
  normalizedUrl: string;
  protocol: string;
  hostnameAscii: string;
  hostnameUnicode: string;
  port: string;
  path: string;
  inferredHttps: boolean;
  nestedUrls: string[];
  findings: LinkFinding[];
  score: number;
}

function safelyDecode(value: string, rounds = 3) {
  let output = value;
  let completed = 0;
  for (let index = 0; index < rounds; index += 1) {
    try {
      const decoded = decodeURIComponent(output);
      if (decoded === output) break;
      output = decoded;
      completed += 1;
    } catch {
      break;
    }
  }
  return { value: output, rounds: completed };
}

export function inspectSuspiciousLink(input: string): LinkInspection {
  const trimmed = input.trim();
  if (!trimmed || trimmed.length > 8_192) {
    throw new Error(
      trimmed
        ? "The link is too long to inspect safely."
        : "Paste a link to inspect.",
    );
  }
  const hasScheme = /^[a-z][a-z0-9+.-]*:/iu.test(trimmed);
  let url: URL;
  try {
    url = new URL(hasScheme ? trimmed : `https://${trimmed}`);
  } catch {
    throw new Error("Enter a complete, valid link or hostname.");
  }

  const findings: LinkFinding[] = [];
  const add = (
    code: string,
    level: LinkRiskLevel,
    title: string,
    detail: string,
  ) => findings.push({ code, level, title, detail });
  const protocol = url.protocol.toLowerCase();
  const hostnameAscii = url.hostname.toLowerCase();
  const hostnameUnicode = hostnameToUnicode(hostnameAscii);

  if (!["http:", "https:"].includes(protocol)) {
    add(
      "risky_protocol",
      "danger",
      "Risky or unusual protocol",
      `The link uses ${protocol || "an unknown protocol"} instead of HTTP or HTTPS.`,
    );
  } else if (protocol === "http:") {
    add(
      "unencrypted_http",
      "caution",
      "Unencrypted HTTP",
      "Traffic to this link would not be protected by HTTPS.",
    );
  }
  if (url.username || url.password) {
    add(
      "embedded_credentials",
      "danger",
      "Credentials before the hostname",
      "Text before @ can make a different hostname look trustworthy.",
    );
  }
  if (hostnameAscii.includes("xn--")) {
    add(
      "punycode",
      "caution",
      "Internationalized hostname",
      `The ASCII hostname decodes to ${hostnameUnicode}. Check every character carefully.`,
    );
  }
  const scripts = new Set<string>();
  if (/[a-z]/iu.test(hostnameUnicode)) scripts.add("Latin");
  if (/[\u0370-\u03ff]/u.test(hostnameUnicode)) scripts.add("Greek");
  if (/[\u0400-\u04ff]/u.test(hostnameUnicode)) scripts.add("Cyrillic");
  if (scripts.size > 1) {
    add(
      "mixed_scripts",
      "danger",
      "Mixed writing systems",
      `The hostname mixes ${[...scripts].join(", ")} characters, which can conceal lookalikes.`,
    );
  }
  if (url.port && !["80", "443"].includes(url.port)) {
    add(
      "unusual_port",
      "caution",
      "Unusual network port",
      `The link explicitly uses port ${url.port}.`,
    );
  }
  if (
    /^(?:\d{1,3}\.){3}\d{1,3}$/u.test(hostnameAscii) ||
    hostnameAscii.startsWith("[")
  ) {
    add(
      "ip_hostname",
      "caution",
      "IP address instead of a domain",
      "The destination is identified by an IP address rather than a recognizable domain.",
    );
  }
  const labels = hostnameAscii.split(".");
  if (labels.length > 5) {
    add(
      "many_subdomains",
      "caution",
      "Many hostname levels",
      "The hostname has an unusually deep subdomain chain. Read it from right to left.",
    );
  }
  if (hostnameAscii.length > 100 || labels.some((label) => label.length > 40)) {
    add(
      "long_hostname",
      "caution",
      "Unusually long hostname",
      "Long labels can hide the registrable part of a domain.",
    );
  }
  if (trimmed.length > 2_000) {
    add(
      "long_url",
      "caution",
      "Very long link",
      "The full link is long enough to conceal important destination details.",
    );
  }
  const decoded = safelyDecode(url.href);
  if (
    decoded.rounds >= 2 ||
    (trimmed.match(/%[0-9a-f]{2}/giu)?.length ?? 0) > 12
  ) {
    add(
      "excessive_encoding",
      "caution",
      "Heavy URL encoding",
      "Repeated or excessive percent-encoding can obscure the actual destination.",
    );
  }

  const nestedUrls = new Set<string>();
  const redirectNames =
    /^(?:url|uri|target|dest|destination|redirect|redirect_uri|redirect_url|continue|next|return|returnto|return_url|u|link)$/iu;
  for (const [name, value] of url.searchParams) {
    const decodedValue = safelyDecode(value).value;
    const matches = decodedValue.match(/https?:\/\/[^\s"'<>]+/giu) ?? [];
    for (const match of matches) nestedUrls.add(match.slice(0, 2_048));
    if (redirectNames.test(name) && value) {
      add(
        "redirect_parameter",
        "caution",
        "Redirect-style parameter",
        `The “${name}” parameter may send the browser to another destination.`,
      );
    }
  }
  for (const match of decoded.value.match(/https?:\/\/[^\s"'<>]+/giu) ?? []) {
    if (match !== url.href) nestedUrls.add(match.slice(0, 2_048));
  }
  if (nestedUrls.size) {
    add(
      "nested_url",
      "caution",
      "Another link is embedded",
      "The outer link contains one or more possible destination URLs.",
    );
  }
  if (url.hash && /(?:access_token|token|code|password)=/iu.test(url.hash)) {
    add(
      "sensitive_fragment",
      "danger",
      "Sensitive-looking fragment",
      "The part after # contains a credential-like parameter.",
    );
  }
  if (!findings.length) {
    add(
      "no_obvious_flags",
      "info",
      "No obvious structural warning signs",
      "This only means the link structure looks ordinary; it does not prove the destination is safe.",
    );
  }
  const score = Math.min(
    100,
    findings.reduce(
      (total, finding) =>
        total +
        (finding.level === "danger"
          ? 35
          : finding.level === "caution"
            ? 15
            : 0),
      0,
    ),
  );
  return {
    normalizedUrl: url.href,
    protocol,
    hostnameAscii,
    hostnameUnicode,
    port: url.port,
    path: `${url.pathname}${url.search}${url.hash}`,
    inferredHttps: !hasScheme,
    nestedUrls: [...nestedUrls],
    findings,
    score,
  };
}
