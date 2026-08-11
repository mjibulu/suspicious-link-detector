import {
  hostnameToUnicode,
  inspectSuspiciousLink,
  LinkInspectionError,
} from "../suspicious-link";

describe("suspicious link inspection", () => {
  it("reveals the real host and nested redirect without making a request", () => {
    const result = inspectSuspiciousLink(
      "http://trusted.example@xn--pple-43d.com:8080/login?redirect=https%3A%2F%2Fevil.example",
    );
    expect(result.hostnameAscii).toBe("xn--pple-43d.com");
    expect(result.hostnameUnicode).toBe("аpple.com");
    expect(result.nestedUrls).toContain("https://evil.example");
    expect(result.findings.map(({ code }) => code)).toEqual(
      expect.arrayContaining([
        "embedded_credentials",
        "punycode",
        "mixed_scripts",
        "unusual_port",
        "redirect_parameter",
        "nested_url",
      ]),
    );
  });

  it("infers HTTPS for a hostname and never claims the result is safe", () => {
    const result = inspectSuspiciousLink("example.com/path");
    expect(result.inferredHttps).toBe(true);
    expect(result.normalizedUrl).toBe("https://example.com/path");
    expect(result.findings[0]?.code).toBe("no_obvious_flags");
  });

  it("handles punycode and rejects malformed or oversized input", () => {
    expect(hostnameToUnicode("xn--pple-43d.com")).toBe("аpple.com");
    expect(() => inspectSuspiciousLink("https://[")).toThrow(
      LinkInspectionError,
    );
    try {
      inspectSuspiciousLink("https://[");
    } catch (error) {
      expect(error).toMatchObject({ code: "invalid" });
    }
    try {
      inspectSuspiciousLink("a".repeat(8_193));
    } catch (error) {
      expect(error).toMatchObject({ code: "too_long" });
    }
  });
});
