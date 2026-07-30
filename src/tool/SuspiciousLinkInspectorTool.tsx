import { useMemo, useState } from "react";
import { CopyButton } from "../components/CopyButton";
import { inspectSuspiciousLink } from "../lib/public-tools/suspicious-link";
const EXAMPLES = [
    {
        label: "Credentials trick",
        value: "https://accounts.example.com@198.51.100.8/login",
    },
    {
        label: "Encoded redirect",
        value: "https://example.com/continue?redirect=https%3A%2F%2Fanother.example%2Fsignin",
    },
    {
        label: "International hostname",
        value: "https://xn--pple-43d.com/security",
    },
] as const;
export function SuspiciousLinkInspectorTool() {
    const [input, setInput] = useState("");
    const result = useMemo(() => {
        if (!input.trim())
            return null;
        try {
            return { value: inspectSuspiciousLink(input), error: "" };
        }
        catch (error) {
            return {
                value: null,
                error: error instanceof Error
                    ? error.message
                    : "The link could not be inspected.",
            };
        }
    }, [input]);
    const severity = !result?.value
        ? null
        : result.value.findings.some((finding) => finding.level === "danger")
            ? "High caution"
            : result.value.findings.some((finding) => finding.level === "caution")
                ? "Review carefully"
                : "No obvious flags";
    return (<div className="security-workbench link-workbench">
      <section className="security-panel link-input-panel" aria-labelledby="link-input-heading">
        <div className="security-heading">
          <div>
            <h2 id="link-input-heading">Inspect any link</h2>
            <p>
              Review the real destination and warning signs before deciding
              whether to visit.
            </p>
          </div>
        </div>
        <div className="security-field">
          <label htmlFor="suspicious-link-input">Link or hostname</label>
          <textarea id="suspicious-link-input" value={input} rows={5} maxLength={8192} autoCapitalize="off" autoCorrect="off" spellCheck={false} placeholder="Paste a link such as https://example.com/path?next=…" onChange={(event) => setInput(event.target.value)}/>
          <small>{input.length.toLocaleString()} / 8,192 characters</small>
        </div>
        <div className="link-examples" aria-label="Inspection examples">
          <span>Try an example:</span>
          {EXAMPLES.map((example) => (<button type="button" key={example.label} onClick={() => setInput(example.value)}>
              {example.label}
            </button>))}
        </div>
        {result?.error ? (<p className="security-error" role="alert">
            {result.error}
          </p>) : null}
        <div className="security-actions">
          <button type="button" className="text-button" disabled={!input} onClick={() => setInput("")}>
            Clear
          </button>
        </div>
      </section>

      {result?.value ? (<>
          <section className={`security-panel link-destination ${severity === "High caution" ? "danger" : severity === "Review carefully" ? "caution" : "info"}`} aria-labelledby="link-destination-heading">
            <div className="link-risk-heading">
              <div>
                <span>Structural assessment</span>
                <strong>{severity}</strong>
              </div>
              <div className="link-risk-meter" role="meter" aria-label="Structural warning score" aria-valuemin={0} aria-valuemax={100} aria-valuenow={result.value.score}>
                <span style={{ width: `${result.value.score}%` }}/>
              </div>
            </div>
            <h2 id="link-destination-heading">Destination details</h2>
            <dl className="link-parts">
              <div>
                <dt>True hostname</dt>
                <dd>
                  <code>{result.value.hostnameUnicode}</code>
                  <CopyButton text={result.value.hostnameUnicode} toolSlug="suspicious-link-detector" className="text-button">
                    Copy
                  </CopyButton>
                </dd>
              </div>
              {result.value.hostnameUnicode !== result.value.hostnameAscii ? (<div>
                  <dt>ASCII / punycode</dt>
                  <dd>
                    <code>{result.value.hostnameAscii}</code>
                  </dd>
                </div>) : null}
              <div>
                <dt>Protocol</dt>
                <dd>
                  <code>{result.value.protocol}</code>
                  {result.value.inferredHttps ? (<small>HTTPS assumed because no scheme was entered</small>) : null}
                </dd>
              </div>
              <div>
                <dt>Port</dt>
                <dd>
                  <code>{result.value.port || "Default"}</code>
                </dd>
              </div>
              <div>
                <dt>Path and parameters</dt>
                <dd>
                  <code className="link-long-value">
                    {result.value.path || "/"}
                  </code>
                </dd>
              </div>
            </dl>
            <CopyButton text={result.value.normalizedUrl} toolSlug="suspicious-link-detector" className="secondary-button">
              Copy normalized link
            </CopyButton>
          </section>

          <section className="security-panel link-findings" aria-labelledby="link-findings-heading">
            <div className="security-heading">
              <div>
                <h2 id="link-findings-heading">What to review</h2>
                <p>
                  Warnings describe structure, not the reputation or current
                  content of a site.
                </p>
              </div>
              <span>
                {result.value.findings.length}{" "}
                {result.value.findings.length === 1 ? "finding" : "findings"}
              </span>
            </div>
            <ul>
              {result.value.findings.map((finding) => (<li key={finding.code} className={finding.level}>
                  <span aria-hidden="true">
                    {finding.level === "danger"
                    ? "!"
                    : finding.level === "caution"
                        ? "?"
                        : "i"}
                  </span>
                  <div>
                    <strong>{finding.title}</strong>
                    <p>{finding.detail}</p>
                  </div>
                </li>))}
            </ul>
          </section>

          {result.value.nestedUrls.length ? (<section className="security-panel link-nested" aria-labelledby="link-nested-heading">
              <div className="security-heading">
                <div>
                  <h2 id="link-nested-heading">Possible nested destinations</h2>
                  <p>
                    These strings were found inside the outer link. They have
                    not been opened.
                  </p>
                </div>
              </div>
              <ul>
                {result.value.nestedUrls.map((url) => (<li key={url}>
                    <code>{url}</code>
                    <CopyButton text={url} toolSlug="suspicious-link-detector" className="text-button">
                      Copy
                    </CopyButton>
                  </li>))}
              </ul>
            </section>) : null}
        </>) : (<section className="security-panel link-guide">
          <h2>Read a hostname from right to left</h2>
          <div className="hostname-guide" aria-label="Hostname reading example">
            <span>login</span>
            <b>.</b>
            <span>accounts</span>
            <b>.</b>
            <strong>example.com</strong>
          </div>
          <p>
            The registered domain is normally near the right-hand end. Text
            before it, including convincing brand words can be controlled by
            someone else.
          </p>
        </section>)}

      <div className="security-callout">
        <strong>A structural review is only one safety check.</strong>
        <span>
          An ordinary-looking link can still be malicious. Verify unexpected
          messages through a separate trusted channel.
        </span>
      </div>
    </div>);
}
