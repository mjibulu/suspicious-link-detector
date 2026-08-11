import { useMemo, useState } from "react";
import { useLocale, useTranslations } from "use-intl";
import { CopyButton } from "../components/CopyButton";
import { inspectSuspiciousLink, LinkInspectionError, type LinkFinding, } from "../lib/public-tools/suspicious-link";
const EXAMPLES = [
    {
        labelKey: "credentials",
        value: "https://accounts.example.com@198.51.100.8/login",
    },
    {
        labelKey: "redirect",
        value: "https://example.com/continue?redirect=https%3A%2F%2Fanother.example%2Fsignin",
    },
    {
        labelKey: "international",
        value: "https://xn--pple-43d.com/security",
    },
] as const;
export function SuspiciousLinkInspectorTool() {
    const locale = useLocale();
    const t = useTranslations("tools.privacy.suspicious-link-detector.tool");
    const [input, setInput] = useState("");
    const result = useMemo(() => {
        if (!input.trim())
            return null;
        try {
            return { value: inspectSuspiciousLink(input), errorKey: null };
        }
        catch (error) {
            return {
                value: null,
                errorKey: error instanceof LinkInspectionError ? error.code : "failed",
            };
        }
    }, [input]);
    const severity = !result?.value
        ? null
        : result.value.findings.some((finding) => finding.level === "danger")
            ? "high"
            : result.value.findings.some((finding) => finding.level === "caution")
                ? "review"
                : "none";
    const findingValues = (finding: LinkFinding) => {
        const values = { ...finding.values };
        if (finding.code === "mixed_scripts" && values.scripts) {
            values.scripts = values.scripts
                .split(",")
                .map((script) => t(`scripts.${script}`))
                .join(", ");
        }
        return values;
    };
    return (<div className="security-workbench link-workbench">
      <section className="security-panel link-input-panel" aria-labelledby="link-input-heading">
        <div className="security-heading">
          <div>
            <h2 id="link-input-heading">{t("input.heading")}</h2>
            <p>{t("input.description")}</p>
          </div>
        </div>
        <div className="security-field">
          <label htmlFor="suspicious-link-input">{t("input.label")}</label>
          <textarea id="suspicious-link-input" value={input} rows={5} maxLength={8192} autoCapitalize="off" autoCorrect="off" spellCheck={false} placeholder={t("input.placeholder")} onChange={(event) => setInput(event.target.value)}/>
          <small>{t("input.counter", { count: input.length.toLocaleString(locale) })}</small>
        </div>
        <div className="link-examples" aria-label={t("input.examplesAria")}>
          <span>{t("input.tryExample")}</span>
          {EXAMPLES.map((example) => (<button type="button" key={example.labelKey} onClick={() => setInput(example.value)}>
              {t(`examples.${example.labelKey}`)}
            </button>))}
        </div>
        {result?.errorKey ? (<p className="security-error" role="alert">
            {t(`errors.${result.errorKey}`)}
          </p>) : null}
        <div className="security-actions">
          <button type="button" className="text-button" disabled={!input} onClick={() => setInput("")}>
            {t("input.clear")}
          </button>
        </div>
      </section>

      {result?.value ? (<>
          <section className={`security-panel link-destination ${severity === "high" ? "danger" : severity === "review" ? "caution" : "info"}`} aria-labelledby="link-destination-heading">
            <div className="link-risk-heading">
              <div>
                <span>{t("destination.assessment")}</span>
                <strong>{severity ? t(`severity.${severity}`) : ""}</strong>
              </div>
              <div className="link-risk-meter" role="meter" aria-label={t("destination.meterAria")} aria-valuemin={0} aria-valuemax={100} aria-valuenow={result.value.score}>
                <span style={{ width: `${result.value.score}%` }}/>
              </div>
            </div>
            <h2 id="link-destination-heading">{t("destination.heading")}</h2>
            <dl className="link-parts">
              <div>
                <dt>{t("destination.hostname")}</dt>
                <dd>
                  <code>{result.value.hostnameUnicode}</code>
                  <CopyButton text={result.value.hostnameUnicode} toolSlug="suspicious-link-detector" className="text-button">
                    {t("destination.copy")}
                  </CopyButton>
                </dd>
              </div>
              {result.value.hostnameUnicode !== result.value.hostnameAscii ? (<div>
                  <dt>{t("destination.punycode")}</dt>
                  <dd>
                    <code>{result.value.hostnameAscii}</code>
                  </dd>
                </div>) : null}
              <div>
                <dt>{t("destination.protocol")}</dt>
                <dd>
                  <code>{result.value.protocol}</code>
                  {result.value.inferredHttps ? (<small>{t("destination.assumedHttps")}</small>) : null}
                </dd>
              </div>
              <div>
                <dt>{t("destination.port")}</dt>
                <dd>
                  <code>{result.value.port || t("destination.defaultPort")}</code>
                </dd>
              </div>
              <div>
                <dt>{t("destination.path")}</dt>
                <dd>
                  <code className="link-long-value">
                    {result.value.path || "/"}
                  </code>
                </dd>
              </div>
            </dl>
            <CopyButton text={result.value.normalizedUrl} toolSlug="suspicious-link-detector" className="secondary-button">
              {t("destination.copyNormalized")}
            </CopyButton>
          </section>

          <section className="security-panel link-findings" aria-labelledby="link-findings-heading">
            <div className="security-heading">
              <div>
                <h2 id="link-findings-heading">{t("findings.heading")}</h2>
                <p>{t("findings.description")}</p>
              </div>
              <span>
                {t("findings.count", { count: result.value.findings.length })}
              </span>
            </div>
            <ul>
              {result.value.findings.map((finding) => (<li key={finding.code} className={finding.level}>
                  <span aria-hidden="true">
                    {finding.level === "danger"
                    ? t("findings.dangerIcon")
                    : finding.level === "caution"
                        ? t("findings.cautionIcon")
                        : t("findings.infoIcon")}
                  </span>
                  <div>
                    <strong>{t(`findings.${finding.code}.title`)}</strong>
                    <p>
                      {t(`findings.${finding.code}.detail`, findingValues(finding))}
                    </p>
                  </div>
                </li>))}
            </ul>
          </section>

          {result.value.nestedUrls.length ? (<section className="security-panel link-nested" aria-labelledby="link-nested-heading">
              <div className="security-heading">
                <div>
                  <h2 id="link-nested-heading">{t("nested.heading")}</h2>
                  <p>{t("nested.description")}</p>
                </div>
              </div>
              <ul>
                {result.value.nestedUrls.map((url) => (<li key={url}>
                    <code>{url}</code>
                    <CopyButton text={url} toolSlug="suspicious-link-detector" className="text-button">
                      {t("nested.copy")}
                    </CopyButton>
                  </li>))}
              </ul>
            </section>) : null}
        </>) : (<section className="security-panel link-guide">
          <h2>{t("guide.heading")}</h2>
          <div className="hostname-guide" aria-label={t("guide.aria")}>
            <span>{t("guide.login")}</span>
            <b>.</b>
            <span>{t("guide.accounts")}</span>
            <b>.</b>
            <strong>{t("guide.domain")}</strong>
          </div>
          <p>{t("guide.body")}</p>
        </section>)}

      <div className="security-callout">
        <strong>{t("callout.heading")}</strong>
        <span>{t("callout.body")}</span>
      </div>
    </div>);
}
