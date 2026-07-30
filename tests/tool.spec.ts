import { expect, test } from "@playwright/test";
import { createExternalRequestGuard } from "../src/lib/network-guard";

test("inspection reveals a disguised destination without navigating", async ({
  page,
  baseURL,
}) => {
  if (!baseURL) throw new Error("Playwright baseURL is required.");
  const networkGuard = createExternalRequestGuard(baseURL);
  page.on("request", (request) => networkGuard.inspect(request.url()));

  await page.goto("/");
  const applicationUrl = page.url();
  await page
    .getByRole("textbox", { name: "Link or hostname" })
    .fill(
      "https://trusted.example@198.51.100.8:8443/login?redirect=https%3A%2F%2Fexample.net%2Fsignin",
    );

  await expect(page.getByText("High caution")).toBeVisible();
  await expect(page.getByText("Credentials before the hostname")).toBeVisible();
  await expect(page.getByText("Unusual network port")).toBeVisible();
  await expect(
    page.getByText("https://example.net/signin", { exact: true }),
  ).toBeVisible();
  expect(page.url()).toBe(applicationUrl);

  networkGuard.assertNoExternalRequests();
});
