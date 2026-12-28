import { test, expect } from "@playwright/test";
import { readFileSync } from "node:fs";
test("dashboard, role tools and incident workflow", async ({ page }, testInfo) => {
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(e.message));
  const click = (name: string) =>
    page.getByRole("button", { name, exact: true }).first().click();
  await page.goto("/", { waitUntil: "networkidle" });
  await page
    .getByPlaceholder("Access key")
    .fill(readFileSync("../.env", "utf8").match(/^ADMIN_KEY=(\w+)/m)![1]);
  await click("Open workspace");
  await expect(page.getByText("Security overview")).toBeVisible();
  await page.waitForTimeout(1800);
  await page.screenshot({ path: testInfo.outputPath("overview.png"), fullPage: true });
  await page.setViewportSize({ width: 390, height: 844 });
  await page.getByLabel("Alert period").selectOption("7");
  await page.waitForTimeout(1800);
  await expect
    .poll(() => page.evaluate(() => document.body.scrollWidth))
    .toBe(390);
  await page.screenshot({ path: testInfo.outputPath("mobile.png"), fullPage: true });
  await page.setViewportSize({ width: 1440, height: 1000 });
  for (const name of [
    "Threat Intelligence",
    "Asset Inventory",
    "SOC Alerts",
    "Investigations",
    "Source & Agent Health",
    "Settings",
    "Vulnerability Center",
  ]) {
    await page.locator("nav").getByText(name).click();
    await expect(page.locator("tbody tr").first()).toBeVisible();
  }
  await page.getByPlaceholder("Search records").fill("CVE-2099-1001");
  await expect(page.locator("tbody tr")).toHaveCount(1);
  await page.locator("tbody button").first().click();
  await expect(
    page.getByText("FCEB due", { exact: true }).last(),
  ).toBeVisible();
  await click("Close");
  await click("AI Analyst");
  await page.locator("textarea").fill("Which assets have CVE-2099-1001?");
  await click("Ask analyst");
  await expect(page.getByText(/Recorded · edge-gw-01/)).toBeVisible();
  await click("Phishing Lab");
  await page
    .locator("textarea")
    .fill("Urgent verify today https://example.test/" + Date.now());
  await click("Analyze locally");
  await expect(page.getByText("example[.]test")).toBeVisible();
  await click("Investigate");
  const caseId = await page.locator("dialog .field").filter({hasText:"case:mail:"}).first().locator("div").innerText()
  await page.getByPlaceholder("Analyst alias or note").fill("Lab analyst");
  await click("Assign");
  await expect(
    page.locator("dialog .field").filter({ hasText: "Lab analyst" }),
  ).toBeVisible();
  for (const state of ["Investigating", "Contained", "Resolved", "Closed"])
    await click("Move to " + state);
  await expect(
    page.locator("dialog .field").filter({ hasText: "Closed" }),
  ).toBeVisible();
  await click("Close");
  await click("Remediation Queue");
  const source = page.getByLabel("Operations source");
  if (await source.count()) await source.selectOption("all");
  await page.getByPlaceholder("Search records").fill(caseId);
  await expect(page.locator("tbody tr")).toHaveCount(1);
  await expect(page.locator("tbody tr").first()).toContainText("Proposed");
  await page.locator("tbody button").first().click();
  await click("Approve task");
  await click("Simulate locally");
  await expect(
    page.locator("dialog .field").filter({ hasText: "Simulated" }),
  ).toBeVisible();
  await click("Close");
  await click("Reports");
  await click("Generate report");
  const download = page.waitForEvent("download");
  await click("Export JSON");
  expect(
    JSON.parse(readFileSync(await (await download).path(), "utf8")).cases
      .length,
  ).toBeGreaterThan(0);
  expect(errors).toEqual([]);
});
