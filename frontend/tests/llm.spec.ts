import { test, expect } from "@playwright/test";
import { readFileSync } from "node:fs";

test("local model answers and record analysis", async ({ page }, testInfo) => {
  const config = readFileSync("../.env", "utf8");
  test.skip(
    !/^MODEL_PROVIDER=ollama$/m.test(config),
    "Requires local model profile",
  );
  await page.goto("/", { waitUntil: "networkidle" });
  await page
    .getByPlaceholder("Access key")
    .fill(config.match(/^VIEW_KEY=(\w+)/m)![1]);
  await page.getByRole("button", { name: "Open workspace" }).click();
  await page.getByRole("button", { name: "AI Analyst", exact: true }).click();
  await page.locator("textarea").fill("How should we remediate CVE-2099-1001?");
  await page.getByRole("button", { name: "Ask analyst" }).click();
  const panel = page.locator("main .model-review");
  await expect(panel.getByText("Working hypothesis")).toBeVisible({
    timeout: 70000,
  });
  await expect(panel.locator("li").first()).toBeVisible();
  await expect(panel).not.toContainText("CVE-2099-1003");
  await page.screenshot({ path: testInfo.outputPath("local-llm.png") });
  await page
    .getByText("Recorded · CVE-2099-1001", { exact: true })
    .first()
    .click();
  await page.getByRole("button", { name: "Analyze with Qwen3" }).click();
  await expect(page.locator("dialog .model-review")).toContainText(
    "Proposed remediation",
    { timeout: 70000 },
  );
  await expect(page.getByRole("button", { name: "Approve task" })).toHaveCount(
    0,
  );
});
