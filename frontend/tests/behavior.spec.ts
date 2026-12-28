import { test, expect } from "@playwright/test";
import { readFileSync } from "node:fs";
test("Live behavior, Qwen evidence and AI Analyst", async ({ page }) => {
  test.skip(
    process.env.TRIAGELOOM_LIVE_REVIEW !== "1",
    "Requires retained lab Wazuh records and local Qwen",
  );
  page.setDefaultTimeout(10000);
  const key = readFileSync("../.env", "utf8").match(/^VIEW_KEY=(\w+)/m)![1];
  const click = async (name: string) =>
    page.getByRole("button", { name, exact: true }).click();
  const errors: string[] = [];
  page.on("pageerror", (err) => errors.push(err.message));
  await page.goto("/");
  await page.getByPlaceholder("Access key").fill(key);
  await click("Open workspace");
  await page.getByRole("button", { name: /^Investigations/ }).click();
  const panel = page.locator(".behavior");
  await expect(panel.locator(".chainAdvice")).toBeVisible();
  await expect(panel).toContainText("Process reference");
  await panel.getByLabel("Include closed cases").uncheck();
  await expect(panel).not.toContainText("Exercise");
  await panel.locator(".behaviorStage button").first().click();
  await expect(page.locator("dialog")).toBeVisible();
  await click("Close");
  await panel.getByRole("button", { name: /Anomalies/ }).click();
  await panel.getByLabel("Behavior endpoint").selectOption("wazuh-001");
  await panel.locator("summary").first().click();
  await expect(panel.locator("details[open]")).toContainText("Trained on");
  await click("AI Analyst");
  await click("Show attack chains");
  await click("Ask analyst");
  await expect(panel.locator(".chainAdvice")).toBeVisible();
  await page.setViewportSize({ width: 390, height: 844 });
  await expect(panel).toBeVisible();
  expect(await page.evaluate(() => document.body.scrollWidth)).toBe(390);
  expect(
    await panel.evaluate((el) => el.scrollWidth - el.clientWidth),
  ).toBeLessThanOrEqual(1);
  expect(errors).toEqual([]);
});
