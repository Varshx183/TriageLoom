import { test, expect } from "@playwright/test";
import { readFileSync } from "node:fs";
test("health snapshot, model runs and analyst question", async ({ page }) => {
  const key = readFileSync("../.env", "utf8").match(/^VIEW_KEY=(\w+)/m)![1];
  const click = async (name: string) =>
    page.getByRole("button", { name, exact: true }).click();
  await page.goto("/");
  await expect(page).toHaveTitle(/TriageLoom/);
  await expect(page.locator(".brand")).toHaveText("TriageLoom");
  await expect(page.locator('.brand img[src="/loom.svg"]')).toBeVisible();
  await page.getByPlaceholder("Access key").fill(key);
  await click("Open workspace");
  await click("Source & Agent Health");
  await expect(page.getByText("Current cited reviews", {exact:true})).toBeVisible();
  const download = page.waitForEvent("download");
  await click("Export snapshot");
  const file = await download;
  expect(file.suggestedFilename()).toMatch(/^TriageLoom-health-\d{4}-\d{2}-\d{2}\.json$/);
  const data = JSON.parse(readFileSync(await file.path(), "utf8"));
  expect(data.reviewed).toBeLessThanOrEqual(data.cases);
  expect(JSON.stringify(data)).not.toContain(key);
  if (data.failures.length) {
    await page.getByText(/Recent failures/).click();
    await page.locator(".quality details button").last().click();
    await expect(page.locator("dialog")).toBeVisible();
    await click("Close");
  }
  await click("AI Analyst");
  await click("AI health");
  await click("Ask analyst");
  await expect(page.getByText("Current cited reviews", {exact:true})).toBeVisible();
  await page.setViewportSize({ width: 390, height: 844 });
  expect(await page.evaluate(() => document.body.scrollWidth)).toBe(390);
});
