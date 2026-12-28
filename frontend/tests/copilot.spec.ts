import { test, expect } from "@playwright/test";
import { readFileSync } from "node:fs";

test("live Wazuh evidence, history, Qwen and follow-ups", async ({ page }) => {
  test.skip(
    process.env.TRIAGELOOM_LIVE_REVIEW !== "1",
    "Requires this lab's retained Linux and Windows cases",
  );
  test.setTimeout(240000);
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(e.message));
  const key = readFileSync("../.env", "utf8").match(/^VIEW_KEY=(\w+)/m)![1];
  const click = async (name: string) =>
    page.getByRole("button", { name, exact: true }).click();
  async function login() {
    await page.goto("/");
    await page.getByPlaceholder("Access key").fill(key);
    await click("Open workspace");
    await click("AI Analyst");
  }
  await login();
  async function ask(q: string) {
    const response = page.waitForResponse(
      (r) => r.url().endsWith("/ask") && r.request().method() === "POST",
      { timeout: 80000 },
    );
    await page.getByLabel("Question", { exact: true }).fill(q);
    await click("Ask analyst");
    const r = await response;
    expect(r.ok()).toBeTruthy();
    const a = await r.json();
    expect(a.assessment.status).toBe("Generated");
    expect(a.assessment.evidence).toContain(a.focus);
    return a;
  }
  const win = await ask("Investigate LSASS access");
  expect(win.investigation.rule).toBe("100105");
  const latest = page.locator(".transcript article").last();
  await expect(latest.getByText("Working hypothesis")).toBeVisible();
  await latest.locator(".model-review button").first().click();
  await expect(page.locator("dialog")).toContainText("100105");
  await click("Close");
  await click("New chat");
  const linux = await ask("Review Linux alerts");
  expect(linux.investigation.rule).toBe("100151");
  const follow = await ask("Has this happened before?");
  expect(follow.focus).toBe(linux.focus);
  expect(follow.investigation.prior.length).toBeGreaterThan(0);
  await login();
  await expect(page.locator(".transcript article")).toHaveCount(2);
  const timeline = await ask("Show the timeline");
  expect(timeline.focus).toBe(linux.focus);
  await expect(latest.locator(".trail button").first()).toBeVisible();
  await latest.locator(".trail button").first().click();
  await expect(page.locator("dialog")).toContainText("100151");
  await click("Close");
  await page.setViewportSize({ width: 390, height: 844 });
  await expect(page.locator(".conversation")).toBeVisible();
  expect(await page.evaluate(() => document.body.scrollWidth)).toBe(390);
  await click("Clear history");
  await expect(page.locator(".transcript article")).toHaveCount(0);
  expect(errors).toEqual([]);
});
