import { test, expect } from "@playwright/test";
import { readFileSync } from "node:fs";

test("viewer follows a real Wazuh alert to a reviewed case", async ({ page }) => {
  test.skip(!process.env.WAZUH_RULE, "Requires a known escalated lab rule");
  await page.goto("/");
  await page.getByPlaceholder("Access key")
    .fill(readFileSync("../.env","utf8").match(/^VIEW_KEY=(\w+)/m)![1]);
  await page.getByRole("button",{name:"Open workspace"}).click();
  await expect(page.getByText("Wazuh reader online")).toBeVisible();
  await expect(page.getByLabel("Operations source")).toHaveValue("live");
  await page.locator("nav").getByText("SOC Alerts").click();
  await page.getByPlaceholder("Search records").fill(process.env.WAZUH_RULE!);
  const match = page.locator("tbody tr").filter({hasText:process.env.WAZUH_RULE!});
  await match.first().locator("button").first().click();
  await page.getByText("Open linked investigation").click();
  await expect(page.getByText("AI review · Current")).toBeVisible({timeout:60000});
  await expect(page.locator("dialog .model-review")).toContainText("Proposed remediation");
});
