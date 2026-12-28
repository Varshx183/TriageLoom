import {test,expect} from "@playwright/test";
import {readFileSync} from "node:fs";

test("live mapping, local inbox and desktop delivery",async({page})=>{
  test.skip(!process.env.WAZUH_RULE,"Needs a mapped live case");
  await page.addInitScript(()=>{
    Object.defineProperty(window,"Notification",{value:class {
      static permission="granted";
      static requestPermission(){return Promise.resolve("granted")}
      constructor(title:string, options:NotificationOptions){
        document.body.dataset.sender=title;
        document.body.dataset.delivery=options.body;
      }
    }});
  });
  await page.goto("/");
  await page.getByPlaceholder("Access key").fill(readFileSync("../.env","utf8").match(/^VIEW_KEY=(\w+)/m)![1]);
  await page.getByRole("button",{name:"Open workspace"}).click();
  await expect(page.locator(".tl-feed")).toContainText("Active");
  const row=page.locator(".tl-tech").first();
  await row.click();
  await expect(page.locator("dialog a[href^='https://attack.mitre.org/']")).toBeVisible();
  await page.getByLabel("Close",{exact:true}).click();
  const bell=page.getByLabel("Notifications",{exact:true});
  await bell.click();
  await page.getByText("Enable desktop alerts").click();
  await expect(page.getByText("Disable desktop alerts")).toBeVisible();
  await page.locator(".tl-note").first().click();
  await expect(page.locator("dialog")).toContainText("AI review");
  await page.getByLabel("Close",{exact:true}).click();
  await page.setViewportSize({width:390,height:844});
  await expect.poll(()=>page.evaluate(()=>document.body.scrollWidth)).toBe(390);
  await page.route("**/overview?*",async route=>{
    const response=await route.fetch();
    const json=await response.json();
    const notices=json.sensor.signals.notices;
    notices.unshift({...notices[0],id:"browser-only",title:"Severity increased",severity:"Critical"});
    await route.fulfill({response,json});
  });
  await page.getByLabel("Refresh data").click();
  await expect(page.locator("body")).toHaveAttribute("data-delivery","Critical · Severity increased");
  await expect(page.locator("body")).toHaveAttribute("data-sender","TriageLoom");
});
