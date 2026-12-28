import {test,expect} from "@playwright/test"
import {readFileSync} from "node:fs"

test("daily threat review and read-only AI evidence",async ({ page }, testInfo)=>{
  await page.goto("/",{waitUntil:"networkidle"})
  await page.getByPlaceholder("Access key").fill(readFileSync("../.env","utf8").match(/^VIEW_KEY=(\w+)/m)![1])
  await page.getByRole("button",{name:"Open workspace"}).click()
  await page.getByRole("button",{name:"Review intelligence"}).click({timeout:60000})
  await expect(page.getByText("Published · 24h")).toBeVisible()
  await expect(page.getByText(/Attack vectors ·/)).toBeVisible()
  const target = page.locator(".brief .intel-line").first()
  if(await target.count()){
    await target.click()
    await expect(page.getByRole("dialog")).toContainText("CVE-")
    await expect(page.getByRole("dialog").getByText("Approve task")).toHaveCount(0)
    await page.getByRole("button",{name:"Close",exact:true}).click()
  }
  await page.screenshot({path:testInfo.outputPath("daily-review.png")})
  await page.getByRole("button",{name:"Possible ATT&CK links"}).click()
  await expect(page.getByText(/TF-IDF compares/)).toBeVisible()
  await page.getByRole("button",{name:"Score outliers"}).click()
  await expect(page.getByText(/Isolation Forest reviewed/)).toBeVisible()
  await page.setViewportSize({width:390,height:844})
  expect(await page.evaluate(()=>document.body.scrollWidth)).toBe(390)
  await page.getByRole("button",{name:"Ask AI",exact:true}).click()
  await page.getByRole("button",{name:"Daily threat vectors"}).click()
  await page.getByRole("button",{name:"Ask analyst"}).click()
  await expect(page.getByText(/Recorded · brief:/)).toBeVisible()
})
