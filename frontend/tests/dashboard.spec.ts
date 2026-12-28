import { test, expect, type Page } from "@playwright/test";

const at = new Date().toISOString();
const record = {
  id: "case-1",
  kind: "case",
  title: "Lab investigation",
  at,
  last_alert: at,
  alerts: 1,
  origin: "live",
  status: "Open",
};
const overview = {
  role: "view",
  roles: [],
  scope: "live",
  provider: "ollama",
  cases: 1,
  alerts: 1,
  pending: 0,
  cves: 0,
  health: [],
  recent: [],
  timeline: [],
  distribution: {},
};

async function signIn(page: Page) {
  await page.route("http://127.0.0.1:8000/**", (route) => {
    switch (new URL(route.request().url()).pathname) {
      case "/overview":
        return route.fulfill({ json: overview });
      case "/briefing":
        return route.fulfill({ json: { review: null } });
      case "/list/case":
        return route.fulfill({ json: { items: [record], total: 1 } });
      case "/behavior":
        return route.fulfill({ json: { behavior: null } });
      default:
        return route.abort();
    }
  });
  await page.goto("/");
  await page.getByPlaceholder("Access key").fill("mock-access");
  await page.getByRole("button", { name: "Open workspace" }).click();
  await expect(page.getByRole("heading", { name: "Security overview" })).toBeVisible();
}

test("a live refresh withdraws advice even at the same record timestamp", async ({ page }) => {
  await page.clock.install();
  await signIn(page);
  let withdrawn = false;
  await page.route("**/detail/case-1", (route) =>
    route.fulfill({
      json: {
        record,
        related: [],
        history: [],
        review_status: withdrawn ? "Incomplete evidence" : "Generated",
        assessment: withdrawn
          ? null
          : {
              model: "Qwen",
              status: "Generated",
              generated: at,
              hypothesis: "Previous hypothesis",
              recommendations: [],
              evidence: [],
            },
      },
    }),
  );
  await page.getByRole("button", { name: /^Investigations/ }).click();
  await page.getByRole("button", { name: record.title }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog).toContainText("Previous hypothesis");
  withdrawn = true;
  await page.clock.fastForward(11000);
  await expect(dialog).toContainText("AI review · Incomplete evidence");
  await expect(dialog).not.toContainText("Previous hypothesis");
});

test("hiding closed cases keeps anomalies with incomplete open evidence", async ({ page }) => {
  await signIn(page);
  await page.route("**/behavior", (route) =>
    route.fulfill({
      json: {
        behavior: {
          checked: at,
          profiles: [],
          total: 0,
          chains: [],
          incomplete: 2,
          flagged: 2,
          anomalies: [false, true].map((closed, i) => ({
            id: "event-" + i,
            at,
            rule: "R" + i,
            asset: "endpoint",
            context: "Incomplete evidence",
            closed,
            techniques: [],
            score: 0.8,
          })),
        },
      },
    }),
  );
  await page.getByRole("button", { name: /^Investigations/ }).click();
  await page.getByRole("button", { name: /Anomalies/ }).click();
  const rows = page.locator(".behavior summary");
  await expect(rows).toHaveCount(2);
  await page.getByLabel("Include closed cases").uncheck();
  await expect(rows).toHaveCount(1);
  await expect(rows).toContainText("Rule R0");
});

test("revoked access signs out and clears local chat history", async ({ page }) => {
  await signIn(page);
  await page.evaluate(() => sessionStorage.setItem("tl-chat-test", "private"));
  await page.route("**/overview?*", (route) =>
    route.fulfill({ status: 401, json: { detail: "Revoked" } }),
  );
  const signedOut = page.waitForEvent("framenavigated", {
    predicate: (frame) => frame === page.mainFrame(),
  });
  await page.getByRole("button", { name: "Refresh data" }).click();
  await signedOut;
  await expect(page.getByPlaceholder("Access key")).toBeVisible();
  expect(await page.evaluate(() => sessionStorage.getItem("tl-chat-test"))).toBeNull();
});

test("sign out works with session storage disabled", async ({ page }) => {
  await signIn(page);
  await page.evaluate(() => {
    Object.defineProperty(window, "sessionStorage", {
      get() {
        throw new DOMException("Blocked", "SecurityError");
      },
    });
  });
  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page.getByPlaceholder("Access key")).toBeVisible();
});
