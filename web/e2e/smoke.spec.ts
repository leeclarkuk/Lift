import { expect, test, type Page } from "@playwright/test";
import { token } from "../playwright.config";

const open = "http://127.0.0.1:18321";
const guarded = "http://127.0.0.1:18322";

// Fails the test on any console error, such as a CSP violation.
function watchConsole(page: Page): string[] {
  const errors: string[] = [];
  page.on("console", (m) => m.type() === "error" && errors.push(m.text()));
  page.on("pageerror", (e) => errors.push(e.message));
  return errors;
}

test("overview shows findings by severity", async ({ page }) => {
  const errors = watchConsole(page);
  await page.goto(open + "/");
  await expect(page.getByRole("heading", { name: "Overview" })).toBeVisible();
  const critical = page.getByRole("listitem").filter({ hasText: "critical" });
  await expect(critical).toBeVisible();
  expect(Number(await critical.locator(".card-count").textContent())).toBeGreaterThan(0);
  await expect(page.getByRole("heading", { name: "Top rules" })).toBeVisible();
  await expect(page.getByText("Reload reads the input again")).toBeVisible();
  expect(errors).toEqual([]);
});

test("findings filter and expand", async ({ page }) => {
  const errors = watchConsole(page);
  await page.goto(open + "/#/findings?severity=critical");
  await expect(page.getByRole("heading", { name: "Findings" })).toBeVisible();
  const rows = page.locator("tbody tr.expandable");
  await expect(rows.first()).toBeVisible();
  for (const badge of await page.locator("tbody .sev").allTextContents()) expect(badge).toBe("critical");
  await rows.first().click();
  await expect(page.locator(".detail-row")).toContainText("Fingerprint");
  expect(errors).toEqual([]);
});

test("who can answers with paths", async ({ page }) => {
  const errors = watchConsole(page);
  await page.goto(open + "/#/who-can");
  await page.getByRole("button", { name: "Cluster admins" }).click();
  await expect(page).toHaveURL(/verb=\*/);
  await expect(page.locator("tbody tr").first()).toBeVisible();
  await expect(page.getByText(/subjects can/)).toBeVisible();
  expect(errors).toEqual([]);
});

test("subject page shows permissions and the access graph", async ({ page }) => {
  const errors = watchConsole(page);
  await page.goto(open + "/#/subject/" + encodeURIComponent("User/alice"));
  await expect(page.getByRole("heading", { name: "User/alice" })).toBeVisible();
  await page.getByLabel("Scope").selectOption("dev");
  await expect(page.locator(".matrix")).toContainText("pods");
  await page.getByRole("tab", { name: "Access graph" }).click();
  await expect(page.locator(".graph canvas").first()).toBeVisible();
  expect(errors).toEqual([]);
});

test("navigating between pages and to a role", async ({ page }) => {
  await page.goto(open + "/");
  await page.getByRole("navigation").getByRole("link", { name: "Roles", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Roles" })).toBeVisible();
  await page.getByRole("link", { name: "ClusterRole/pod-reader" }).click();
  await expect(page.getByRole("heading", { name: /ClusterRole\/pod-reader/ })).toBeVisible();
  await expect(page.getByText("Bound by")).toBeVisible();
});

test("reload re-reads the input and draws the trend", async ({ page }) => {
  const errors = watchConsole(page);
  await page.goto(open + "/");
  await page.getByRole("button", { name: "Reload" }).click();
  await expect(page.getByRole("button", { name: "Reload" })).toBeEnabled();
  await expect(page.locator(".error")).toHaveCount(0);
  // Two analyses make a trend.
  await expect(page.getByRole("heading", { name: "Findings over time" })).toBeVisible();
  const chart = page.getByRole("img", { name: /Findings over \d+ analyses/ });
  await chart.focus();
  await chart.press("ArrowLeft");
  await expect(page.locator(".trend-tip")).toContainText("findings");
  expect(errors).toEqual([]);
});

test("token sign-in", async ({ page }) => {
  const errors = watchConsole(page);
  await page.goto(guarded + "/");
  const input = page.getByLabel(/Sign in with/);
  await expect(input).toBeVisible();
  await input.fill("not-the-right-token");
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.locator(".error")).toContainText("not accepted");
  await input.fill(token);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("heading", { name: "Overview" })).toBeVisible();
  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page.getByLabel(/Sign in with/)).toBeVisible();
  // The 401s of a signed-out page are expected; nothing else is.
  expect(errors.filter((e) => !e.includes("401"))).toEqual([]);
});
