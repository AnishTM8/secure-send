import { expect, test } from "@playwright/test";

test.describe("SecureSend E2E", () => {
  test("zero-knowledge payload & burn-after-reading flow", async ({ page }) => {
    const secretText = "e2e-burn-secret-value-9f8a7b";
    let capturedPostBody = "";
    let revealCount = 0;

    page.on("request", (req) => {
      if (req.url().endsWith("/api/secrets") && req.method() === "POST") {
        capturedPostBody = req.postData() ?? "";
      }
      if (req.url().includes("/reveal") && req.method() === "POST") {
        revealCount += 1;
      }
    });

    await page.goto("/");
    await page.getByLabel("Secret content").fill(secretText);
    await page.getByRole("button", { name: "Encrypt & Generate Link" }).click();

    await expect(page.getByRole("heading", { name: "One-time link ready" })).toBeVisible();
    await expect(page.locator("section").getByText("Burn after reading")).toBeVisible();

    const shareUrl = await page.getByLabel("Shareable secret link").inputValue();
    const parsed = new URL(shareUrl);
    const fragment = parsed.hash.slice(1);

    // Zero-knowledge assertions on intercepted POST /api/secrets body
    expect(capturedPostBody.length).toBeGreaterThan(0);
    expect(capturedPostBody).not.toContain(secretText);
    expect(capturedPostBody).not.toContain(fragment);
    const parsedBody = JSON.parse(capturedPostBody);
    expect(Object.keys(parsedBody).sort()).toEqual([
      "burnAfterReading",
      "ciphertext",
      "hasPassphrase",
      "iv",
      "ttlSeconds",
    ]);
    expect(parsedBody.burnAfterReading).toBe(true);
    expect(parsedBody.hasPassphrase).toBe(false);

    // Bot-safe check: opening and refreshing BEFORE clicking Reveal preserves the secret
    await page.goto(shareUrl);
    await expect(page.getByRole("button", { name: "Reveal Secret" })).toBeVisible();
    await page.reload();
    await expect(page.getByRole("button", { name: "Reveal Secret" })).toBeVisible();
    expect(revealCount).toBe(0);

    // Revealing decrypts locally and burns server-side
    await page.getByRole("button", { name: "Reveal Secret" }).click();
    await expect(page.getByRole("heading", { name: "Secret revealed" })).toBeVisible();
    await expect(page.getByText(secretText)).toBeVisible();
    await expect(page.getByText("Burned after reading")).toBeVisible();
    expect(revealCount).toBe(1);

    // Fragment is stripped from address bar once burned
    expect(new URL(page.url()).hash).toBe("");

    // Refreshing directly after reveal shows "not found or already burned"
    await page.reload();
    await expect(
      page.getByRole("heading", { name: "Secret not found or already burned" }),
    ).toBeVisible();

    // Opening the original full URL in a new tab and clicking Reveal also returns "not found or already burned"
    const secondTab = await page.context().newPage();
    await secondTab.goto(shareUrl);
    await secondTab.getByRole("button", { name: "Reveal Secret" }).click();
    await expect(
      secondTab.getByRole("heading", { name: "Secret not found or already burned" }),
    ).toBeVisible();
    await secondTab.close();
  });

  test("keep-until-expiry allows multiple reveals across refresh", async ({ page }) => {
    const secretText = "e2e-reusable-secret-value-4c2d1e";

    await page.goto("/");
    await page.getByLabel("Secret content").fill(secretText);
    await page.getByRole("radio", { name: "Keep until expiry" }).click();
    await page.getByRole("radio", { name: "24 hours" }).click();
    await page.getByRole("button", { name: "Encrypt & Generate Link" }).click();

    await expect(page.getByRole("heading", { name: "Expiring link ready" })).toBeVisible();
    await expect(page.getByText("Expires in 1 day", { exact: true })).toBeVisible();

    const shareUrl = await page.getByLabel("Shareable secret link").inputValue();

    // First reveal
    await page.goto(shareUrl);
    await page.getByRole("button", { name: "Reveal Secret" }).click();
    await expect(page.getByText(secretText)).toBeVisible();
    await expect(page.getByText(/Expires in 24h|Expires in 23h/)).toBeVisible();

    // Refresh and reveal again
    await page.reload();
    await expect(page.getByRole("button", { name: "Reveal Secret" })).toBeVisible();
    await page.getByRole("button", { name: "Reveal Secret" }).click();
    await expect(page.getByText(secretText)).toBeVisible();
  });

  test("passphrase + burn mode never leaks passphrase and retries from client memory", async ({
    page,
  }) => {
    const secretText = "e2e-passphrase-protected-secret-777";
    const rightPassphrase = "correct-horse-battery-staple";
    const wrongPassphrase = "definitely-wrong-passphrase";
    let capturedPostBody = "";
    let revealRequests = 0;

    page.on("request", (req) => {
      if (req.url().endsWith("/api/secrets") && req.method() === "POST") {
        capturedPostBody = req.postData() ?? "";
      }
      if (req.url().includes("/reveal") && req.method() === "POST") {
        revealRequests += 1;
      }
    });

    await page.goto("/");
    await expect(page.getByText("Optional", { exact: true })).toBeVisible();
    await page.getByLabel("Secret content").fill(secretText);
    await page.getByRole("textbox", { name: /Passphrase/i }).fill(rightPassphrase);
    await page.getByRole("button", { name: "Encrypt & Generate Link" }).click();

    await expect(page.getByRole("heading", { name: "One-time link ready" })).toBeVisible();
    await expect(page.getByText("Passphrase required")).toBeVisible();

    const shareUrl = await page.getByLabel("Shareable secret link").inputValue();
    const fragment = new URL(shareUrl).hash.slice(1);
    expect(fragment.length).toBe(80);

    // Zero-knowledge payload check: never contains plaintext, fragment, or passphrase
    expect(capturedPostBody).not.toContain(secretText);
    expect(capturedPostBody).not.toContain(fragment);
    expect(capturedPostBody).not.toContain(rightPassphrase);
    const parsedBody = JSON.parse(capturedPostBody);
    expect(parsedBody.hasPassphrase).toBe(true);
    expect(parsedBody.burnAfterReading).toBe(true);
    expect(parsedBody.kdfSalt).toMatch(/^[A-Za-z0-9_-]{22}$/);

    // Navigate to viewer: shows passphrase prompt without calling /reveal
    await page.goto(shareUrl);
    await expect(page.getByText("Passphrase required")).toBeVisible();
    expect(revealRequests).toBe(0);

    // Submitting with an empty passphrase must be blocked client-side (must NOT burn)
    await page.getByRole("button", { name: "Reveal Secret" }).click();
    await expect(
      page.getByText("Please enter the passphrase before revealing this secret."),
    ).toBeVisible();
    expect(revealRequests).toBe(0);

    // Refreshing after an empty submit still shows the Reveal Secret button & prompt
    await page.reload();
    await expect(page.getByRole("button", { name: "Reveal Secret" })).toBeVisible();
    await expect(page.getByText("Passphrase required")).toBeVisible();
    expect(revealRequests).toBe(0);

    // Enter wrong passphrase and click Reveal -> fetches & burns once, fails cleanly
    await page.getByRole("textbox", { name: /^Passphrase$/i }).fill(wrongPassphrase);
    await page.getByRole("button", { name: "Reveal Secret" }).click();
    await expect(page.getByText("Incorrect passphrase. Please try again.")).toBeVisible();
    await expect(page.getByRole("button", { name: "Unlock Secret" })).toBeVisible();
    await expect(page.getByText("Burned after reading")).toBeVisible();
    // Must not replace URL state to burned until decryption succeeds
    expect(new URL(page.url()).hash.slice(1)).toBe(fragment);
    expect(revealRequests).toBe(1);

    // Empty retry must also stay on cached payload without calling /reveal
    await page.getByRole("textbox", { name: /^Passphrase$/i }).fill("");
    await page.getByRole("button", { name: "Unlock Secret" }).click();
    await expect(
      page.getByText("Please enter the passphrase to unlock this secret."),
    ).toBeVisible();
    expect(revealRequests).toBe(1);

    // Retry with correct passphrase -> succeeds strictly from client memory (no second fetch!)
    await page.getByRole("textbox", { name: /^Passphrase$/i }).fill(rightPassphrase);
    await page.getByRole("button", { name: "Unlock Secret" }).click();
    await expect(page.getByRole("heading", { name: "Secret revealed" })).toBeVisible();
    await expect(page.getByText(secretText)).toBeVisible();
    await expect(page.getByText("Passphrase required")).toBeVisible();
    await expect(page.getByText("Burned after reading")).toBeVisible();
    // Now that decryption succeeded, fragment is stripped and reload shows burned state
    expect(new URL(page.url()).hash).toBe("");
    expect(revealRequests).toBe(1);

    await page.reload();
    await expect(
      page.getByRole("heading", { name: "Secret not found or already burned" }),
    ).toBeVisible();
  });

  test("dark/light mode toggle switches theme and persists", async ({ page }) => {
    await page.goto("/");

    const html = page.locator("html");
    const initialHasDark = await html.evaluate((el) => el.classList.contains("dark"));

    const toggleLabel = initialHasDark ? "Switch to light mode" : "Switch to dark mode";
    await page.getByRole("button", { name: toggleLabel }).click();

    await expect
      .poll(() => html.evaluate((el) => el.classList.contains("dark")))
      .toBe(!initialHasDark);

    await page.reload();
    await expect
      .poll(() => html.evaluate((el) => el.classList.contains("dark")))
      .toBe(!initialHasDark);
  });
});