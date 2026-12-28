import { defineConfig } from "@playwright/test";

export default defineConfig({
  workers: 1,
  timeout: 90000,
  use: {
    // Match the IPv4 loopback binding in Compose, even if localhost prefers IPv6.
    baseURL: "http://127.0.0.1:3000",
    viewport: { width: 1440, height: 1000 },
  },
  expect: { timeout: 12000 },
});
