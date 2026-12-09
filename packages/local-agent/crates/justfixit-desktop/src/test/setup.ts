/**
 * Vitest setup file for the JustFixIt desktop UI test harness (`FEAT-017`).
 *
 * Installs `@testing-library/jest-dom` matchers and mocks `@tauri-apps/api/*`
 * and `@sentry/svelte` before any Svelte stores or components initialize.
 */
import "@testing-library/jest-dom/vitest";
import { afterEach, vi } from "vitest";
import { cleanup } from "@testing-library/svelte";
import {
  mockGetVersion,
  mockInvoke,
  mockListen,
  resetTauriMocks,
} from "./tauri-mock";

vi.mock("@tauri-apps/api/core", () => ({
  invoke: mockInvoke,
}));

vi.mock("@tauri-apps/api/event", () => ({
  listen: mockListen,
}));

vi.mock("@tauri-apps/api/app", () => ({
  getVersion: mockGetVersion,
}));

vi.mock("@sentry/svelte", () => ({
  init: vi.fn(),
  captureException: vi.fn(),
  captureMessage: vi.fn(),
}));

afterEach(() => {
  cleanup();
  resetTauriMocks();
  localStorage.clear();
});
