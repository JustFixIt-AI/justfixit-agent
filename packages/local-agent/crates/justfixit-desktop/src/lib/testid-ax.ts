// Automated GUI QA on macOS drives the app through the accessibility tree (Appium mac2), where
// WKWebView exposes an element's HTML `id` as its AXIdentifier but not `data-testid`. Mirror each
// data-testid onto `id` when the element has none and the id is still free, so the same test IDs
// work on macOS (AX) and Windows (WebDriver CSS). No visual or behavioural change.
// See docs/runbooks/LAB-RUNBOOK.md §11.
function mirror(): void {
  for (const el of document.querySelectorAll<HTMLElement>("[data-testid]:not([id])")) {
    const tid = el.dataset.testid;
    if (tid && !document.getElementById(tid)) el.id = tid;
  }
}

export function installTestIdAxMirror(): void {
  if (!/Mac/i.test(navigator.platform || navigator.userAgent)) return;
  let queued = false;
  const schedule = () => {
    if (queued) return;
    queued = true;
    requestAnimationFrame(() => { queued = false; mirror(); });
  };
  new MutationObserver(schedule).observe(document.body, { childList: true, subtree: true, attributes: true, attributeFilter: ["data-testid"] });
  schedule();
}
