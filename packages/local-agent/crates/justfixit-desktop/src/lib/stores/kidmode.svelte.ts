export type KidModeState = "unknown" | "off" | "kid" | "parent";

export class KidModeStore {
  state = $state<KidModeState>("unknown");
  parentEmail = $state("");
  parentVerified = $state(false);
  loading = $state(true);

  isKidMode = $derived(this.state === "kid");
  isParentMode = $derived(this.state === "parent");

  async init() {
    try {
      const stored = localStorage.getItem("justfixit:kidMode");
      if (stored === "kid") {
        this.state = "kid";
      } else if (stored === "parent") {
        this.state = "parent";
      } else {
        this.state = "off";
      }
      const email = localStorage.getItem("justfixit:parentEmail");
      if (email) this.parentEmail = email;
      const verified = localStorage.getItem("justfixit:parentVerified");
      if (verified === "true") this.parentVerified = true;
      if (this.state === "kid" || localStorage.getItem("justfixit:kidLastCleanup") !== null) {
        this.scheduleDataCleanup();
      }
    } catch { /* localStorage unavailable */ }
    this.loading = false;
  }

  activateKidMode() {
    this.state = "kid";
    try {
      localStorage.setItem("justfixit:kidMode", "kid");
    } catch { /* silent */ }
  }

  activateParentMode() {
    this.state = "parent";
    try {
      localStorage.setItem("justfixit:kidMode", "parent");
    } catch { /* silent */ }
  }

  deactivate() {
    this.state = "off";
    try {
      localStorage.setItem("justfixit:kidMode", "off");
    } catch { /* silent */ }
  }

  setParentEmail(email: string) {
    this.parentEmail = email;
    try {
      localStorage.setItem("justfixit:parentEmail", email);
    } catch { /* silent */ }
  }

  setParentVerified(v: boolean) {
    this.parentVerified = v;
    try {
      localStorage.setItem("justfixit:parentVerified", String(v));
    } catch { /* silent */ }
  }

  scheduleDataCleanup() {
    const THIRTY_DAYS_MS = 30 * 24 * 60 * 60 * 1000;
    try {
      const lastCleanup = localStorage.getItem("justfixit:kidLastCleanup");
      const now = Date.now();
      if (!lastCleanup) {
        if (this.state === "kid") {
          localStorage.setItem("justfixit:kidLastCleanup", String(now));
        }
      } else {
        const lastMs = Number(lastCleanup);
        if (!Number.isFinite(lastMs) || now - lastMs > THIRTY_DAYS_MS) {
          localStorage.removeItem("justfixit:kidDiagHistory");
          localStorage.removeItem("justfixit:parentEmail");
          localStorage.removeItem("justfixit:parentVerified");
          localStorage.removeItem("justfixit:kidMode");
          localStorage.removeItem("justfixit:kidLastCleanup");
          if (this.state === "kid") {
            this.state = "unknown";
          }
          this.parentEmail = "";
          this.parentVerified = false;
        }
      }
    } catch { /* silent */ }
  }
}

export const kidmode = new KidModeStore();
