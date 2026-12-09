/**
 * Translates raw file paths and technical evidence into grandma-friendly language.
 */

const PATH_PATTERNS: Array<{ pattern: RegExp; transform: (match: RegExpMatchArray) => string }> = [
  {
    pattern: /^~?\/Library\/LaunchAgents\/com\.(.+?)\.plist$/,
    transform: (m) => `A startup program called '${m[1].replace(/\./g, ' ')}'`,
  },
  {
    pattern: /^\/Library\/LaunchAgents\/com\.(.+?)\.plist$/,
    transform: (m) => `A system startup program called '${m[1].replace(/\./g, ' ')}'`,
  },
  {
    pattern: /^\/Library\/LaunchDaemons\/com\.(.+?)\.plist$/,
    transform: (m) => `A background service called '${m[1].replace(/\./g, ' ')}'`,
  },
  {
    pattern: /^~?\/Library\/Caches\/com\.apple\.(.+)$/,
    transform: (m) => `${m[1].replace(/\./g, ' ')}'s temporary files`,
  },
  {
    pattern: /^~?\/Library\/Caches\/(.+)$/,
    transform: (m) => `Temporary files for ${m[1].replace(/com\.|\./, ' ').trim()}`,
  },
  {
    pattern: /^\/usr\/local\/bin\/(.+)$/,
    transform: (m) => `An installed tool called '${m[1]}'`,
  },
  {
    pattern: /^~?\/Library\/Logs\/DiagnosticReports\/(.+?)[-_].*\.crash$/,
    transform: (m) => `A crash report from ${m[1]}`,
  },
  {
    pattern: /^~?\/Library\/Logs\/DiagnosticReports\/(.+?)[-_].*\.ips$/,
    transform: (m) => `A crash report from ${m[1]}`,
  },
  {
    pattern: /^~?\/Library\/Application Support\/(.+?)\/.*$/,
    transform: (m) => `Settings for ${m[1]}`,
  },
  {
    pattern: /^~?\/Library\/Preferences\/com\.(.+?)\.plist$/,
    transform: (m) => `Preferences for ${m[1].replace(/\./g, ' ')}`,
  },
  {
    pattern: /^\/Applications\/(.+?)\.app$/,
    transform: (m) => `The ${m[1]} application`,
  },
  {
    pattern: /com\.(.+?)\.daemon\.plist$/,
    transform: (m) => `A background service from '${m[1].replace(/\./g, ' ')}'`,
  },
  {
    pattern: /com\.(.+?)\.agent\.plist$/,
    transform: (m) => `A startup helper from '${m[1].replace(/\./g, ' ')}'`,
  },
  {
    pattern: /com\.(.+?)\.plist$/,
    transform: (m) => `A configuration file for '${m[1].replace(/\./g, ' ')}'`,
  },
  {
    pattern: /\.crash$/,
    transform: () => `A crash report`,
  },
  {
    pattern: /^PID (\d+): (.+?) \(CPU: ([\d.]+)%\)$/,
    transform: (m) => `'${m[2]}' is using ${m[3]}% of your processor`,
  },
  {
    pattern: /^zombie process/i,
    transform: () => `A stuck background process`,
  },
];

export function humanizeEvidence(evidence: string): string {
  for (const { pattern, transform } of PATH_PATTERNS) {
    const match = evidence.match(pattern);
    if (match) return transform(match);
  }

  if (evidence.startsWith("/") || evidence.startsWith("~/")) {
    const filename = evidence.split("/").pop() ?? evidence;
    return `Technical detail: ${filename}`;
  }

  return evidence;
}

export function humanizeSnapshotError(error: string): string {
  const detail = error.replace(/\s+/g, " ").trim().slice(0, 180);

  // Must be checked before the permission/denied branch below — the security
  // whitelist's own refusal message contains the word "denied" (as in
  // "denied path"), which would otherwise be misread as a backup-permission
  // problem even though no snapshot was ever attempted and nothing changed.
  if (/refused|not whitelisted|not safe|shell metacharacter/i.test(error)) {
    return "This fix isn't available as a safe automatic step yet. Nothing was changed on your computer.";
  }
  if (/vssadmin|volume shadow|not signed in|no authorization/i.test(error)) {
    return detail
      ? `We couldn't create a safety backup (${detail}). Nothing was changed.`
      : "We couldn't create a safety backup on this computer. Nothing was changed.";
  }
  if (/tmutil|time machine|apfs|snapshot/i.test(error)) {
    return detail
      ? `We couldn't create a safety backup (${detail}). Nothing was changed.`
      : "We couldn't create a safety backup. Nothing was changed.";
  }
  if (/permission/i.test(error) || /denied/i.test(error)) {
    return "We need permission to create a safety backup. Please check your system settings.";
  }
  if (/volume/i.test(error)) {
    return "Your disk doesn't support automatic backups right now, but we can still proceed carefully.";
  }
  return detail
    ? `We couldn't create a safety backup (${detail}), but we'll proceed carefully.`
    : "We couldn't create a safety backup, but we'll proceed carefully.";
}

/**
 * Consent tokens (discover_and_fix, approve_and_execute_fix) are single-use
 * and short-lived by design (Phase 29-05 server-side consent pattern) — a
 * rejected/expired token is normal/expected, not a real failure. Also covers
 * the guest/unsigned cloud path and common routing failures so Find a
 * Certified Fix / Fix It never show only "Something went wrong."
 * Returns null only when we truly have nothing useful to say.
 */
export function humanizeFixError(error: unknown): string | null {
  if (error === null || error === undefined) return null;
  const message = typeof error === "string" ? error : String(error);
  // Check explicit safety/security refusals BEFORE consent-token expiry so
  // `-32602` security blocks (KillSwitchEngaged, SignatureRejected, NoTrustedKey)
  // are never masked as transient timeouts.
  if (/kill.?switch|service temporarily unavailable/i.test(message)) {
    return "Automatic fixes are temporarily paused for safety. Nothing was changed.";
  }
  if (/signature|tamper|no.?trusted.?(?:public.?)?key|untrusted.?key|checksum|sha-?256/i.test(message)) {
    return "We couldn't verify this fix package's security signature, so it was blocked. Nothing was changed.";
  }
  if (/consent token|invalid or expired/i.test(message)) {
    return "That took a bit too long — please try again.";
  }
  if (/not signed in|AUTH_MISSING|Missing Authorization|401 Unauthorized/i.test(message)) {
    return "Cloud help needs you to sign in. Nothing was changed — you can try again after signing in, or use Fix It when a local model is ready.";
  }
  if (/inference timed out|llm=Some|local LLM/i.test(message)) {
    return "The local helper didn't finish in time, and cloud help isn't available right now. Nothing was changed.";
  }
  if (/all routing stages failed/i.test(message)) {
    return "We couldn't find a safe automatic fix for that yet. Nothing was changed.";
  }
  if (/snapshot|vssadmin|tmutil|time machine|safety backup/i.test(message)) {
    return humanizeSnapshotError(message);
  }
  if (/user.?cancel|user.?dismiss|\(-128\)|elevation cancelled/i.test(message)) {
    return "You cancelled the administrator permission prompt. Nothing was changed.";
  }
  if (/unsupported.?platform|pkexec|polkit/i.test(message)) {
    return "Administrator elevation isn't available on this system yet (install PolicyKit/pkexec or the JustFixIt helper service). Nothing was changed.";
  }
  if (/requires administrator privileges|requires elevated|permission.?denied|EACCES|ERROR_ACCESS_DENIED|access is denied/i.test(message)) {
    return "JustFixIt needs administrator permission (or Full Disk Access on macOS) to complete this repair. Open Settings → Permissions, grant access, and try again.";
  }
  // Surface a short form of the real error rather than a blank generic line.
  const cleaned = message.replace(/^RPC error -?\d+:\s*/i, "").replace(/\s+/g, " ").trim();
  if (cleaned.length > 0 && cleaned.length <= 220) {
    return `${cleaned} Nothing was changed.`;
  }
  if (cleaned.length > 220) {
    return `${cleaned.slice(0, 220)}… Nothing was changed.`;
  }
  return null;
}
