/**
 * Strict URL validator allowing only `http://` and `https://` URLs with a non-empty host
 * and no embedded credentials, backslashes, whitespace, or control characters.
 */
export function isSafeHttpUrl(raw: string | null | undefined): raw is string {
  if (typeof raw !== "string" || raw.length === 0) {
    return false;
  }
  for (let i = 0; i < raw.length; i += 1) {
    const code = raw.charCodeAt(i);
    if (code <= 0x20 || code === 0x7f) {
      return false;
    }
  }
  if (!/^https?:\/\//i.test(raw)) {
    return false;
  }
  const withoutScheme = raw.replace(/^https?:\/\//i, "");
  const authority = withoutScheme.split(/[/?#]/, 1)[0] ?? "";
  if (authority.length === 0 || authority.includes("\\") || authority.includes("@")) {
    return false;
  }
  try {
    const parsed = new URL(raw);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return false;
    }
    if (!parsed.hostname || parsed.username !== "" || parsed.password !== "") {
      return false;
    }
    return true;
  } catch {
    return false;
  }
}

export function safeText(value: string | null | undefined, fallback = "-"): string {
  if (typeof value !== "string") {
    return fallback;
  }
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : fallback;
}
