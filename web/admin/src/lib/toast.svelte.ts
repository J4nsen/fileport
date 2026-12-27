import { ApiError } from "./api";
import { t } from "./i18n.svelte";

export interface Toast {
  id: number;
  kind: "ok" | "error";
  text: string;
}

export const toasts = $state<{ items: Toast[] }>({ items: [] });
let nextId = 1;

export function toast(text: string, kind: Toast["kind"] = "ok") {
  const id = nextId++;
  toasts.items.push({ id, kind, text });
  setTimeout(() => {
    toasts.items = toasts.items.filter((item) => item.id !== id);
  }, kind === "error" ? 6000 : 3000);
}

/** Shows an error from an API call in a readable form. */
export function toastError(e: unknown) {
  if (e instanceof ApiError) {
    if (e.status === 401) return; // the app switches to the login screen
    toast(e.status === 0 ? t("app.network") : e.message || t("app.error"), "error");
  } else {
    toast(t("app.error"), "error");
  }
}

export async function copyText(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    toast(t("app.copied"));
    return true;
  } catch {
    return false;
  }
}
