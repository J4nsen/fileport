<script lang="ts">
  // Creates a share for a file or folder, or edits an existing share.
  import { api, type Share, type ShareKind, type ShareUpdate, type ShareWithUrl } from "./api";
  import Icon from "./Icon.svelte";
  import { formatTime, t } from "./i18n.svelte";
  import { server } from "./server.svelte";
  import { toastError } from "./toast.svelte";
  import { untrack } from "svelte";

  type Target = { mount: string; path: string; isDir: boolean; writable: boolean };

  let {
    target: targetProp,
    share: shareProp,
    oncreated,
    onsaved,
    oncancel,
  }: {
    /** Set when creating a new share. */
    target?: Target;
    /** Set when editing. */
    share?: Share;
    oncreated?: (result: ShareWithUrl, password: string) => void;
    onsaved?: (share: Share) => void;
    oncancel: () => void;
  } = $props();

  // The form is created for one target or share and never re-targeted, so
  // the props are read once.
  const share = untrack(() => shareProp);
  const target = untrack(() => targetProp);
  const editing = share !== undefined;
  const canDrop = !editing && !!target?.isDir && !!target?.writable;

  let kind = $state<ShareKind>(share?.kind ?? "download");
  let label = $state(share?.label ?? "");
  let passwordMode = $state<"none" | "set" | "keep" | "remove">(
    editing ? (share!.has_password ? "keep" : "none") : "none",
  );
  let password = $state("");
  let expiryMode = $state<"never" | "1d" | "7d" | "30d" | "custom" | "keep">(
    editing ? (share!.expires_at ? "keep" : "never") : "7d",
  );
  let expiryCustom = $state("");
  let maxDownloads = $state<number | null>(share?.max_downloads ?? null);
  let dropMaxFiles = $state<number | null>(share?.drop_max_files ?? null);

  const MB = 1024 * 1024;
  const GB = 1024 * MB;
  type Unit = "mb" | "gb";
  function split(bytes: number | null | undefined): { value: number | null; unit: Unit } {
    if (bytes == null) return { value: null, unit: "gb" };
    return bytes % GB === 0 ? { value: bytes / GB, unit: "gb" } : { value: Math.ceil(bytes / MB), unit: "mb" };
  }
  function join(value: number | null, unit: Unit): number | null {
    if (value == null || !(value > 0)) return null;
    return Math.round(value * (unit === "gb" ? GB : MB));
  }
  let maxFile = $state(split(share?.drop_max_file_bytes));
  let maxTotal = $state(split(share?.drop_max_total_bytes));

  // Other ways to reach the share than its page. Only what the server
  // offers for this kind of share can be switched on.
  const stored = share?.deliveries ?? [];
  let deliveries = $state<string[]>([...stored]);
  const offered = $derived(server.deliveries.filter((d) => d.share_kinds.includes(kind)).map((d) => d.kind));
  const chosen = $derived(offered.filter((d) => deliveries.includes(d)));

  let busy = $state(false);
  let error = $state("");

  function generate() {
    const alphabet = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    const random = crypto.getRandomValues(new Uint32Array(20));
    password = Array.from(random, (n) => alphabet[n % alphabet.length]).join("");
    passwordMode = "set";
  }

  function expiresAt(): number | null | undefined {
    const now = Math.floor(Date.now() / 1000);
    switch (expiryMode) {
      case "keep":
        return undefined;
      case "never":
        return null;
      case "1d":
        return now + 86400;
      case "7d":
        return now + 7 * 86400;
      case "30d":
        return now + 30 * 86400;
      case "custom": {
        const ms = new Date(expiryCustom).getTime();
        return Number.isNaN(ms) ? undefined : Math.floor(ms / 1000);
      }
    }
  }

  const positive = (n: number | null) => (n != null && n >= 1 ? Math.floor(n) : null);

  async function submit(e: SubmitEvent) {
    e.preventDefault();
    error = "";
    if (expiryMode === "custom" && expiresAt() === undefined) {
      error = t("share.expiry.custom");
      return;
    }
    const limits =
      kind === "download"
        ? { max_downloads: positive(maxDownloads) }
        : {
            drop_max_file_bytes: join(maxFile.value, maxFile.unit),
            drop_max_total_bytes: join(maxTotal.value, maxTotal.unit),
            drop_max_files: positive(dropMaxFiles),
          };
    busy = true;
    try {
      if (editing) {
        const update: ShareUpdate = { label, ...limits };
        // Left alone unless changed, so that saving something else works
        // even if the server no longer offers a delivery that is stored.
        const before = offered.filter((d) => stored.includes(d));
        if (chosen.join() !== before.join()) update.deliveries = chosen;
        const expires = expiresAt();
        if (expires !== undefined) update.expires_at = expires;
        if (passwordMode === "set") update.password = password;
        if (passwordMode === "remove") update.password = null;
        onsaved?.(await api.updateShare(share!.id, update));
      } else {
        const result = await api.createShare({
          kind,
          mount: target!.mount,
          path: target!.path,
          label,
          password: passwordMode === "set" ? password : null,
          expires_at: expiresAt() ?? null,
          deliveries: chosen,
          ...limits,
        });
        oncreated?.(result, passwordMode === "set" ? password : "");
      }
    } catch (err) {
      toastError(err);
      if (err instanceof Error) error = err.message;
    } finally {
      busy = false;
    }
  }

  const shownTarget = editing ? `${share!.mount}:/${share!.path}` : `${target!.mount}:/${target!.path}`;
</script>

<form class="form" onsubmit={submit}>
  <div class="target">
    <Icon name={(editing ? share!.is_dir : target!.isDir) ? "folder" : "file"} />
    <span>{shownTarget}</span>
  </div>

  {#if canDrop}
    <fieldset class="kinds">
      <legend>{t("share.kind")}</legend>
      <label class={["choice", { on: kind === "download" }]}>
        <input type="radio" bind:group={kind} value="download" />
        <Icon name="download" />
        <span><strong>{t("share.kind.download")}</strong><small>{t("share.kind.download.hint")}</small></span>
      </label>
      <label class={["choice", { on: kind === "drop" }]}>
        <input type="radio" bind:group={kind} value="drop" />
        <Icon name="upload" />
        <span><strong>{t("share.kind.drop")}</strong><small>{t("share.kind.drop.hint")}</small></span>
      </label>
    </fieldset>
  {/if}

  <label class="field">
    <span>{t("share.label")}</span>
    <input type="text" bind:value={label} maxlength="200" />
    <small>{t("share.label.hint")}</small>
  </label>

  <div class="field">
    <span>{t("share.password")}</span>
    <div class="row">
      <select bind:value={passwordMode}>
        {#if editing && share!.has_password}
          <option value="keep">{t("share.password.keep")}</option>
          <option value="set">{t("share.password.change")}</option>
          <option value="remove">{t("share.password.remove")}</option>
        {:else}
          <option value="none">{t("share.password.none")}</option>
          <option value="set">{t("share.password.set")}</option>
        {/if}
      </select>
      <button class="btn" type="button" onclick={generate}>{t("share.password.generate")}</button>
    </div>
    {#if passwordMode === "set"}
      <input
        type="text"
        bind:value={password}
        minlength="8"
        maxlength="1024"
        required
        autocomplete="off"
        spellcheck="false"
        class="mono"
        aria-label={t("share.password")}
      />
      <small>{t("share.password.hint")}</small>
    {/if}
  </div>

  <div class="field">
    <span>{t("share.expiry")}</span>
    <div class="row">
      <select bind:value={expiryMode}>
        {#if editing && share!.expires_at}
          <option value="keep">{t("share.expiry.keep")} ({formatTime(share!.expires_at)})</option>
        {/if}
        <option value="1d">{t("share.expiry.1d")}</option>
        <option value="7d">{t("share.expiry.7d")}</option>
        <option value="30d">{t("share.expiry.30d")}</option>
        <option value="custom">{t("share.expiry.custom")}</option>
        <option value="never">{t("share.expiry.never")}</option>
      </select>
      {#if expiryMode === "custom"}
        <input type="datetime-local" bind:value={expiryCustom} required aria-label={t("share.expiry.custom")} />
      {/if}
    </div>
  </div>

  {#if kind === "download"}
    <label class="field">
      <span>{t("share.maxDownloads")}</span>
      <input type="number" min="1" step="1" bind:value={maxDownloads} placeholder={t("app.unlimited")} />
      <small>{t("share.maxDownloads.hint")}</small>
    </label>
  {:else}
    <div class="field">
      <span>{t("share.dropMaxFile")}</span>
      <div class="row">
        <input type="number" min="1" step="any" bind:value={maxFile.value} placeholder={t("app.unlimited")} />
        <select bind:value={maxFile.unit} class="unit">
          <option value="mb">{t("unit.mb")}</option>
          <option value="gb">{t("unit.gb")}</option>
        </select>
      </div>
    </div>
    <div class="field">
      <span>{t("share.dropMaxTotal")}</span>
      <div class="row">
        <input type="number" min="1" step="any" bind:value={maxTotal.value} placeholder={t("app.unlimited")} />
        <select bind:value={maxTotal.unit} class="unit">
          <option value="mb">{t("unit.mb")}</option>
          <option value="gb">{t("unit.gb")}</option>
        </select>
      </div>
    </div>
    <label class="field">
      <span>{t("share.dropMaxFiles")}</span>
      <input type="number" min="1" step="1" bind:value={dropMaxFiles} placeholder={t("app.unlimited")} />
      <small>{t("share.limit.hint")}</small>
    </label>
  {/if}

  {#if offered.includes("webdav")}
    <label class="option">
      <input type="checkbox" bind:group={deliveries} value="webdav" />
      <span>
        <strong>{t("share.webdav")}</strong>
        <small>{t("share.webdav.hint")}</small>
      </span>
    </label>
  {/if}

  {#if error}
    <p class="banner err" role="alert">{error}</p>
  {/if}

  <footer class="actions">
    <button class="btn" type="button" onclick={oncancel}>{t("app.cancel")}</button>
    <button class="btn primary" type="submit" disabled={busy}>
      {editing ? t("app.save") : t("share.create")}
    </button>
  </footer>
</form>

<style>
  .target {
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 10px 12px;
    border-radius: 10px;
    background: var(--bg);
    color: var(--muted);
    font-size: 0.9rem;
    overflow-wrap: anywhere;
  }
  .kinds {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 10px;
    margin: 0;
    padding: 0;
    border: 0;
  }
  .kinds legend {
    margin-bottom: 6px;
    padding: 0;
    font-size: 0.85rem;
    font-weight: 600;
  }
  .choice {
    display: flex;
    align-items: flex-start;
    gap: 10px;
    padding: 12px;
    border: 1px solid var(--border);
    border-radius: 12px;
    cursor: pointer;
  }
  .choice.on {
    border-color: var(--accent);
    background: var(--accent-soft);
  }
  .choice input {
    position: absolute;
    opacity: 0;
  }
  .choice:has(input:focus-visible) {
    outline: 2px solid var(--accent);
    outline-offset: 2px;
  }
  .choice span {
    display: grid;
    gap: 2px;
  }
  .choice small {
    color: var(--muted);
  }
  .option {
    display: flex;
    align-items: flex-start;
    gap: 10px;
    padding: 12px;
    border: 1px solid var(--border);
    border-radius: 12px;
    font-size: 0.85rem;
    cursor: pointer;
  }
  .option:has(input:checked) {
    border-color: var(--accent);
    background: var(--accent-soft);
  }
  .option input {
    flex: none;
    width: 16px;
    height: 16px;
    margin: 2px 0 0;
    accent-color: var(--accent);
  }
  .option span {
    display: grid;
    gap: 2px;
  }
  .option small {
    color: var(--muted);
  }
  .unit {
    flex: none;
    width: 84px;
  }
  @media (max-width: 480px) {
    .kinds {
      grid-template-columns: 1fr;
    }
  }
</style>
