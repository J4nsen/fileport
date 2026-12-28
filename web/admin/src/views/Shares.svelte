<script lang="ts">
  import { api, type AuditEntry, type Share, type ShareStatus } from "../lib/api";
  import AuditTable from "../lib/AuditTable.svelte";
  import Icon from "../lib/Icon.svelte";
  import { formatSize, formatTime, t } from "../lib/i18n.svelte";
  import Modal from "../lib/Modal.svelte";
  import { filesUrl, link } from "../lib/router.svelte";
  import ShareForm from "../lib/ShareForm.svelte";
  import ShareResult from "../lib/ShareResult.svelte";
  import { toast, toastError } from "../lib/toast.svelte";

  let shares = $state<Share[] | null>(null);
  let filter = $state("");
  let status = $state<ShareStatus | "all">("all");

  let editing = $state<Share | null>(null);
  let renewed = $state<{ url: string } | null>(null);
  let shown = $state<{ share: Share; url: string } | null>(null);
  let history = $state<{ share: Share; entries: AuditEntry[] | null } | null>(null);

  async function load() {
    try {
      shares = await api.shares();
    } catch (e) {
      toastError(e);
    }
  }
  load();

  function replace(updated: Share) {
    shares = (shares ?? []).map((s) => (s.id === updated.id ? updated : s));
  }

  const visible = $derived(
    (shares ?? []).filter((s) => {
      if (status !== "all" && s.status !== status) return false;
      const needle = filter.trim().toLowerCase();
      return (
        !needle ||
        s.label.toLowerCase().includes(needle) ||
        `${s.mount}:/${s.path}`.toLowerCase().includes(needle) ||
        s.created_by_name.toLowerCase().includes(needle)
      );
    }),
  );

  /** How a delivery is called in the list. */
  function deliveryName(kind: string) {
    return kind === "webdav" ? "WebDAV" : kind;
  }

  function title(s: Share) {
    return s.label || s.path.split("/").pop() || s.mount;
  }

  /** The folder containing the shared item (or the folder itself). */
  function browseUrl(s: Share) {
    const path = s.is_dir ? s.path : s.path.split("/").slice(0, -1).join("/");
    return filesUrl(s.mount, path);
  }

  function usage(s: Share) {
    if (s.kind === "download") {
      const max = s.max_downloads == null ? "" : ` / ${s.max_downloads}`;
      return `${t("shares.downloads")}: ${s.download_count}${max}`;
    }
    const max = s.drop_max_files == null ? "" : ` / ${s.drop_max_files}`;
    return `${t("shares.uploads")}: ${s.upload_count}${max} · ${formatSize(s.upload_bytes)}`;
  }

  async function showLink(s: Share) {
    try {
      shown = { share: s, ...(await api.shareLink(s.id)) };
    } catch (e) {
      toastError(e);
    }
  }

  async function rotate(s: Share) {
    if (!confirm(t("shares.rotate.confirm"))) return;
    try {
      const result = await api.rotateShare(s.id);
      replace(result.share);
      renewed = result;
    } catch (e) {
      toastError(e);
    }
  }

  async function revoke(s: Share) {
    if (!confirm(t("shares.revoke.confirm"))) return;
    try {
      replace(await api.revokeShare(s.id));
    } catch (e) {
      toastError(e);
    }
  }

  async function remove(s: Share) {
    if (!confirm(t("shares.delete.confirm"))) return;
    try {
      await api.deleteShare(s.id);
      shares = (shares ?? []).filter((other) => other.id !== s.id);
    } catch (e) {
      toastError(e);
    }
  }

  async function showHistory(s: Share) {
    history = { share: s, entries: null };
    try {
      const entries = await api.audit({ share_id: s.id, limit: 200 });
      if (history?.share.id === s.id) history = { share: s, entries };
    } catch (e) {
      toastError(e);
      history = null;
    }
  }

  const statuses: ShareStatus[] = ["active", "expired", "exhausted", "revoked"];
</script>

<div class="page-head">
  <h1>{t("nav.shares")}</h1>
  <div class="toolbar">
    <select bind:value={status} aria-label={t("shares.status")}>
      <option value="all">{t("shares.all")}</option>
      {#each statuses as s (s)}
        <option value={s}>{t(`status.${s}`)}</option>
      {/each}
    </select>
    <input type="search" placeholder={t("app.search")} bind:value={filter} />
  </div>
</div>

<div class="card">
  {#if shares === null}
    <p class="empty">{t("app.loading")}</p>
  {:else if shares.length === 0}
    <p class="empty">{t("shares.empty")}</p>
  {:else if visible.length === 0}
    <p class="empty">{t("shares.noMatch")}</p>
  {:else}
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>{t("shares.target")}</th>
            <th>{t("shares.status")}</th>
            <th>{t("shares.usage")}</th>
            <th>{t("shares.expires")}</th>
            <th>{t("shares.created")}</th>
            <th></th>
          </tr>
        </thead>
        <tbody>
          {#each visible as s (s.id)}
            <tr class={["hover", { dim: s.status !== "active" }]}>
              <td>
                <div class="what">
                  <span class={["kind", { drop: s.kind === "drop" }]}>
                    <Icon name={s.kind === "drop" ? "upload" : s.is_dir ? "folder" : "file"} />
                  </span>
                  <div>
                    <strong>{title(s)}</strong>
                    {#if s.has_password}
                      <span class="lock" title={t("shares.protected")}><Icon name="lock" size={14} /></span>
                    {/if}
                    {#each s.deliveries as kind (kind)}
                      <span class="badge accent via" title={t("shares.via")}>{deliveryName(kind)}</span>
                    {/each}
                    <a class="path" href={browseUrl(s)} {@attach link}>{s.mount}:/{s.path}</a>
                  </div>
                </div>
              </td>
              <td><span class="badge {s.status}">{t(`status.${s.status}`)}</span></td>
              <td class="when" data-label={t("shares.usage")}>{usage(s)}</td>
              <td class="when" data-label={t("shares.expires")}>
                {s.expires_at ? formatTime(s.expires_at) : t("app.unlimited")}
              </td>
              <td class="when" data-label={t("shares.created")}>
                {formatTime(s.created_at)}<br /><small>{s.created_by_name}</small>
              </td>
              <td class="num">
                <div class="acts">
                  <button
                    class="iconbtn"
                    title={s.link_available ? t("shares.link") : t("shares.link.unavailable")}
                    aria-label={t("shares.link")}
                    disabled={!s.link_available}
                    onclick={() => showLink(s)}
                  >
                    <Icon name="link" />
                  </button>
                  <button class="iconbtn" title={t("shares.history")} aria-label={t("shares.history")} onclick={() => showHistory(s)}>
                    <Icon name="history" />
                  </button>
                  <button class="iconbtn" title={t("shares.edit")} aria-label={t("shares.edit")} onclick={() => (editing = s)}>
                    <Icon name="edit" />
                  </button>
                  <button
                    class="iconbtn"
                    title={t("shares.rotate")}
                    aria-label={t("shares.rotate")}
                    disabled={s.status === "revoked"}
                    onclick={() => rotate(s)}
                  >
                    <Icon name="refresh" />
                  </button>
                  <button
                    class="iconbtn danger"
                    title={t("shares.revoke")}
                    aria-label={t("shares.revoke")}
                    disabled={s.status === "revoked"}
                    onclick={() => revoke(s)}
                  >
                    <Icon name="ban" />
                  </button>
                  <button class="iconbtn danger" title={t("shares.delete")} aria-label={t("shares.delete")} onclick={() => remove(s)}>
                    <Icon name="trash" />
                  </button>
                </div>
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  {/if}
</div>

{#if editing}
  <Modal title={t("share.edit")} onclose={() => (editing = null)}>
    <ShareForm
      share={editing}
      oncancel={() => (editing = null)}
      onsaved={(updated) => {
        replace(updated);
        editing = null;
        toast(t("shares.saved"));
      }}
    />
  </Modal>
{/if}

{#if shown}
  <Modal title={`${t("share.link")}: ${title(shown.share)}`} onclose={() => (shown = null)}>
    <ShareResult
      url={shown.url}
      info={shown.share.has_password ? t("share.passwordNotShown") : undefined}
      onclose={() => (shown = null)}
    />
  </Modal>
{/if}

{#if renewed}
  <Modal title={t("share.rotated")} onclose={() => (renewed = null)}>
    <ShareResult url={renewed.url} note={t("share.rotatedText")} onclose={() => (renewed = null)} />
  </Modal>
{/if}

{#if history}
  <Modal wide title={`${t("shares.history")}: ${title(history.share)}`} onclose={() => (history = null)}>
    {#if history.entries === null}
      <p class="empty">{t("app.loading")}</p>
    {:else if history.entries.length === 0}
      <p class="empty">{t("audit.empty")}</p>
    {:else}
      <AuditTable entries={history.entries} compact />
    {/if}
  </Modal>
{/if}

<style>
  .what {
    display: flex;
    align-items: center;
    gap: 12px;
    min-width: 220px;
    max-width: 440px;
  }
  .what > div {
    min-width: 0;
    overflow-wrap: break-word;
  }
  .kind {
    display: grid;
    place-items: center;
    flex: none;
    width: 36px;
    height: 36px;
    border-radius: 10px;
    background: var(--accent-soft);
    color: var(--accent);
  }
  .kind.drop {
    background: var(--ok-soft);
    color: var(--ok);
  }
  .lock {
    color: var(--muted);
  }
  .via {
    margin-left: 4px;
    padding: 1px 7px;
    font-size: 0.7rem;
    vertical-align: 1px;
  }
  .path {
    display: block;
    color: var(--muted);
    font-size: 0.8rem;
  }
  .acts {
    display: inline-flex;
    gap: 2px;
  }
  .dim strong {
    color: var(--muted);
  }
  /* As a list: the target and its status on top, then one line per value
     with its column heading in front, then the actions. */
  @media (max-width: 900px) {
    tr {
      grid-template-columns: 1fr auto;
      gap: 6px 10px;
      align-items: start;
      padding-bottom: 6px;
    }
    .what {
      min-width: 0;
      max-width: none;
      margin-bottom: 4px;
    }
    td[data-label],
    td.num {
      grid-column: 1 / -1;
    }
    td[data-label] {
      text-align: right;
    }
    td[data-label]::before {
      float: left;
      margin-right: 12px;
      content: attr(data-label);
    }
    .acts {
      display: flex;
      justify-content: space-between;
      max-width: 340px;
      margin-left: auto;
    }
  }
</style>
