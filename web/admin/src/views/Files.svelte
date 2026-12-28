<script lang="ts">
  import { api, ApiError, type Entry, type Listing, type Mount, type ShareWithUrl } from "../lib/api";
  import Icon from "../lib/Icon.svelte";
  import { formatSize, formatTime, t } from "../lib/i18n.svelte";
  import Modal from "../lib/Modal.svelte";
  import { filesUrl, link, navigate } from "../lib/router.svelte";
  import ShareForm from "../lib/ShareForm.svelte";
  import ShareResult from "../lib/ShareResult.svelte";
  import { toastError } from "../lib/toast.svelte";

  /** Decoded URL segments after `/files`: mount name, then the path. */
  let { parts }: { parts: string[] } = $props();

  let mounts = $state<Mount[] | null>(null);
  let listing = $state<Listing | null>(null);
  let missing = $state(false);
  let loading = $state(false);
  let filter = $state("");

  type Target = { mount: string; path: string; isDir: boolean; writable: boolean };
  let sharing = $state<Target | null>(null);
  let result = $state<{ created: ShareWithUrl; password: string } | null>(null);

  const mountName = $derived(parts[0] ?? "");
  const path = $derived(parts.slice(1).join("/"));

  api
    .mounts()
    .then((m) => (mounts = m))
    .catch(toastError);

  // Open the first mount when none is selected.
  $effect(() => {
    if (mounts && mounts.length > 0 && !mountName) navigate(filesUrl(mounts[0].name, ""));
  });

  let request = 0;
  $effect(() => {
    const [m, p] = [mountName, path];
    if (!m) return;
    const current = ++request;
    loading = true;
    missing = false;
    filter = "";
    api
      .list(m, p)
      .then((l) => {
        if (current === request) listing = l;
      })
      .catch((e) => {
        if (current !== request) return;
        listing = null;
        if (e instanceof ApiError && (e.status === 404 || e.status === 400)) missing = true;
        else toastError(e);
      })
      .finally(() => {
        if (current === request) loading = false;
      });
  });

  const crumbs = $derived(
    parts.slice(1).map((name, i) => ({
      name,
      href: filesUrl(mountName, parts.slice(1, i + 2).join("/")),
    })),
  );
  const visible = $derived(
    (listing?.entries ?? []).filter((e) => e.name.toLowerCase().includes(filter.trim().toLowerCase())),
  );

  function childPath(entry: Entry) {
    return path ? `${path}/${entry.name}` : entry.name;
  }

  function share(entry: Entry | null) {
    if (!listing) return;
    sharing = {
      mount: listing.mount,
      path: entry ? childPath(entry) : listing.path,
      isDir: entry ? entry.kind === "dir" : true,
      writable: listing.writable,
    };
  }
</script>

<div class="page-head">
  <h1>{t("nav.files")}</h1>
  <div class="toolbar">
    <input type="search" placeholder={t("app.search")} bind:value={filter} />
    <button class="btn primary" disabled={!listing} onclick={() => share(null)}>
      <Icon name="share" />{t("files.shareFolder")}
    </button>
  </div>
</div>

{#if mounts && mounts.length === 0}
  <div class="card"><p class="empty">{t("files.noMounts")}</p></div>
{:else if mounts}
  <div class="mounts" role="tablist" aria-label={t("files.mounts")}>
    {#each mounts as m (m.name)}
      <a href={filesUrl(m.name, "")} {@attach link} class={["mount", { on: m.name === mountName }]} role="tab" aria-selected={m.name === mountName}>
        <Icon name="drive" />
        <span>
          <strong>{m.name}</strong>
          <small>{m.writable ? t("files.writable") : t("files.readonly")}</small>
        </span>
      </a>
    {/each}
  </div>

  <nav class="crumbs" aria-label="Breadcrumb">
    <a href={filesUrl(mountName, "")} {@attach link}>{mountName}</a>
    {#each crumbs as c (c.href)}
      <Icon name="chevron" size={14} />
      <a href={c.href} {@attach link}>{c.name}</a>
    {/each}
  </nav>

  <div class={["card", { loading }]}>
    {#if missing}
      <p class="empty">{t("files.notFound")}</p>
    {:else if listing && listing.entries.length === 0}
      <p class="empty">{t("files.empty")}</p>
    {:else if listing && visible.length === 0}
      <p class="empty">{t("files.noMatch")}</p>
    {:else if listing}
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>{t("files.name")}</th>
              <th class="num">{t("files.size")}</th>
              <th>{t("files.modified")}</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            {#each visible as entry (entry.name)}
              <tr class="hover">
                <td>
                  {#if entry.kind === "dir"}
                    <a class="entry dir" href={filesUrl(mountName, childPath(entry))} {@attach link}>
                      <Icon name="folder" /><span>{entry.name}</span>
                    </a>
                  {:else}
                    <span class="entry"><Icon name="file" /><span>{entry.name}</span></span>
                  {/if}
                </td>
                <td class="num">{entry.kind === "file" ? formatSize(entry.size) : ""}</td>
                <td class="when">{formatTime(entry.modified)}</td>
                <td class="num">
                  <button class="btn small" onclick={() => share(entry)}>
                    <Icon name="share" size={15} />{t("files.share")}
                  </button>
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    {:else}
      <p class="empty">{t("app.loading")}</p>
    {/if}
  </div>
{/if}

{#if sharing}
  <Modal title={t("share.new")} onclose={() => (sharing = null)}>
    <ShareForm
      target={sharing}
      oncancel={() => (sharing = null)}
      oncreated={(created, password) => {
        sharing = null;
        result = { created, password };
      }}
    />
  </Modal>
{/if}

{#if result}
  <Modal title={t("share.created")} onclose={() => (result = null)}>
    <ShareResult url={result.created.url} password={result.password} info={t("share.linkLater")} onclose={() => (result = null)} />
  </Modal>
{/if}

<style>
  .mounts {
    display: flex;
    flex-wrap: wrap;
    gap: 10px;
    margin-bottom: 16px;
  }
  .mount {
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 10px 14px;
    border: 1px solid var(--border);
    border-radius: 12px;
    background: var(--surface);
    color: var(--text);
  }
  .mount:hover {
    border-color: var(--muted);
    text-decoration: none;
  }
  .mount.on {
    border-color: var(--accent);
    background: var(--accent-soft);
    color: var(--accent);
  }
  .mount span {
    display: grid;
    line-height: 1.25;
  }
  .crumbs {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 4px;
    margin: 0 4px 10px;
    color: var(--muted);
    font-size: 0.9rem;
    overflow-wrap: anywhere;
  }
  .crumbs a:last-child {
    color: var(--text);
    font-weight: 600;
  }
  .entry {
    display: inline-flex;
    align-items: center;
    gap: 10px;
    color: var(--text);
    overflow-wrap: anywhere;
  }
  .entry :global(.icon) {
    color: var(--muted);
  }
  .entry.dir :global(.icon) {
    color: var(--accent);
  }
  .entry.dir {
    font-weight: 500;
  }
  .loading {
    opacity: 0.6;
    transition: opacity 0.2s 0.15s;
  }
  /* As a list: the name on top, size and date in a line below it, the
     share button to the right of both. */
  @media (max-width: 900px) {
    tr {
      grid-template-columns: auto 1fr auto;
      align-items: center;
      padding: 0 10px 0 14px;
    }
    td:nth-child(1) {
      grid-column: 1 / 3;
    }
    td:nth-child(2),
    td:nth-child(3) {
      grid-row: 2;
      margin-top: -6px;
      padding-bottom: 10px;
      text-align: left;
      font-size: 0.8rem;
    }
    td:nth-child(2) {
      grid-column: 1;
      /* In line with the name, past its icon. */
      padding-left: 28px;
    }
    td:nth-child(2):not(:empty) + td:not(:empty)::before {
      margin: 0 6px;
      content: "·";
    }
    td:nth-child(3) {
      grid-column: 2;
    }
    td:nth-child(4) {
      grid-column: 3;
      grid-row: 1 / 3;
      padding-left: 10px;
    }
    .entry {
      display: flex;
      min-height: 44px;
      padding: 8px 0;
    }
    .mounts {
      gap: 8px;
      margin-bottom: 12px;
    }
    .mount {
      padding: 8px 12px;
    }
  }
</style>
