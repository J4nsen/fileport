<script lang="ts">
  import { api, type AuditEntry } from "../lib/api";
  import AuditTable from "../lib/AuditTable.svelte";
  import { t } from "../lib/i18n.svelte";
  import { toastError } from "../lib/toast.svelte";

  const PAGE = 100;
  let entries = $state<AuditEntry[] | null>(null);
  let more = $state(false);
  let busy = $state(false);

  async function load() {
    busy = true;
    try {
      const before = entries?.at(-1)?.id;
      const page = await api.audit({ before, limit: PAGE });
      entries = [...(entries ?? []), ...page];
      more = page.length === PAGE;
    } catch (e) {
      toastError(e);
    } finally {
      busy = false;
    }
  }
  load();
</script>

<div class="page-head">
  <h1>{t("nav.audit")}</h1>
</div>

<div class="card">
  {#if entries === null}
    <p class="empty">{t("app.loading")}</p>
  {:else if entries.length === 0}
    <p class="empty">{t("audit.empty")}</p>
  {:else}
    <AuditTable {entries} />
  {/if}
</div>

{#if more}
  <p class="more"><button class="btn" disabled={busy} onclick={load}>{t("audit.more")}</button></p>
{/if}

<style>
  .more {
    text-align: center;
  }
</style>
