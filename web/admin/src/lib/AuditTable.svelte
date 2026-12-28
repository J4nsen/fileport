<script lang="ts">
  import type { AuditEntry } from "./api";
  import { formatTime, t } from "./i18n.svelte";

  let { entries, compact = false }: { entries: AuditEntry[]; compact?: boolean } = $props();

  const failures = new Set(["share.unlock_failed", "admin.login_failed"]);

  /** Admin actors are recorded as "Name (subject)"; the subject goes into a tooltip. */
  function actor(raw: string): { name: string; full: string } {
    if (raw === "visitor") return { name: t("audit.visitor"), full: "" };
    const match = /^(.+) \((.+)\)$/.exec(raw);
    return match ? { name: match[1], full: raw } : { name: raw, full: "" };
  }
</script>

<div class="table-wrap">
  <table class={{ compact }}>
    <thead>
      <tr>
        <th>{t("audit.time")}</th>
        <th>{t("audit.action")}</th>
        <th>{t("audit.actor")}</th>
        <th>{t("audit.ip")}</th>
        <th>{t("audit.detail")}</th>
      </tr>
    </thead>
    <tbody>
      {#each entries as e (e.id)}
        <tr>
          <td class="when">{formatTime(e.ts)}</td>
          <td><span class={["badge", { revoked: failures.has(e.action) }]}>{t(`action.${e.action}`)}</span></td>
          <td class="who" title={actor(e.actor).full}>{actor(e.actor).name}</td>
          <td class="mono muted ip">{e.ip}</td>
          <td class="detail">
            {e.detail}
            {#if !compact && e.share_id}<span class="mono muted"> #{e.share_id.slice(0, 8)}</span>{/if}
          </td>
        </tr>
      {/each}
    </tbody>
  </table>
</div>

<style>
  .who {
    max-width: 220px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .ip {
    white-space: nowrap;
  }
  .detail {
    min-width: 200px;
    max-width: 420px;
    color: var(--muted);
    font-size: 0.875rem;
    overflow-wrap: break-word;
  }
  .compact td,
  .compact th {
    padding: 7px 12px;
    font-size: 0.85rem;
  }
  /* As a list: action and time on top, then who it was and from where,
     then the details. */
  @media (max-width: 900px) {
    /* Lines that wrap instead of a grid: a long address or a long action
       name moves to a line of its own rather than squeezing its neighbour. */
    tr {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 4px 12px;
    }
    /* Ends the first line after the time. */
    tr::before {
      flex: 0 0 100%;
      order: 2;
      margin-top: -4px;
      content: "";
    }
    .compact td {
      padding: 0;
    }
    td:nth-child(1) {
      order: 1;
      white-space: nowrap;
    }
    td:nth-child(2) {
      flex: 1 1 auto;
    }
    .who {
      flex: 1 1 auto;
      order: 3;
      max-width: none;
    }
    .ip {
      order: 4;
      max-width: 100%;
      white-space: normal;
      overflow-wrap: anywhere;
    }
    .detail {
      flex: 0 0 100%;
      order: 5;
      min-width: 0;
      max-width: none;
    }
  }
</style>
