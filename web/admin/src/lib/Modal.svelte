<script lang="ts">
  import type { Snippet } from "svelte";
  import Icon from "./Icon.svelte";
  import { t } from "./i18n.svelte";

  let {
    title,
    wide = false,
    onclose,
    children,
  }: { title: string; wide?: boolean; onclose: () => void; children: Snippet } = $props();

  let dialog: HTMLDialogElement;

  $effect(() => {
    dialog.showModal();
    return () => dialog.close();
  });
</script>

<dialog
  class={{ wide }}
  bind:this={dialog}
  oncancel={(e) => {
    e.preventDefault();
    onclose();
  }}
  onclick={(e) => {
    if (e.target === dialog) onclose();
  }}
>
  <div class="modal">
    <header>
      <h2>{title}</h2>
      <button class="iconbtn" type="button" onclick={onclose} aria-label={t("app.close")}>
        <Icon name="close" />
      </button>
    </header>
    <div class="body">
      {@render children()}
    </div>
  </div>
</dialog>

<style>
  dialog {
    width: min(560px, calc(100vw - 24px));
    max-height: calc(100vh - 24px);
    max-height: calc(100dvh - 24px);
    padding: 0;
    border: 1px solid var(--border);
    border-radius: 16px;
    background: var(--surface);
    color: var(--text);
    box-shadow: 0 24px 64px rgba(0, 0, 0, 0.28);
  }
  dialog.wide {
    width: min(920px, calc(100vw - 24px));
  }
  dialog::backdrop {
    background: rgba(10, 12, 20, 0.5);
    backdrop-filter: blur(2px);
  }
  .modal {
    display: flex;
    flex-direction: column;
    max-height: calc(100vh - 26px);
    max-height: calc(100dvh - 26px);
  }
  header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    padding: 16px 16px 16px 22px;
    border-bottom: 1px solid var(--border);
  }
  h2 {
    margin: 0;
    font-size: 1.05rem;
    font-weight: 650;
  }
  .body {
    padding: 20px 22px 22px;
    overflow-y: auto;
    overscroll-behavior: contain;
  }
  /* On a phone the dialog is a sheet that rises from the bottom edge. */
  @media (max-width: 640px) {
    dialog,
    dialog.wide {
      width: 100%;
      max-width: 100%;
      margin: auto 0 0;
      border-width: 1px 0 0;
      border-radius: 18px 18px 0 0;
    }
    header {
      padding: 10px 10px 10px 16px;
    }
    .body {
      padding: 16px max(16px, env(safe-area-inset-right)) calc(16px + env(safe-area-inset-bottom))
        max(16px, env(safe-area-inset-left));
    }
  }
</style>
