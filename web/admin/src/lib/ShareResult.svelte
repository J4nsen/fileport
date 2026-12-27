<script lang="ts">
  // Shows a freshly created (or renewed) link. This is the only moment the
  // link is available, so copying it is made as easy as possible.
  import Icon from "./Icon.svelte";
  import { t } from "./i18n.svelte";
  import { copyText } from "./toast.svelte";

  let {
    url,
    password = "",
    note,
    onclose,
  }: { url: string; password?: string; note?: string; onclose: () => void } = $props();

  let linkInput: HTMLInputElement;

  $effect(() => {
    linkInput.select();
  });
</script>

<div class="form">
  {#if note}
    <p class="banner ok"><Icon name="check" /> {note}</p>
  {/if}

  <label class="field">
    <span>{t("share.link")}</span>
    <div class="row">
      <input bind:this={linkInput} class="mono" type="text" readonly value={url} onfocus={(e) => e.currentTarget.select()} />
      <button class="btn primary" type="button" onclick={() => copyText(url)}>
        <Icon name="copy" />{t("app.copy")}
      </button>
    </div>
  </label>

  {#if password}
    <label class="field">
      <span>{t("share.password")}</span>
      <div class="row">
        <input class="mono" type="text" readonly value={password} onfocus={(e) => e.currentTarget.select()} />
        <button class="btn" type="button" onclick={() => copyText(password)}>
          <Icon name="copy" />{t("app.copy")}
        </button>
      </div>
    </label>
  {/if}

  <p class="banner warn"><Icon name="alert" /> {t("share.linkOnce")}</p>

  <footer class="actions">
    <button class="btn" type="button" onclick={onclose}>{t("app.close")}</button>
  </footer>
</div>
