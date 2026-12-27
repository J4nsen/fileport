<script lang="ts">
  // Shows the link of a share: right after creating or renewing it, or when
  // it is looked up later. A password is only known right after creation.
  import Icon from "./Icon.svelte";
  import { t } from "./i18n.svelte";
  import { copyText } from "./toast.svelte";

  let {
    url,
    password = "",
    note,
    info,
    onclose,
  }: {
    url: string;
    /** The password just set, if any. It cannot be shown again later. */
    password?: string;
    /** Confirmation shown above the link. */
    note?: string;
    /** Hint shown below the link. */
    info?: string;
    onclose: () => void;
  } = $props();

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

  {#if password}
    <p class="banner warn"><Icon name="alert" /> {t("share.passwordOnce")}</p>
  {:else if info}
    <p class="muted info">{info}</p>
  {/if}

  <footer class="actions">
    <button class="btn" type="button" onclick={onclose}>{t("app.close")}</button>
  </footer>
</div>

<style>
  .info {
    margin: 0;
    font-size: 0.875rem;
  }
</style>
