<script lang="ts">
  import { api, ApiError, type LoginMethods } from "./api";
  import { t } from "./i18n.svelte";

  let {
    onlogin,
    onredirect,
  }: {
    /** A session was started. */
    onlogin: () => void;
    /** The browser is about to leave for the identity provider. */
    onredirect: () => void;
  } = $props();

  type Problem = "login.wrong" | "login.blocked" | "app.network" | "app.error";

  let methods = $state<LoginMethods | null>(null);
  let unreachable = $state(false);
  let username = $state("");
  let password = $state("");
  let busy = $state(false);
  let problem = $state<Problem | null>(null);
  let passwordField = $state<HTMLInputElement>();

  async function loadMethods() {
    unreachable = false;
    try {
      methods = await api.loginMethods();
    } catch {
      unreachable = true;
    }
  }
  loadMethods();

  async function submit(event: SubmitEvent) {
    event.preventDefault();
    if (busy) return;
    busy = true;
    problem = null;
    try {
      await api.login(username, password);
      password = "";
      onlogin();
    } catch (e) {
      const status = e instanceof ApiError ? e.status : -1;
      problem =
        status === 401 ? "login.wrong" : status === 429 ? "login.blocked" : status === 0 ? "app.network" : "app.error";
      password = "";
      passwordField?.focus();
    } finally {
      busy = false;
    }
  }
</script>

{#if unreachable}
  <p class="problem" role="alert">{t("app.network")}</p>
  <button class="btn" onclick={loadMethods}>{t("app.retry")}</button>
{:else if methods}
  {#if methods.password}
    <form class="login" onsubmit={submit}>
      <label class="field">
        <span>{t("login.username")}</span>
        <input
          type="text"
          name="username"
          bind:value={username}
          autocomplete="username"
          autocapitalize="none"
          autocorrect="off"
          spellcheck="false"
          maxlength="64"
          required
        />
      </label>
      <label class="field">
        <span>{t("login.password")}</span>
        <input
          type="password"
          name="password"
          bind:value={password}
          bind:this={passwordField}
          autocomplete="current-password"
          maxlength="1024"
          required
        />
      </label>
      {#if problem}
        <p class="problem" role="alert">{t(problem)}</p>
      {/if}
      <button class="btn primary" type="submit" disabled={busy}>{t("login.button")}</button>
    </form>
  {/if}
  {#if methods.password && methods.oidc}
    <div class="or muted">{t("login.or")}</div>
  {/if}
  {#if methods.oidc}
    <a class={["btn", "wide", { primary: !methods.password }]} href="/auth/login" onclick={onredirect}>
      {methods.password ? t("login.sso") : t("login.button")}
    </a>
  {/if}
{/if}

<style>
  .login {
    display: grid;
    gap: 14px;
    width: 100%;
    text-align: left;
  }
  .login .btn,
  .wide {
    width: 100%;
  }
  .problem {
    margin: 0;
    color: var(--err);
    font-size: 0.9rem;
    font-weight: 500;
  }
  .or {
    display: flex;
    align-items: center;
    gap: 12px;
    width: 100%;
    font-size: 0.85rem;
  }
  .or::before,
  .or::after {
    flex: 1;
    border-top: 1px solid var(--border);
    content: "";
  }
</style>
