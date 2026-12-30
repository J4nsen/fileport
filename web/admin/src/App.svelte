<script lang="ts">
  import { api, ApiError, setUnauthorizedHandler, type Me } from "./lib/api";
  import Icon, { type IconName } from "./lib/Icon.svelte";
  import Login from "./lib/Login.svelte";
  import { server } from "./lib/server.svelte";
  import { i18n, setLang, t } from "./lib/i18n.svelte";
  import { link, navigate, route, segments } from "./lib/router.svelte";
  import { toasts } from "./lib/toast.svelte";
  import Audit from "./views/Audit.svelte";
  import Files from "./views/Files.svelte";
  import Shares from "./views/Shares.svelte";

  type Session = { state: "loading" } | { state: "anonymous" } | { state: "error" } | { state: "ok"; me: Me };
  let session = $state<Session>({ state: "loading" });

  setUnauthorizedHandler(() => {
    session = { state: "anonymous" };
  });

  const RETURN_KEY = "fileport.return";
  /** The identity provider sends the browser back to the start page. */
  const rememberPage = () => sessionStorage.setItem(RETURN_KEY, location.pathname);

  async function load() {
    session = { state: "loading" };
    try {
      const me = await api.me();
      server.deliveries = me.deliveries;
      session = { state: "ok", me };
      // Return to the page that was open before the sign-in redirect.
      const back = sessionStorage.getItem(RETURN_KEY);
      sessionStorage.removeItem(RETURN_KEY);
      if (back && back.startsWith("/") && !back.startsWith("//")) navigate(back);
    } catch (e) {
      session = e instanceof ApiError && e.status === 401 ? { state: "anonymous" } : { state: "error" };
    }
  }
  load();

  async function logout() {
    try {
      await api.logout();
    } finally {
      session = { state: "anonymous" };
    }
  }

  const parts = $derived(segments(route.path));
  const section = $derived(parts[0] === "shares" || parts[0] === "audit" ? parts[0] : "files");

  $effect(() => {
    if (route.path === "/") navigate("/files");
  });

  const nav: { id: string; href: string; icon: IconName; label: "nav.files" | "nav.shares" | "nav.audit" }[] = [
    { id: "files", href: "/files", icon: "folder", label: "nav.files" },
    { id: "shares", href: "/shares", icon: "share", label: "nav.shares" },
    { id: "audit", href: "/audit", icon: "list", label: "nav.audit" },
  ];
</script>

{#if session.state === "loading"}
  <div class="center muted">{t("app.loading")}</div>
{:else if session.state === "error"}
  <div class="center">
    <div class="card gate">
      <div class="gate-icon"><Icon name="alert" size={28} /></div>
      <h1>{t("app.network")}</h1>
      <button class="btn primary" onclick={load}>{t("app.retry")}</button>
    </div>
  </div>
{:else if session.state === "anonymous"}
  <div class="center">
    <div class="card gate">
      <div class="gate-icon"><Icon name="lock" size={28} /></div>
      <h1>{t("login.title")}</h1>
      <p class="muted">{t("login.text")}</p>
      <Login onlogin={load} onredirect={rememberPage} />
    </div>
  </div>
{:else}
  <div class="shell">
    <aside>
      <a class="brand" href="/files" {@attach link}>
        <span class="logo"><Icon name="folder" size={18} /></span>
        fileport
      </a>
      <nav>
        {#each nav as item (item.id)}
          <a href={item.href} {@attach link} class={{ on: section === item.id }}>
            <Icon name={item.icon} />
            <span>{t(item.label)}</span>
          </a>
        {/each}
      </nav>
      <div class="user">
        <div class="who">
          <strong>{session.me.name}</strong>
          {#if session.me.email}<small>{session.me.email}</small>{/if}
        </div>
        <div class="user-actions">
          <button
            class="btn small"
            onclick={() => setLang(i18n.lang === "de" ? "en" : "de")}
            title="Deutsch / English"
          >
            {i18n.lang === "de" ? "EN" : "DE"}
          </button>
          <button class="btn small" onclick={logout}><Icon name="logout" size={15} />{t("app.logout")}</button>
        </div>
        <small class="version">v{session.me.version}</small>
      </div>
    </aside>
    <main>
      {#if section === "shares"}
        <Shares />
      {:else if section === "audit"}
        <Audit />
      {:else}
        <Files parts={parts.slice(1)} />
      {/if}
    </main>
  </div>
{/if}

<div class="toasts" aria-live="polite">
  {#each toasts.items as item (item.id)}
    <div class="toast {item.kind}">
      <Icon name={item.kind === "ok" ? "check" : "alert"} size={16} />
      {item.text}
    </div>
  {/each}
</div>

<style>
  .center {
    display: grid;
    place-items: center;
    min-height: 100vh;
    min-height: 100dvh;
    padding: 20px;
  }
  .gate {
    display: grid;
    justify-items: center;
    gap: 12px;
    width: min(400px, 100%);
    padding: 40px 32px;
    text-align: center;
  }
  .gate p {
    margin: 0 0 8px;
  }
  .gate-icon {
    display: grid;
    place-items: center;
    width: 64px;
    height: 64px;
    margin-bottom: 4px;
    border-radius: 18px;
    background: var(--accent-soft);
    color: var(--accent);
  }
  .shell {
    display: grid;
    grid-template-columns: 232px 1fr;
    min-height: 100vh;
    min-height: 100dvh;
  }
  aside {
    position: sticky;
    top: 0;
    display: flex;
    flex-direction: column;
    gap: 22px;
    height: 100vh;
    height: 100dvh;
    padding: 20px 14px;
    border-right: 1px solid var(--border);
    background: var(--sidebar);
  }
  .brand {
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 0 8px;
    color: var(--text);
    font-size: 1.1rem;
    font-weight: 700;
    letter-spacing: -0.01em;
  }
  .brand:hover {
    text-decoration: none;
  }
  .logo {
    display: grid;
    place-items: center;
    width: 30px;
    height: 30px;
    border-radius: 9px;
    background: var(--accent);
    color: var(--on-accent);
  }
  nav {
    display: grid;
    gap: 2px;
  }
  nav a {
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 9px 10px;
    border-radius: 10px;
    color: var(--muted);
    font-weight: 600;
  }
  nav a:hover {
    background: var(--bg);
    color: var(--text);
    text-decoration: none;
  }
  nav a.on {
    background: var(--accent-soft);
    color: var(--accent);
  }
  .user {
    display: grid;
    gap: 10px;
    margin-top: auto;
    padding: 12px 8px 0;
    border-top: 1px solid var(--border);
  }
  .who {
    display: grid;
    overflow-wrap: anywhere;
  }
  .user-actions {
    display: flex;
    gap: 6px;
  }
  .version {
    opacity: 0.7;
  }
  main {
    min-width: 0;
    padding: 28px 32px 48px;
  }
  .toasts {
    position: fixed;
    right: 20px;
    bottom: 20px;
    z-index: 100;
    display: grid;
    gap: 8px;
  }
  .toast {
    display: flex;
    align-items: center;
    gap: 8px;
    max-width: 380px;
    padding: 10px 14px;
    border: 1px solid var(--border);
    border-radius: 12px;
    background: var(--surface);
    box-shadow: var(--shadow);
    font-size: 0.9rem;
    font-weight: 500;
  }
  .toast.ok {
    color: var(--ok);
  }
  .toast.error {
    color: var(--err);
  }
  @media (max-width: 900px) {
    .shell {
      display: block;
    }
    /* The sidebar splits up: brand and account form a bar at the top, the
       navigation is pinned to the bottom edge, within reach of a thumb. */
    aside {
      position: static;
      flex-direction: row;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      height: auto;
      padding: 8px max(12px, env(safe-area-inset-right)) 8px max(12px, env(safe-area-inset-left));
      padding-top: max(8px, env(safe-area-inset-top));
      border-right: 0;
      border-bottom: 1px solid var(--border);
    }
    .brand {
      padding: 0;
    }
    nav {
      position: fixed;
      right: 0;
      bottom: 0;
      left: 0;
      z-index: 10;
      grid-template-columns: repeat(3, 1fr);
      gap: 4px;
      padding: 6px max(8px, env(safe-area-inset-right)) calc(6px + env(safe-area-inset-bottom))
        max(8px, env(safe-area-inset-left));
      border-top: 1px solid var(--border);
      background: var(--sidebar);
    }
    nav a {
      flex-direction: column;
      justify-content: center;
      gap: 2px;
      min-width: 0;
      padding: 6px 4px;
      font-size: 0.72rem;
    }
    .user {
      margin: 0;
      padding: 0;
      border: 0;
    }
    .who,
    .version {
      display: none;
    }
    main {
      padding: 16px max(12px, env(safe-area-inset-right)) calc(88px + env(safe-area-inset-bottom))
        max(12px, env(safe-area-inset-left));
    }
    .toasts {
      right: 12px;
      bottom: calc(76px + env(safe-area-inset-bottom));
      left: 12px;
      justify-items: center;
    }
  }
</style>
