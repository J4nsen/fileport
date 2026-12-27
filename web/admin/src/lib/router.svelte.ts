// A tiny History API router. Routes:
//   /files/<mount>/<path…>   file browser
//   /shares                  share list
//   /audit                   audit log

export const route = $state({ path: location.pathname });

window.addEventListener("popstate", () => {
  route.path = location.pathname;
});

export function navigate(path: string) {
  if (path === route.path) return;
  history.pushState(null, "", path);
  route.path = path;
}

/**
 * Attachment that makes an ordinary `<a href>` navigate without a page
 * load: `<a href="/shares" {@attach link}>`.
 */
export function link(node: HTMLAnchorElement) {
  const onClick = (e: MouseEvent) => {
    if (e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey) return;
    e.preventDefault();
    navigate(new URL(node.href).pathname);
  };
  node.addEventListener("click", onClick);
  return () => node.removeEventListener("click", onClick);
}

export function segments(path: string): string[] {
  return path
    .split("/")
    .filter((s) => s.length > 0)
    .map((s) => {
      try {
        return decodeURIComponent(s);
      } catch {
        return s;
      }
    });
}

export function filesUrl(mount: string, path: string): string {
  const parts = [mount, ...path.split("/").filter((s) => s.length > 0)];
  return "/files/" + parts.map(encodeURIComponent).join("/");
}
