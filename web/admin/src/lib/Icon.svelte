<script module lang="ts">
  const paths = {
    folder:
      '<path d="M3 7.5A2.5 2.5 0 0 1 5.5 5h3.6a2 2 0 0 1 1.5.7l1 1.1a2 2 0 0 0 1.5.7h5.4A2.5 2.5 0 0 1 21 10v7.5a2.5 2.5 0 0 1-2.5 2.5h-13A2.5 2.5 0 0 1 3 17.5z"/>',
    file: '<path d="M14 3H7.5A2.5 2.5 0 0 0 5 5.5v13A2.5 2.5 0 0 0 7.5 21h9a2.5 2.5 0 0 0 2.5-2.5V8z"/><path d="M14 3v5h5"/>',
    share:
      '<circle cx="6.5" cy="12" r="2.5"/><circle cx="17.5" cy="6" r="2.5"/><circle cx="17.5" cy="18" r="2.5"/><path d="m8.7 10.8 6.6-3.6"/><path d="m8.7 13.2 6.6 3.6"/>',
    link: '<path d="M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.700l-1 1"/><path d="M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.700l1-1"/>',
    list: '<path d="M8 6.5h12"/><path d="M8 12h12"/><path d="M8 17.5h12"/><path d="M4 6.500h.01"/><path d="M4 12h.01"/><path d="M4 17.500h.01"/>',
    lock: '<rect x="5" y="10.5" width="14" height="10" rx="2.5"/><path d="M8 10.5V8a4 4 0 0 1 8 0v2.5"/>',
    upload: '<path d="M12 16V5"/><path d="m7.5 9 4.5-4.5L16.5 9"/><path d="M5 19.500h14"/>',
    download: '<path d="M12 4v11"/><path d="m7.5 11 4.5 4.5 4.5-4.5"/><path d="M5 19.500h14"/>',
    copy: '<rect x="8.5" y="8.5" width="11" height="11" rx="2.5"/><path d="M5.500 15.500h-.5a1.500 1.500 0 0 1-1.500-1.500V6A2.500 2.500 0 0 1 6 3.500h8A1.500 1.500 0 0 1 15.500 5v.5"/>',
    edit: '<path d="M4 20h4l10.500-10.500a2.100 2.100 0 0 0-4-4L4 16z"/><path d="m13.500 6.500 4 4"/>',
    refresh:
      '<path d="M20 11a8 8 0 0 0-14.300-4L4 9"/><path d="M4 4.500V9h4.500"/><path d="M4 13a8 8 0 0 0 14.300 4L20 15"/><path d="M20 19.500V15h-4.500"/>',
    ban: '<circle cx="12" cy="12" r="8.500"/><path d="m6 6 12 12"/>',
    trash:
      '<path d="M4.500 7h15"/><path d="M9.500 7V5a1.500 1.500 0 0 1 1.500-1.500h2A1.500 1.500 0 0 1 14.500 5v2"/><path d="M6.500 7l.8 11.200A2 2 0 0 0 9.300 20h5.400a2 2 0 0 0 2-1.800L17.500 7"/>',
    close: '<path d="m6 6 12 12"/><path d="M18 6 6 18"/>',
    chevron: '<path d="m9 6 6 6-6 6"/>',
    logout:
      '<path d="M14 4.500h3.500A2 2 0 0 1 19.500 6.500v11a2 2 0 0 1-2 2H14"/><path d="M10.500 8 6.500 12l4 4"/><path d="M6.500 12H15"/>',
    clock: '<circle cx="12" cy="12" r="8.500"/><path d="M12 7.500V12l3 2"/>',
    drive:
      '<rect x="3.500" y="5" width="17" height="6" rx="2"/><rect x="3.500" y="13" width="17" height="6" rx="2"/><path d="M7 8h.01"/><path d="M7 16h.01"/>',
    check: '<path d="m5 12.500 4.500 4.500L19 7.500"/>',
    alert: '<path d="M12 4 3 19.500h18z"/><path d="M12 10v4.500"/><path d="M12 17.200v.1"/>',
    history: '<path d="M4 12a8 8 0 1 0 2.600-5.900L4 8.500"/><path d="M4 4.500v4h4"/><path d="M12 8v4.500l3 1.500"/>',
  } as const;

  export type IconName = keyof typeof paths;
</script>

<script lang="ts">
  let { name, size = 18 }: { name: IconName; size?: number } = $props();
</script>

<svg
  class="icon"
  viewBox="0 0 24 24"
  width={size}
  height={size}
  fill="none"
  stroke="currentColor"
  stroke-width="1.75"
  stroke-linecap="round"
  stroke-linejoin="round"
  aria-hidden="true"
>
  {@html paths[name]}
</svg>

<style>
  .icon {
    flex: none;
    vertical-align: middle;
  }
</style>
