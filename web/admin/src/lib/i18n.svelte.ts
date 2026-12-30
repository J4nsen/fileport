// Minimal dictionary-based translations (German / English).

const de = {
  "nav.files": "Dateien",
  "nav.shares": "Freigaben",
  "nav.audit": "Protokoll",
  "app.logout": "Abmelden",
  "app.loading": "Lädt …",
  "app.error": "Etwas ist schiefgelaufen.",
  "app.network": "Server nicht erreichbar.",
  "app.retry": "Erneut versuchen",
  "app.cancel": "Abbrechen",
  "app.save": "Speichern",
  "app.close": "Schließen",
  "app.copy": "Kopieren",
  "app.copied": "Kopiert",
  "app.search": "Filtern …",
  "app.none": "–",
  "app.unlimited": "unbegrenzt",

  "login.title": "Anmeldung erforderlich",
  "login.text": "Melde dich an, um Freigaben zu verwalten.",
  "login.button": "Anmelden",
  "login.sso": "Über Identity Provider anmelden",
  "login.or": "oder",
  "login.username": "Benutzername",
  "login.password": "Passwort",
  "login.wrong": "Benutzername oder Passwort ist falsch.",
  "login.blocked": "Zu viele fehlgeschlagene Anmeldungen. Bitte später erneut versuchen.",

  "files.mounts": "Speicherorte",
  "files.noMounts": "Es sind keine Speicherorte konfiguriert.",
  "files.empty": "Dieser Ordner ist leer.",
  "files.noMatch": "Keine Einträge passen zum Filter.",
  "files.name": "Name",
  "files.size": "Größe",
  "files.modified": "Geändert",
  "files.share": "Teilen",
  "files.shareFolder": "Diesen Ordner teilen",
  "files.readonly": "nur lesen",
  "files.writable": "Uploads möglich",
  "files.notFound": "Dieser Ordner existiert nicht (mehr).",

  "share.new": "Neue Freigabe",
  "share.edit": "Freigabe bearbeiten",
  "share.kind": "Art",
  "share.kind.download": "Download",
  "share.kind.download.hint": "Empfänger können herunterladen.",
  "share.kind.drop": "Upload",
  "share.kind.drop.hint": "Empfänger können Dateien ablegen, aber nichts sehen.",
  "share.target": "Ziel",
  "share.label": "Bezeichnung",
  "share.label.hint": "Wird Empfängern als Titel angezeigt (optional).",
  "share.password": "Passwort",
  "share.password.none": "Kein Passwort",
  "share.password.set": "Passwort festlegen",
  "share.password.keep": "Bestehendes Passwort beibehalten",
  "share.password.change": "Neues Passwort festlegen",
  "share.password.remove": "Passwortschutz entfernen",
  "share.password.hint": "Mindestens 8 Zeichen. Teile es über einen anderen Kanal als den Link.",
  "share.password.generate": "Erzeugen",
  "share.expiry": "Gültigkeit",
  "share.expiry.never": "Unbegrenzt",
  "share.expiry.1d": "1 Tag",
  "share.expiry.7d": "7 Tage",
  "share.expiry.30d": "30 Tage",
  "share.expiry.custom": "Datum wählen",
  "share.expiry.keep": "Unverändert",
  "share.maxDownloads": "Maximale Downloads",
  "share.maxDownloads.hint": "Jede Datei und jedes ZIP zählt als ein Download. Leer = unbegrenzt.",
  "share.dropMaxFile": "Maximale Dateigröße",
  "share.dropMaxTotal": "Gesamtgröße aller Uploads",
  "share.dropMaxFiles": "Maximale Anzahl Dateien",
  "share.limit.hint": "Leer = unbegrenzt.",
  "share.create": "Freigabe erstellen",
  "share.created": "Freigabe erstellt",
  "share.linkLater": "Den Link kannst du jederzeit unter „Freigaben“ wieder abrufen.",
  "share.passwordOnce":
    "Das Passwort wird nur jetzt angezeigt. Es wird nicht gespeichert; den Link kannst du später unter „Freigaben“ wieder abrufen.",
  "share.passwordNotShown": "Diese Freigabe ist passwortgeschützt. Das Passwort ist nicht gespeichert und wird hier nicht angezeigt.",
  "share.link": "Link",
  "share.webdav": "Auch per WebDAV bereitstellen",
  "share.webdav.hint":
    "Für rclone oder als Netzlaufwerk, nur lesend. Die Adresse steht dann auf der Freigabe-Seite. Alles, was ein Empfänger innerhalb von zwölf Stunden so abruft, zählt als ein Download.",
  "shares.via": "Auch auf diesem Weg erreichbar",
  "share.rotated": "Neuer Link erzeugt",
  "share.rotatedText": "Der bisherige Link funktioniert ab sofort nicht mehr.",

  "shares.empty": "Noch keine Freigaben. Wähle unter „Dateien“ etwas zum Teilen aus.",
  "shares.noMatch": "Keine Freigaben passen zum Filter.",
  "shares.all": "Alle",
  "shares.target": "Freigabe",
  "shares.status": "Status",
  "shares.usage": "Nutzung",
  "shares.expires": "Gültig bis",
  "shares.created": "Erstellt",
  "shares.protected": "Passwortgeschützt",
  "shares.downloads": "Downloads",
  "shares.uploads": "Uploads",
  "shares.link": "Link anzeigen",
  "shares.link.unavailable": "Link nicht gespeichert – erzeuge einen neuen Link",
  "shares.edit": "Bearbeiten",
  "shares.rotate": "Neuen Link erzeugen",
  "shares.rotate.confirm":
    "Einen neuen Link erzeugen? Der bisherige Link funktioniert danach nicht mehr.",
  "shares.revoke": "Zurückziehen",
  "shares.revoke.confirm": "Diese Freigabe zurückziehen? Der Link funktioniert danach nicht mehr.",
  "shares.delete": "Löschen",
  "shares.delete.confirm": "Diese Freigabe endgültig löschen?",
  "shares.history": "Verlauf",
  "shares.saved": "Gespeichert",

  "status.active": "Aktiv",
  "status.expired": "Abgelaufen",
  "status.exhausted": "Aufgebraucht",
  "status.revoked": "Zurückgezogen",

  "audit.time": "Zeit",
  "audit.actor": "Wer",
  "audit.action": "Ereignis",
  "audit.ip": "IP-Adresse",
  "audit.detail": "Details",
  "audit.empty": "Noch keine Einträge.",
  "audit.more": "Ältere laden",
  "audit.visitor": "Besucher",

  "action.share.created": "Freigabe erstellt",
  "action.share.updated": "Freigabe geändert",
  "action.share.revoked": "Freigabe zurückgezogen",
  "action.share.deleted": "Freigabe gelöscht",
  "action.share.link_renewed": "Link erneuert",
  "action.share.link_viewed": "Link abgerufen",
  "action.share.download": "Download",
  "action.share.upload": "Upload",
  "action.share.unlocked": "Passwort eingegeben",
  "action.share.unlock_failed": "Falsches Passwort",
  "action.admin.login": "Anmeldung",
  "action.admin.logout": "Abmeldung",
  "action.admin.login_failed": "Anmeldung fehlgeschlagen",

  "unit.mb": "MB",
  "unit.gb": "GB",
} as const;

type Key = keyof typeof de;

const en: Record<Key, string> = {
  "nav.files": "Files",
  "nav.shares": "Shares",
  "nav.audit": "Audit log",
  "app.logout": "Sign out",
  "app.loading": "Loading …",
  "app.error": "Something went wrong.",
  "app.network": "Server is not reachable.",
  "app.retry": "Try again",
  "app.cancel": "Cancel",
  "app.save": "Save",
  "app.close": "Close",
  "app.copy": "Copy",
  "app.copied": "Copied",
  "app.search": "Filter …",
  "app.none": "–",
  "app.unlimited": "unlimited",

  "login.title": "Sign-in required",
  "login.text": "Sign in to manage shares.",
  "login.button": "Sign in",
  "login.sso": "Sign in through identity provider",
  "login.or": "or",
  "login.username": "User name",
  "login.password": "Password",
  "login.wrong": "Wrong user name or password.",
  "login.blocked": "Too many failed sign-ins. Please try again later.",

  "files.mounts": "Locations",
  "files.noMounts": "No storage locations are configured.",
  "files.empty": "This folder is empty.",
  "files.noMatch": "No entries match the filter.",
  "files.name": "Name",
  "files.size": "Size",
  "files.modified": "Modified",
  "files.share": "Share",
  "files.shareFolder": "Share this folder",
  "files.readonly": "read-only",
  "files.writable": "uploads possible",
  "files.notFound": "This folder does not exist (any more).",

  "share.new": "New share",
  "share.edit": "Edit share",
  "share.kind": "Type",
  "share.kind.download": "Download",
  "share.kind.download.hint": "Recipients can download.",
  "share.kind.drop": "Upload",
  "share.kind.drop.hint": "Recipients can add files but see nothing.",
  "share.target": "Target",
  "share.label": "Label",
  "share.label.hint": "Shown to recipients as the title (optional).",
  "share.password": "Password",
  "share.password.none": "No password",
  "share.password.set": "Set a password",
  "share.password.keep": "Keep the current password",
  "share.password.change": "Set a new password",
  "share.password.remove": "Remove password protection",
  "share.password.hint": "At least 8 characters. Send it through a different channel than the link.",
  "share.password.generate": "Generate",
  "share.expiry": "Validity",
  "share.expiry.never": "Unlimited",
  "share.expiry.1d": "1 day",
  "share.expiry.7d": "7 days",
  "share.expiry.30d": "30 days",
  "share.expiry.custom": "Pick a date",
  "share.expiry.keep": "Unchanged",
  "share.maxDownloads": "Maximum downloads",
  "share.maxDownloads.hint": "Every file and every ZIP counts as one download. Empty = unlimited.",
  "share.dropMaxFile": "Maximum file size",
  "share.dropMaxTotal": "Total size of all uploads",
  "share.dropMaxFiles": "Maximum number of files",
  "share.limit.hint": "Empty = unlimited.",
  "share.create": "Create share",
  "share.created": "Share created",
  "share.linkLater": "You can retrieve the link again at any time under “Shares”.",
  "share.passwordOnce":
    "The password is shown only now. It is not stored; the link can be retrieved again later under “Shares”.",
  "share.passwordNotShown": "This share is password protected. The password is not stored and is not shown here.",
  "share.link": "Link",
  "share.webdav": "Also offer through WebDAV",
  "share.webdav.hint":
    "For rclone or as a network drive, read-only. The share page then shows the address. Everything a recipient fetches this way within twelve hours counts as one download.",
  "shares.via": "Also reachable this way",
  "share.rotated": "New link created",
  "share.rotatedText": "The previous link no longer works.",

  "shares.empty": "No shares yet. Pick something to share under “Files”.",
  "shares.noMatch": "No shares match the filter.",
  "shares.all": "All",
  "shares.target": "Share",
  "shares.status": "Status",
  "shares.usage": "Usage",
  "shares.expires": "Valid until",
  "shares.created": "Created",
  "shares.protected": "Password protected",
  "shares.downloads": "Downloads",
  "shares.uploads": "Uploads",
  "shares.link": "Show link",
  "shares.link.unavailable": "Link not stored – create a new link",
  "shares.edit": "Edit",
  "shares.rotate": "Create a new link",
  "shares.rotate.confirm": "Create a new link? The current link will stop working.",
  "shares.revoke": "Revoke",
  "shares.revoke.confirm": "Revoke this share? The link will stop working.",
  "shares.delete": "Delete",
  "shares.delete.confirm": "Delete this share permanently?",
  "shares.history": "History",
  "shares.saved": "Saved",

  "status.active": "Active",
  "status.expired": "Expired",
  "status.exhausted": "Used up",
  "status.revoked": "Revoked",

  "audit.time": "Time",
  "audit.actor": "Who",
  "audit.action": "Event",
  "audit.ip": "IP address",
  "audit.detail": "Details",
  "audit.empty": "No entries yet.",
  "audit.more": "Load older",
  "audit.visitor": "Visitor",

  "action.share.created": "Share created",
  "action.share.updated": "Share changed",
  "action.share.revoked": "Share revoked",
  "action.share.deleted": "Share deleted",
  "action.share.link_renewed": "Link renewed",
  "action.share.link_viewed": "Link retrieved",
  "action.share.download": "Download",
  "action.share.upload": "Upload",
  "action.share.unlocked": "Password entered",
  "action.share.unlock_failed": "Wrong password",
  "action.admin.login": "Sign-in",
  "action.admin.logout": "Sign-out",
  "action.admin.login_failed": "Sign-in failed",

  "unit.mb": "MB",
  "unit.gb": "GB",
};

export type Lang = "de" | "en";
const dictionaries: Record<Lang, Record<Key, string>> = { de, en };

function initial(): Lang {
  const stored = localStorage.getItem("fileport.lang");
  if (stored === "de" || stored === "en") return stored;
  return navigator.language.toLowerCase().startsWith("de") ? "de" : "en";
}

export const i18n = $state({ lang: initial() });

export function setLang(lang: Lang) {
  i18n.lang = lang;
  localStorage.setItem("fileport.lang", lang);
  document.documentElement.lang = lang;
}
document.documentElement.lang = i18n.lang;

/** Translates a key; unknown keys (e.g. new audit actions) are returned as is. */
export function t(key: Key | (string & {})): string {
  return dictionaries[i18n.lang][key as Key] ?? key;
}

export function formatSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  const units = ["KB", "MB", "GB", "TB", "PB"];
  let value = bytes / 1024;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit++;
  }
  const text = new Intl.NumberFormat(i18n.lang, {
    maximumFractionDigits: value >= 100 ? 0 : 1,
  }).format(value);
  return `${text} ${units[unit]}`;
}

export function formatTime(ts: number | null): string {
  if (ts == null) return t("app.none");
  return new Intl.DateTimeFormat(i18n.lang, { dateStyle: "medium", timeStyle: "short" }).format(
    new Date(ts * 1000),
  );
}
