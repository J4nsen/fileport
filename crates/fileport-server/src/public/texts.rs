//! Texts of the public share pages in German and English.

use axum::http::HeaderMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    De,
    En,
}

impl Lang {
    /// Picks the language from `Accept-Language`: German if it is listed
    /// before English (or English is absent), English otherwise.
    pub fn from_headers(headers: &HeaderMap) -> Lang {
        let value = headers
            .get("accept-language")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        for tag in value.split(',') {
            let tag = tag.trim().to_ascii_lowercase();
            if tag.starts_with("de") {
                return Lang::De;
            }
            if tag.starts_with("en") {
                return Lang::En;
            }
        }
        Lang::En
    }

    pub fn texts(self) -> &'static Texts {
        match self {
            Lang::De => &DE,
            Lang::En => &EN,
        }
    }
}

pub struct Texts {
    pub lang: &'static str,
    pub decimal_point: char,
    pub shared_folder: &'static str,
    pub shared_file: &'static str,
    pub download: &'static str,
    pub download_all: &'static str,
    pub name: &'static str,
    pub size: &'static str,
    pub modified: &'static str,
    pub empty_folder: &'static str,
    pub items_one: &'static str,
    pub items_many: &'static str,
    pub listing_truncated: &'static str,
    pub archive_unavailable: &'static str,
    pub expires: &'static str,
    pub downloads_left: &'static str,
    pub protected_title: &'static str,
    pub protected_hint: &'static str,
    pub password: &'static str,
    pub unlock: &'static str,
    pub wrong_password: &'static str,
    pub drop_title: &'static str,
    pub drop_hint: &'static str,
    pub drop_zone: &'static str,
    pub drop_browse: &'static str,
    pub drop_submit: &'static str,
    pub drop_max_file: &'static str,
    pub drop_remaining_files: &'static str,
    pub drop_remaining_space: &'static str,
    pub drop_done_one: &'static str,
    pub drop_done_many: &'static str,
    pub upload_ok: &'static str,
    pub upload_failed: &'static str,
    pub upload_too_large: &'static str,
    pub upload_quota: &'static str,
    pub upload_bad_name: &'static str,
    pub upload_busy: &'static str,
    pub err_not_found_title: &'static str,
    pub err_not_found: &'static str,
    pub err_rate_title: &'static str,
    pub err_rate: &'static str,
    pub err_busy_title: &'static str,
    pub err_busy: &'static str,
    pub err_too_large_title: &'static str,
    pub err_too_large: &'static str,
    pub webdav_title: &'static str,
    pub webdav_intro: &'static str,
    pub webdav_address: &'static str,
    pub webdav_rclone: &'static str,
    /// Example target folder in the rclone command.
    pub webdav_target: &'static str,
    pub webdav_password: &'static str,
    pub copy: &'static str,
    pub copied: &'static str,
    pub err_archive_title: &'static str,
    /// `{limit}` is replaced with the size limit for one archive.
    pub err_archive_size: &'static str,
    /// `{limit}` is replaced with the maximum number of entries.
    pub err_archive_entries: &'static str,
    pub err_bad_request_title: &'static str,
    pub err_bad_request: &'static str,
    pub err_internal_title: &'static str,
    pub err_internal: &'static str,
    pub back: &'static str,
    pub footer: &'static str,
}

static DE: Texts = Texts {
    lang: "de",
    decimal_point: ',',
    shared_folder: "Geteilter Ordner",
    shared_file: "Geteilte Datei",
    download: "Herunterladen",
    download_all: "Als ZIP herunterladen",
    name: "Name",
    size: "Größe",
    modified: "Geändert",
    empty_folder: "Dieser Ordner ist leer.",
    items_one: "Element",
    items_many: "Elemente",
    listing_truncated: "Es werden nicht alle Einträge angezeigt. Das ZIP-Archiv enthält alle.",
    archive_unavailable: "Dieser Ordner ist für den Download als Archiv zu groß.",
    expires: "Gültig bis",
    downloads_left: "Verbleibende Downloads",
    protected_title: "Geschützte Freigabe",
    protected_hint: "Diese Freigabe ist mit einem Passwort geschützt.",
    password: "Passwort",
    unlock: "Öffnen",
    wrong_password: "Das Passwort ist nicht korrekt.",
    drop_title: "Dateien hochladen",
    drop_hint: "Hochgeladene Dateien sind nur für den Empfänger sichtbar.",
    drop_zone: "Dateien hierher ziehen",
    drop_browse: "oder auswählen",
    drop_submit: "Hochladen",
    drop_max_file: "Maximale Dateigröße",
    drop_remaining_files: "Noch mögliche Dateien",
    drop_remaining_space: "Verbleibender Platz",
    drop_done_one: "Datei wurde hochgeladen.",
    drop_done_many: "Dateien wurden hochgeladen.",
    upload_ok: "Hochgeladen",
    upload_failed: "Fehlgeschlagen",
    upload_too_large: "Datei ist zu groß",
    upload_quota: "Limit der Freigabe erreicht",
    upload_bad_name: "Dateiname nicht erlaubt",
    upload_busy: "Zu viele gleichzeitige Uploads",
    err_not_found_title: "Link nicht verfügbar",
    err_not_found: "Dieser Link ist ungültig, abgelaufen oder wurde zurückgezogen.",
    err_rate_title: "Zu viele Anfragen",
    err_rate: "Bitte warte einen Moment und versuche es dann erneut.",
    err_busy_title: "Gerade ausgelastet",
    err_busy: "Es laufen bereits zu viele Übertragungen. Bitte versuche es gleich noch einmal.",
    err_too_large_title: "Zu groß",
    err_too_large: "Die Datei überschreitet die erlaubte Größe oder das Limit dieser Freigabe.",
    webdav_title: "Mit rclone abgleichen oder als Netzlaufwerk einbinden",
    webdav_intro: "Diese Freigabe ist auch per WebDAV erreichbar, nur lesend. Damit lässt sie sich Datei für Datei abgleichen, statt alles in einem Stück herunterzuladen.",
    webdav_address: "WebDAV-Adresse",
    webdav_rclone: "Mit rclone in einen lokalen Ordner spiegeln; ein erneuter Aufruf holt nur, was neu oder geändert ist:",
    webdav_target: "./ziel",
    webdav_password: "Anmeldung: Benutzername beliebig, Passwort wie für diese Seite. Für rclone zusätzlich: --webdav-user x --webdav-pass \"$(rclone obscure 'PASSWORT')\"",
    copy: "Kopieren",
    copied: "Kopiert",
    err_archive_title: "Ordner zu groß",
    err_archive_size: "Dieser Ordner ist größer als {limit}. Mehr lässt sich hier nicht als ein ZIP-Archiv herunterladen. Bitte lade Unterordner oder Dateien einzeln herunter.",
    err_archive_entries: "Dieser Ordner enthält mehr als {limit} Einträge oder ist zu tief verschachtelt, um ihn als ein ZIP-Archiv herunterzuladen. Bitte lade Unterordner oder Dateien einzeln herunter.",
    err_bad_request_title: "Ungültige Anfrage",
    err_bad_request: "Die Anfrage konnte nicht verarbeitet werden.",
    err_internal_title: "Fehler",
    err_internal: "Es ist ein Fehler aufgetreten. Bitte versuche es später erneut.",
    back: "Zurück",
    footer: "Sicher geteilt mit fileport",
};

static EN: Texts = Texts {
    lang: "en",
    decimal_point: '.',
    shared_folder: "Shared folder",
    shared_file: "Shared file",
    download: "Download",
    download_all: "Download as ZIP",
    name: "Name",
    size: "Size",
    modified: "Modified",
    empty_folder: "This folder is empty.",
    items_one: "item",
    items_many: "items",
    listing_truncated: "Not all entries are shown. The ZIP archive contains everything.",
    archive_unavailable: "This folder is too large to download as an archive.",
    expires: "Valid until",
    downloads_left: "Downloads left",
    protected_title: "Protected share",
    protected_hint: "This share is protected by a password.",
    password: "Password",
    unlock: "Open",
    wrong_password: "The password is not correct.",
    drop_title: "Upload files",
    drop_hint: "Uploaded files are only visible to the recipient.",
    drop_zone: "Drag files here",
    drop_browse: "or choose files",
    drop_submit: "Upload",
    drop_max_file: "Maximum file size",
    drop_remaining_files: "Files remaining",
    drop_remaining_space: "Space remaining",
    drop_done_one: "file was uploaded.",
    drop_done_many: "files were uploaded.",
    upload_ok: "Uploaded",
    upload_failed: "Failed",
    upload_too_large: "File is too large",
    upload_quota: "Share limit reached",
    upload_bad_name: "File name not allowed",
    upload_busy: "Too many simultaneous uploads",
    err_not_found_title: "Link not available",
    err_not_found: "This link is invalid, has expired or was revoked.",
    err_rate_title: "Too many requests",
    err_rate: "Please wait a moment and try again.",
    err_busy_title: "Busy right now",
    err_busy: "Too many transfers are in progress. Please try again shortly.",
    err_too_large_title: "Too large",
    err_too_large: "The file exceeds the allowed size or the limit of this share.",
    webdav_title: "Sync with rclone or mount as a network drive",
    webdav_intro: "This share is also available through WebDAV, read-only. That allows fetching it file by file instead of downloading everything in one piece.",
    webdav_address: "WebDAV address",
    webdav_rclone: "Mirror it into a local folder with rclone; running it again only fetches what is new or changed:",
    webdav_target: "./target",
    webdav_password: "Sign in with any user name and the password of this page. For rclone add: --webdav-user x --webdav-pass \"$(rclone obscure 'PASSWORD')\"",
    copy: "Copy",
    copied: "Copied",
    err_archive_title: "Folder too large",
    err_archive_size: "This folder is larger than {limit}, the most that can be downloaded here as one ZIP archive. Please download sub-folders or files individually.",
    err_archive_entries: "This folder has more than {limit} entries or is nested too deeply to be downloaded as one ZIP archive. Please download sub-folders or files individually.",
    err_bad_request_title: "Bad request",
    err_bad_request: "The request could not be processed.",
    err_internal_title: "Error",
    err_internal: "Something went wrong. Please try again later.",
    back: "Back",
    footer: "Shared securely with fileport",
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn language_negotiation() {
        let lang = |v: &str| {
            let mut h = HeaderMap::new();
            h.insert("accept-language", v.parse().unwrap());
            Lang::from_headers(&h)
        };
        assert_eq!(lang("de-DE,de;q=0.9,en;q=0.8"), Lang::De);
        assert_eq!(lang("en-US,en;q=0.9,de;q=0.8"), Lang::En);
        assert_eq!(lang("fr-FR, de;q=0.5"), Lang::De);
        assert_eq!(lang("fr"), Lang::En);
        assert_eq!(Lang::from_headers(&HeaderMap::new()), Lang::En);
    }
}
