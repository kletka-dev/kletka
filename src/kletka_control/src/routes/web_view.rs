use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use kletka_types::time::Timestamp;
use kletka_types::{MAX_PUBLICATIONS_PER_VM, NamespaceRole, QuotaInfo, UsageInfo};

use crate::auth::UserContext;
use crate::error::{ApiError, ApiResult};
use crate::routes::vms::{VmRow, vm_role, vm_wire};
use crate::routes::web::{ErrorPage, is_hx, render};

/// Names the form control an error belongs to, so the modal can focus it.
pub(crate) const FIELD_HEADER: &str = "x-field";

pub(crate) struct FormError {
    pub field: Option<&'static str>,
    pub error: ApiError,
}

impl FormError {
    pub fn field(field: &'static str, message: impl Into<String>) -> Self {
        Self {
            field: Some(field),
            error: ApiError::bad_request(message),
        }
    }
}

impl From<ApiError> for FormError {
    fn from(error: ApiError) -> Self {
        Self { field: None, error }
    }
}

/// API messages are written for a terminal: lower case, "vm" for "VM".
pub(crate) fn sentence(message: &str) -> String {
    let mut out = String::with_capacity(message.len());
    for (index, part) in message.split('\'').enumerate() {
        if index > 0 {
            out.push('\'');
        }
        if index % 2 == 1 {
            out.push_str(part);
            continue;
        }
        let words: Vec<&str> = part
            .split(' ')
            .map(|word| if word == "vm" { "VM" } else { word })
            .collect();
        out.push_str(&words.join(" "));
    }
    match out.chars().next() {
        Some(first) if first.is_ascii_lowercase() => {
            out.replace_range(..1, &first.to_ascii_uppercase().to_string());
        }
        _ => {}
    }
    out
}

fn toast_header(message: &str) -> String {
    let json = serde_json::json!({ "toast": message }).to_string();
    let mut out = String::with_capacity(json.len());
    for unit in json.encode_utf16() {
        match u8::try_from(unit) {
            Ok(byte) if byte.is_ascii() => out.push(byte as char),
            _ => out.push_str(&format!("\\u{unit:04x}")),
        }
    }
    out
}

/// The action worked and the page it came from stays open.
pub(crate) fn done(headers: &HeaderMap, message: &str, to: &str) -> Response {
    if is_hx(headers) {
        ([("HX-Trigger", toast_header(message))], StatusCode::OK).into_response()
    } else {
        Redirect::to(to).into_response()
    }
}

/// The action worked and the browser has to move to `to`.
pub(crate) fn done_at(headers: &HeaderMap, message: &str, to: &str) -> Response {
    if is_hx(headers) {
        (
            [
                ("HX-Trigger", toast_header(message)),
                ("HX-Redirect", to.to_string()),
            ],
            StatusCode::OK,
        )
            .into_response()
    } else {
        Redirect::to(to).into_response()
    }
}

pub(crate) fn failed(headers: &HeaderMap, err: impl Into<FormError>) -> Response {
    let FormError { field, error } = err.into();
    let message = sentence(&error.message);
    if !is_hx(headers) {
        let page = render(ErrorPage { message });
        return (error.status, page).into_response();
    }
    let mut response = (error.status, message).into_response();
    if let Some(field) = field {
        response
            .headers_mut()
            .insert(FIELD_HEADER, axum::http::HeaderValue::from_static(field));
    }
    response
}

/// Runs an operation to the end even when the browser goes away: several of them
/// clean up a maintenance pod as their last step.
pub(crate) async fn detached<T: Send + 'static>(
    operation: impl Future<Output = ApiResult<T>> + Send + 'static,
) -> ApiResult<T> {
    tokio::spawn(operation)
        .await
        .map_err(|err| ApiError::internal(format!("the operation was interrupted: {err}")))?
}

pub(crate) struct TimeView {
    pub relative: String,
    pub absolute: String,
}

impl TimeView {
    pub fn new(at: Timestamp) -> Self {
        Self {
            relative: ago(crate::db::now() - at.as_second(), at),
            absolute: kletka_types::time::display(at),
        }
    }

    pub fn from_unix(secs: i64) -> Self {
        Self::new(crate::db::timestamp(secs))
    }
}

fn ago(secs: i64, at: Timestamp) -> String {
    match secs {
        ..60 => "just now".to_string(),
        60..3600 => format!("{} min ago", secs / 60),
        3600..86_400 => format!("{} h ago", secs / 3600),
        86_400..172_800 => "yesterday".to_string(),
        172_800..2_592_000 => format!("{} days ago", secs / 86_400),
        _ => kletka_types::time::date(at),
    }
}

pub(crate) fn mib_display(mib: usize) -> String {
    if mib < 1024 {
        return format!("{mib} MiB");
    }
    let gib = format!("{:.1}", mib as f64 / 1024.0);
    format!("{} GiB", gib.trim_end_matches(".0"))
}

pub(crate) fn bytes_display(bytes: u64) -> String {
    match bytes {
        ..1_048_576 => format!("{} KiB", bytes.div_ceil(1024)),
        _ => mib_display((bytes / 1_048_576) as usize),
    }
}

pub(crate) fn duration_display(secs: u64) -> String {
    let unit = |count: u64, name: &str| match count {
        1 => format!("1 {name}"),
        _ => format!("{count} {name}s"),
    };
    match secs {
        0 => "Never".to_string(),
        _ if secs.is_multiple_of(86_400) => unit(secs / 86_400, "day"),
        _ if secs.is_multiple_of(3600) => unit(secs / 3600, "hour"),
        _ if secs.is_multiple_of(60) => unit(secs / 60, "minute"),
        _ => unit(secs, "second"),
    }
}

/// "3 VMs", "1 VM".
pub(crate) fn count(n: &usize, noun: &str) -> String {
    match n {
        1 => format!("1 {noun}"),
        _ => format!("{n} {noun}s"),
    }
}

pub(crate) struct Meter {
    pub label: &'static str,
    pub used: String,
    pub max: String,
    pub percent: usize,
    pub level: &'static str,
}

impl Meter {
    fn new(label: &'static str, used: usize, max: usize, show: fn(usize) -> String) -> Self {
        let percent = match max {
            0 => 100,
            _ => (used * 100 / max).min(100),
        };
        Self {
            label,
            used: show(used),
            max: show(max),
            percent,
            level: match percent {
                100 => "full",
                80.. => "high",
                _ => "ok",
            },
        }
    }
}

pub(crate) fn meters(usage: &UsageInfo, quotas: &QuotaInfo) -> Vec<Meter> {
    let plain = |n: usize| n.to_string();
    vec![
        Meter::new("VMs", usage.vms, quotas.max_vms, plain),
        Meter::new("vCPU", usage.vcpu, quotas.max_vcpu, plain),
        Meter::new("Memory", usage.mem_mib, quotas.max_mem_mib, mib_display),
        Meter::new("Disk", usage.disk_mib, quotas.max_disk_mib, mib_display),
    ]
}

/// One radio of a preset picker. The last one of a group is always "custom".
pub(crate) struct Choice {
    pub value: String,
    pub label: String,
    pub checked: bool,
    pub over_quota: bool,
}

pub(crate) struct SizePicker {
    pub choices: Vec<Choice>,
    /// Prefills the custom input, which is only used when "Custom" is picked.
    pub custom: String,
    pub custom_checked: bool,
}

impl SizePicker {
    /// `limit` is the largest value that still fits the quota, `ceiling` hides presets that
    /// never could.
    pub fn new(
        presets: &[usize],
        selected: usize,
        limit: usize,
        ceiling: usize,
        label: impl Fn(usize) -> String,
    ) -> Self {
        let fits: Vec<usize> = presets.iter().copied().filter(|p| *p <= limit).collect();
        let known = presets.contains(&selected) && selected <= ceiling;
        let selected = match known && selected > limit {
            true => fits.last().copied().unwrap_or(selected),
            false => selected,
        };
        Self {
            choices: presets
                .iter()
                .copied()
                .filter(|preset| *preset <= ceiling)
                .map(|preset| Choice {
                    value: preset.to_string(),
                    label: label(preset),
                    checked: preset == selected,
                    over_quota: preset > limit,
                })
                .collect(),
            custom: if known {
                String::new()
            } else {
                selected.to_string()
            },
            custom_checked: !known,
        }
    }
}

pub(crate) struct IdleOption {
    pub value: String,
    pub label: String,
    pub selected: bool,
}

/// `current` is the VM's own setting; `None` means it follows the server default.
pub(crate) fn idle_options(current: Option<u64>) -> Vec<IdleOption> {
    let default = crate::idle::default_timeout_secs();
    let mut secs = vec![1800, 3600, 4 * 3600, 12 * 3600, 86_400, 7 * 86_400, 0];
    if let Some(current) = current
        && !secs.contains(&current)
    {
        secs.insert(0, current);
    }
    let mut options = vec![IdleOption {
        value: String::new(),
        label: format!(
            "Server default ({})",
            duration_display(default).to_lowercase()
        ),
        selected: current.is_none(),
    }];
    options.extend(secs.into_iter().map(|secs| IdleOption {
        value: secs.to_string(),
        label: duration_display(secs),
        selected: current == Some(secs),
    }));
    options
}

pub(crate) struct VmView {
    pub id: String,
    pub name: String,
    pub namespace: String,
    pub image: String,
    pub vcpu: usize,
    pub memory: String,
    pub disk: String,
    pub nat: bool,
    pub status: &'static str,
    pub pod: String,
    pub created: TimeView,
    pub last_active: Option<TimeView>,
    pub idle: String,
    pub initial: String,
    pub hue: u16,
    can_destroy: bool,
}

fn avatar_hue(name: &str) -> u16 {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};
    const HUES: [u16; 8] = [150, 210, 260, 25, 330, 185, 90, 45];
    let mut hasher = DefaultHasher::new();
    name.hash(&mut hasher);
    HUES[(hasher.finish() % HUES.len() as u64) as usize]
}

impl VmView {
    pub fn new(row: &VmRow, user: &UserContext, role: Option<NamespaceRole>) -> ApiResult<Self> {
        let vm = vm_wire(row)?;
        let mut idle = duration_display(vm.idle_timeout_secs);
        if vm.idle_timeout_default {
            idle.push_str(" (server default)");
        }
        Ok(Self {
            id: vm.id.to_string(),
            initial: vm
                .name
                .chars()
                .next()
                .map(|c| c.to_uppercase().to_string())
                .unwrap_or_else(|| "?".into()),
            hue: avatar_hue(&vm.name),
            name: vm.name,
            namespace: row.namespace_name.clone(),
            image: vm.image,
            vcpu: vm.vcpu,
            memory: mib_display(vm.memory_mib),
            disk: match vm.disk_mib {
                0 => "Image default".into(),
                mib => mib_display(mib),
            },
            nat: vm.nat,
            status: vm.status.as_str(),
            pod: vm.assigned_node.unwrap_or_default(),
            created: TimeView::from_unix(row.created_at),
            last_active: vm.last_active_at.map(TimeView::new),
            idle,
            can_destroy: row.created_by_user(&user.user_id) || role >= Some(NamespaceRole::Admin),
        })
    }

    pub async fn load(db: &sqlx::AnyPool, user: &UserContext, row: &VmRow) -> ApiResult<Self> {
        let role = vm_role(db, user, row).await?;
        Self::new(row, user, role)
    }

    pub fn running(&self) -> bool {
        self.status == "running"
    }

    pub fn can_stop(&self) -> bool {
        matches!(self.status, "running" | "pending")
    }

    pub fn can_start(&self) -> bool {
        matches!(self.status, "stopped" | "failed")
    }

    /// Set while the platform is working on the VM and it takes no other operation.
    pub fn busy(&self) -> Option<&'static str> {
        match self.status {
            "rebasing" => Some("Wait for the rebase to finish"),
            "cloning" => Some("Wait for the copy to finish"),
            _ => None,
        }
    }

    // Each of these mirrors a check in the API and says what to do about it.

    pub fn needs_stop(&self) -> Option<&'static str> {
        match self.status {
            "running" | "pending" => Some("Stop the VM first"),
            _ => self.busy(),
        }
    }

    pub fn needs_running(&self) -> Option<&'static str> {
        match self.status {
            "running" => None,
            "pending" => Some("The VM is still starting"),
            "stopped" | "failed" => Some("Start the VM first"),
            _ => self.busy(),
        }
    }

    pub fn terminal_block(&self) -> Option<&'static str> {
        match self.status {
            "pending" => None,
            _ => self.needs_running(),
        }
    }

    pub fn clone_block(&self) -> Option<&'static str> {
        match self.status {
            "failed" => Some("A failed VM can't be cloned"),
            _ => self.needs_stop(),
        }
    }

    pub fn destroy_block(&self) -> Option<&'static str> {
        if !self.can_destroy {
            return Some("Only its creator or a namespace admin can");
        }
        match self.status {
            "rebasing" => self.busy(),
            _ => None,
        }
    }

    pub fn wireguard_block(&self) -> Option<&'static str> {
        if !self.nat {
            return Some("Needs NAT, which this VM was created without");
        }
        match self.status {
            "pending" => Some("The VM is still starting"),
            _ => self.busy(),
        }
    }

    pub fn secrets_block(&self) -> Option<&'static str> {
        match self.status {
            "cloning" => self.busy(),
            _ => None,
        }
    }

    pub fn can_restart(&self) -> bool {
        self.can_stop()
    }

    pub fn publish_block(&self, published: usize) -> Option<&'static str> {
        if !self.nat {
            return Some("Needs NAT, which this VM was created without");
        }
        (published >= MAX_PUBLICATIONS_PER_VM).then_some("Unpublish a port first")
    }
}

pub(crate) struct ActivityRow {
    pub time: TimeView,
    pub label: String,
    pub action: String,
    pub vm: String,
    pub denied: bool,
    pub from: String,
    pub details: String,
}

fn action_label(action: &str) -> &str {
    match action {
        "vm.create" => "VM created",
        "vm.start" => "VM started",
        "vm.stop" => "VM stopped",
        "vm.destroy" => "VM destroyed",
        "vm.clone" => "VM cloned",
        "vm.resize" => "VM resized",
        "vm.rebase" => "VM rebased",
        "vm.configure" => "Idle stop changed",
        "vm.wireguard" => "WireGuard changed",
        "vm.publish" => "Port published",
        "vm.unpublish" => "Port unpublished",
        "vm.secrets" => "Attached secrets changed",
        "secret.create" => "Secret created",
        "secret.update" => "Secret changed",
        "secret.delete" => "Secret deleted",
        "secret.reveal" => "Secret values shown",
        "secret.detached" => "Secret detached by another user",
        "snapshot.create" => "Snapshot created",
        "snapshot.delete" => "Snapshot deleted",
        "snapshot.rollback" => "Rolled back to snapshot",
        "session.exec" => "Command run",
        "session.console" => "Terminal opened",
        "session.proxy" => "Port forwarded",
        "file.push" => "File uploaded",
        "file.pull" => "File downloaded",
        "namespace.create" => "Namespace created",
        "namespace.rename" => "Namespace renamed",
        "namespace.quota" => "Quota changed",
        "namespace.member.add" => "Member added",
        "namespace.member.role" => "Role changed",
        "namespace.member.remove" => "Member removed",
        "account.signup" => "Account created",
        "account.login" => "Signed in",
        "account.quota" => "Account quota changed",
        other => other,
    }
}

/// "attached npm, tools; detached prod" for a change of a VM's secrets.
fn secrets_change(event: &kletka_types::AuditEvent) -> Option<String> {
    if event.action != "vm.secrets" {
        return None;
    }
    let detail = &event.detail;
    let parts: Vec<String> = ["attached", "detached"]
        .into_iter()
        .filter_map(|key| {
            let names = detail.get(key)?.as_array()?.iter();
            let names: Vec<&str> = names.filter_map(|name| name.as_str()).collect();
            (!names.is_empty()).then(|| format!("{key} {}", names.join(", ")))
        })
        .collect();
    Some(match parts.is_empty() {
        true => "order changed".to_string(),
        false => parts.join("; "),
    })
}

impl From<&kletka_types::AuditEvent> for ActivityRow {
    fn from(event: &kletka_types::AuditEvent) -> Self {
        Self {
            time: TimeView::new(event.created_at),
            label: action_label(&event.action).to_string(),
            action: event.action.clone(),
            vm: event.vm_name.clone().unwrap_or_default(),
            denied: event.outcome != "ok",
            from: event.origin().to_string(),
            details: secrets_change(event).unwrap_or_else(|| event.detail_summary()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn api_messages_read_as_sentences() {
        assert_eq!(
            sentence("vm 'vm x' is running; stop it"),
            "VM 'vm x' is running; stop it"
        );
        assert_eq!(sentence("wrong password"), "Wrong password");
        assert_eq!(sentence("WireGuard needs NAT"), "WireGuard needs NAT");
        assert_eq!(sentence(""), "");
    }

    #[test]
    fn toasts_fit_in_a_header() {
        let header = toast_header("Added j\u{f6}rg \u{1f980} \"x\"\n");
        assert!(axum::http::HeaderValue::from_str(&header).is_ok());
        let back: serde_json::Value = serde_json::from_str(&header).unwrap();
        assert_eq!(back["toast"], "Added j\u{f6}rg \u{1f980} \"x\"\n");
    }

    #[test]
    fn sizes_and_durations_are_readable() {
        assert_eq!(mib_display(512), "512 MiB");
        assert_eq!(mib_display(2048), "2 GiB");
        assert_eq!(mib_display(1536), "1.5 GiB");
        assert_eq!(mib_display(10240), "10 GiB");
        assert_eq!(duration_display(0), "Never");
        assert_eq!(duration_display(28_800), "8 hours");
        assert_eq!(duration_display(86_400), "1 day");
        assert_eq!(duration_display(90), "90 seconds");
    }

    #[test]
    fn pickers_respect_the_quota_and_keep_custom_values() {
        let checked = |picker: &SizePicker| {
            picker
                .choices
                .iter()
                .find(|choice| choice.checked)
                .map(|choice| choice.value.clone())
        };
        let picker = SizePicker::new(&[1, 2, 4, 8], 2, 1, 4, |n| n.to_string());
        assert_eq!(picker.choices.len(), 3, "8 can never fit");
        assert_eq!(
            checked(&picker).as_deref(),
            Some("1"),
            "falls back to what fits"
        );
        assert!(picker.choices[1].over_quota && !picker.choices[0].over_quota);

        let picker = SizePicker::new(&[1, 2, 4], 3, 8, 8, |n| n.to_string());
        assert_eq!(checked(&picker), None);
        assert_eq!((picker.custom.as_str(), picker.custom_checked), ("3", true));
    }

    #[test]
    fn idle_options_include_an_unusual_current_value() {
        let options = idle_options(Some(4242));
        let selected: Vec<_> = options.iter().filter(|o| o.selected).collect();
        assert_eq!(selected.len(), 1);
        assert_eq!(selected[0].value, "4242");
        assert!(idle_options(None)[0].selected);
    }
}
