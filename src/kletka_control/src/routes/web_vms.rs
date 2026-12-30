use askama::Template;
use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use kletka_types::secrets::{SecretInfo, SetVmSecretsRequest, VmSecret};
use kletka_types::{
    CloneVmRequest, CreateSnapshotRequest, CreateVmRequest, MAX_VCPUS, MAX_VM_DISK_MIB,
    MIN_MEMORY_MIB, Publication, PublishRequest, QuotaInfo, RebaseVmRequest, ResizeVmRequest,
    SnapshotInfo, UsageInfo, WireguardRequest,
};
use serde::Deserialize;

use crate::audit::RequestMeta;
use crate::auth::UserContext;
use crate::error::{ApiError, ApiResult};
use crate::k8s::IMAGE_FLOOR_MIB;
use crate::routes::vms::{self, UpdateVm, VmRow, find_vm, list_owned};
use crate::routes::web::{
    Nav, is_hx, list_images, login, nav_for, redirect_or_hx, render, web_user,
};
use crate::routes::web_view::{
    ActivityRow, FormError, IdleOption, Meter, SizePicker, TimeView, VmView, bytes_display,
    detached, done, done_at, failed, idle_options, meters, mib_display,
};
use crate::routes::{clone, publish, secrets as secrets_api, snapshots};
use crate::secrets;
use crate::state::AppState;

const VCPU_PRESETS: &[usize] = &[1, 2, 4, 8, 16];
const MEMORY_PRESETS: &[usize] = &[512, 1024, 2048, 4096, 8192, 16384];
const DISK_PRESETS: &[usize] = &[0, 10_240, 20_480, 51_200, 102_400];
const RECENT_EVENTS: usize = 6;
const EVENTS_PER_PAGE: usize = 30;

struct ImageOption {
    name: String,
    selected: bool,
}

async fn image_options(state: &AppState, selected: &str) -> Vec<ImageOption> {
    let mut options: Vec<ImageOption> = list_images(state)
        .await
        .into_iter()
        .map(|image| ImageOption {
            selected: image.name == selected,
            name: image.name,
        })
        .collect();
    if !options.iter().any(|option| option.selected) {
        options.insert(
            0,
            ImageOption {
                name: selected.to_string(),
                selected: true,
            },
        );
    }
    options
}

/// A secret the picker offers. Of other users' secrets only the name is known.
struct SecretOption {
    id: String,
    name: String,
    description: String,
    owned: bool,
}

struct SecretPicker {
    options: Vec<SecretOption>,
    /// Ids of what is attached now, in order.
    attached: String,
    /// Others can get into the VM and read what is in it.
    shared: bool,
}

impl SecretPicker {
    async fn load(
        state: &AppState,
        user: &UserContext,
        namespace: &uuid::Uuid,
        attached: &[VmSecret],
    ) -> ApiResult<Self> {
        let own = secrets::list(&state.db, &user.user_id).await?;
        let own = own.into_iter().map(|info: SecretInfo| SecretOption {
            id: info.id.to_string(),
            name: info.name,
            description: info.description,
            owned: true,
        });
        let others = attached.iter().filter(|secret| !secret.owned);
        let others = others.map(|secret| SecretOption {
            id: secret.id.to_string(),
            name: secret.name.clone(),
            description: String::new(),
            owned: false,
        });
        let ids: Vec<String> = attached
            .iter()
            .map(|secret| secret.id.to_string())
            .collect();
        Ok(Self {
            options: own.chain(others).collect(),
            attached: ids.join(","),
            shared: crate::namespaces::members(&state.db, namespace)
                .await?
                .len()
                > 1,
        })
    }
}

fn picked_secrets(raw: Option<&str>) -> Vec<String> {
    raw.unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|id| !id.is_empty())
        .map(str::to_string)
        .collect()
}

/// The picker sends ids, which mean nothing to whoever reads the error.
fn picker_error(mut error: ApiError) -> ApiError {
    if error.status == StatusCode::NOT_FOUND && error.message.starts_with("secret '") {
        error.message =
            "One of the chosen secrets no longer exists. Reload the page and pick again.".into();
    }
    error
}

fn disk_label(mib: usize) -> String {
    match mib {
        0 => "Default".into(),
        mib => mib_display(mib),
    }
}

struct CreateView {
    vcpu: SizePicker,
    memory: SizePicker,
    disk: SizePicker,
    /// Why nothing can be created right now.
    blocked: Option<&'static str>,
}

impl CreateView {
    fn new(usage: &UsageInfo, quotas: &QuotaInfo) -> Self {
        let vcpu = quotas.max_vcpu.saturating_sub(usage.vcpu);
        let memory = quotas.max_mem_mib.saturating_sub(usage.mem_mib);
        let disk = quotas.max_disk_mib.saturating_sub(usage.disk_mib);
        Self {
            vcpu: SizePicker::new(VCPU_PRESETS, 2, vcpu, quotas.max_vcpu, |n| n.to_string()),
            memory: SizePicker::new(
                MEMORY_PRESETS,
                1024,
                memory,
                quotas.max_mem_mib,
                mib_display,
            ),
            disk: SizePicker::new(DISK_PRESETS, 0, disk, quotas.max_disk_mib, disk_label),
            blocked: if usage.vms >= quotas.max_vms {
                Some("VM quota reached. Destroy a VM or ask a platform admin for more.")
            } else if vcpu == 0 {
                Some("vCPU quota used up. Stop a VM or ask a platform admin for more.")
            } else if memory < MIN_MEMORY_MIB {
                Some("Memory quota used up. Stop a VM or ask a platform admin for more.")
            } else {
                None
            },
        }
    }
}

struct StatusCount {
    status: &'static str,
    count: usize,
}

struct VmList {
    vms: Vec<VmView>,
    counts: Vec<StatusCount>,
    meters: Vec<Meter>,
    create: CreateView,
    namespace: String,
}

#[derive(Template)]
#[template(path = "vms.html")]
struct VmsPage {
    nav: Nav,
    list: VmList,
    images: Vec<ImageOption>,
    idle: Vec<IdleOption>,
    secrets: SecretPicker,
}

#[derive(Template)]
#[template(path = "vms_poll.html")]
struct VmsLive {
    list: VmList,
}

async fn load_quota(state: &AppState, namespace: &uuid::Uuid) -> ApiResult<(UsageInfo, QuotaInfo)> {
    Ok((
        crate::quota::usage(&state.db, namespace).await?,
        crate::quota::quotas(&state.db, namespace).await?,
    ))
}

async fn load_list(state: &AppState, user: &UserContext) -> ApiResult<VmList> {
    let vms: Vec<VmView> = list_owned(&state.db, &user.ns.id)
        .await?
        .iter()
        .filter_map(|row| VmView::new(row, user, Some(user.ns.role)).ok())
        .collect();
    let counts = [
        "running", "pending", "rebasing", "cloning", "stopped", "failed",
    ]
    .into_iter()
    .map(|status| StatusCount {
        status,
        count: vms.iter().filter(|vm| vm.status == status).count(),
    })
    .filter(|entry| entry.count > 0)
    .collect();
    let (usage, quotas) = load_quota(state, &user.ns.id).await?;
    Ok(VmList {
        vms,
        counts,
        meters: meters(&usage, &quotas),
        create: CreateView::new(&usage, &quotas),
        namespace: user.ns.name.clone(),
    })
}

pub async fn vms_page(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let Some(user) = web_user(&state, &headers).await else {
        return login(&headers);
    };
    let loaded = async {
        let list = load_list(&state, &user).await?;
        let secrets = SecretPicker::load(&state, &user, &user.ns.id, &[]).await?;
        Ok::<_, ApiError>((list, secrets))
    };
    match loaded.await {
        Ok((list, secrets)) => render(VmsPage {
            nav: nav_for(&state, &user, "vms").await,
            list,
            images: image_options(&state, &state.provisioner.config.default_image).await,
            idle: idle_options(None),
            secrets,
        }),
        Err(err) => failed(&headers, err),
    }
}

pub async fn vms_table(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let Some(user) = web_user(&state, &headers).await else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    match load_list(&state, &user).await {
        Ok(list) => render(VmsLive { list }),
        Err(err) => failed(&headers, err),
    }
}

/// Reads a preset picker: the radio is a number, empty, or "custom" with the number next to it.
fn picked(
    choice: Option<&str>,
    custom: Option<&str>,
    field: &'static str,
    what: &str,
) -> Result<Option<usize>, FormError> {
    let raw = match choice.map(str::trim) {
        None | Some("") => return Ok(None),
        Some("custom") => custom.unwrap_or_default().trim(),
        Some(raw) => raw,
    };
    raw.parse()
        .map(Some)
        .map_err(|_| FormError::field(field, format!("Enter {what} as a whole number.")))
}

fn picked_vcpu(choice: Option<&str>, custom: Option<&str>) -> Result<Option<usize>, FormError> {
    let vcpu = picked(choice, custom, "vcpu_custom", "the vCPU count")?;
    match vcpu {
        Some(n) if !(1..=MAX_VCPUS).contains(&n) => Err(FormError::field(
            "vcpu_custom",
            format!("Pick between 1 and {MAX_VCPUS} vCPUs."),
        )),
        other => Ok(other),
    }
}

fn picked_memory(choice: Option<&str>, custom: Option<&str>) -> Result<Option<usize>, FormError> {
    let memory = picked(choice, custom, "memory_mib_custom", "the memory in MiB")?;
    match memory {
        Some(mib) if mib < MIN_MEMORY_MIB => Err(FormError::field(
            "memory_mib_custom",
            format!("Memory must be at least {MIN_MEMORY_MIB} MiB."),
        )),
        other => Ok(other),
    }
}

fn picked_disk(choice: Option<&str>, custom: Option<&str>) -> Result<Option<usize>, FormError> {
    let disk = picked(choice, custom, "disk_mib_custom", "the disk size in MiB")?;
    match disk {
        Some(mib) if mib != 0 && !(IMAGE_FLOOR_MIB..=MAX_VM_DISK_MIB).contains(&mib) => {
            Err(FormError::field(
                "disk_mib_custom",
                format!("The disk must be between {IMAGE_FLOOR_MIB} and {MAX_VM_DISK_MIB} MiB."),
            ))
        }
        other => Ok(other),
    }
}

fn picked_idle(raw: Option<&str>) -> Result<Option<u64>, FormError> {
    match raw.map(str::trim) {
        None | Some("") => Ok(None),
        Some(raw) => raw
            .parse()
            .map(Some)
            .map_err(|_| FormError::field("idle_timeout", "Pick an idle stop from the list.")),
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct CreateForm {
    pub name: Option<String>,
    pub image: Option<String>,
    pub vcpu: Option<String>,
    pub vcpu_custom: Option<String>,
    pub memory_mib: Option<String>,
    pub memory_mib_custom: Option<String>,
    pub disk_mib: Option<String>,
    pub disk_mib_custom: Option<String>,
    pub ssh_keys: Option<String>,
    pub idle_timeout: Option<String>,
    pub network: Option<String>,
    pub wireguard_config: Option<String>,
    pub secrets: Option<String>,
}

fn create_request(form: CreateForm) -> Result<CreateVmRequest, FormError> {
    let name = form.name.map(|name| name.trim().to_string());
    let name = name.filter(|name| !name.is_empty());
    if let Some(name) = &name {
        kletka_types::validate_vm_name(name).map_err(|err| FormError::field("name", err))?;
    }
    let ssh_keys: Vec<String> = form
        .ssh_keys
        .unwrap_or_default()
        .lines()
        .map(str::trim)
        .filter(|key| !key.is_empty())
        .map(str::to_string)
        .collect();
    for key in &ssh_keys {
        kletka_types::validate_ssh_key(key).map_err(|err| FormError::field("ssh_keys", err))?;
        if key.contains("PRIVATE KEY") {
            return Err(FormError::field(
                "ssh_keys",
                "This is a private key. Paste the contents of the .pub file instead.",
            ));
        }
        // sshd skips lines it can't read, which would only show up as a refused login.
        let has_type = key.split_whitespace().any(|word| {
            ["ssh-", "ecdsa-", "sk-"]
                .iter()
                .any(|prefix| word.starts_with(prefix))
        });
        if !has_type {
            return Err(FormError::field(
                "ssh_keys",
                "Each line must be a public key, like ssh-ed25519 AAAA…",
            ));
        }
    }
    Ok(CreateVmRequest {
        name,
        image: form.image.filter(|image| !image.trim().is_empty()),
        vcpu: picked_vcpu(form.vcpu.as_deref(), form.vcpu_custom.as_deref())?,
        memory_mib: picked_memory(
            form.memory_mib.as_deref(),
            form.memory_mib_custom.as_deref(),
        )?,
        disk_mib: picked_disk(form.disk_mib.as_deref(), form.disk_mib_custom.as_deref())?,
        nat: Some(form.network.as_deref() != Some("none")),
        wireguard_config: form
            .wireguard_config
            .filter(|config| !config.trim().is_empty()),
        idle_timeout_secs: picked_idle(form.idle_timeout.as_deref())?,
        ssh_keys,
        secrets: picked_secrets(form.secrets.as_deref()),
    })
}

pub async fn vms_create(
    State(state): State<AppState>,
    meta: RequestMeta,
    headers: HeaderMap,
    axum::Form(form): axum::Form<CreateForm>,
) -> Response {
    let Some(user) = web_user(&state, &headers).await else {
        return login(&headers);
    };
    let req = match create_request(form) {
        Ok(req) => req,
        Err(err) => return failed(&headers, err),
    };
    match vms::create_vm_and_job(&state, &user, &req, None, &meta).await {
        Ok(vm) => done(&headers, &format!("{} is starting", vm.name), "/vms"),
        Err(mut error) => {
            // Provisioning failures leave the row behind, so a plain retry hits the taken name.
            let kept = match &req.name {
                Some(name) if error.status.is_server_error() => {
                    find_vm(&state.db, &user, name).await.is_ok()
                }
                _ => false,
            };
            if kept {
                error.message.push_str(
                    ". The VM is listed as failed; start it to retry, or destroy it to reuse the \
                     name.",
                );
            }
            let field = if error.message.contains("already exists") {
                Some("name")
            } else if error.message.contains("WireGuard") {
                Some("wireguard_config")
            } else {
                None
            };
            let error = picker_error(error);
            failed(&headers, FormError { field, error })
        }
    }
}

pub(crate) struct ActivityPage {
    pub rows: Vec<ActivityRow>,
    pub older: Option<i64>,
}

#[derive(Debug, Default, Deserialize)]
pub struct Before {
    #[serde(default)]
    pub before: Option<i64>,
}

struct PublicationView {
    name: String,
    port: u16,
    url: String,
    created: TimeView,
}

impl From<Publication> for PublicationView {
    fn from(publication: Publication) -> Self {
        Self {
            name: publication.name,
            port: publication.port,
            url: publication.url,
            created: TimeView::new(publication.created_at),
        }
    }
}

struct ResizeView {
    vcpu: SizePicker,
    memory: SizePicker,
    disk: SizePicker,
}

impl ResizeView {
    fn new(vm: &VmRow, usage: &UsageInfo, quotas: &QuotaInfo) -> Self {
        let spec = vm.spec();
        let disk_room = quotas.max_disk_mib.saturating_sub(usage.disk_mib);
        let mut disks: Vec<usize> = vec![spec.disk_mib];
        disks.extend(DISK_PRESETS.iter().filter(|mib| **mib > spec.disk_mib));
        let current = spec.disk_mib;
        Self {
            vcpu: SizePicker::new(
                VCPU_PRESETS,
                spec.vcpu,
                quotas.max_vcpu.max(spec.vcpu),
                quotas.max_vcpu,
                |n| n.to_string(),
            ),
            memory: SizePicker::new(
                MEMORY_PRESETS,
                spec.memory_mib,
                quotas.max_mem_mib.max(spec.memory_mib),
                quotas.max_mem_mib,
                mib_display,
            ),
            disk: SizePicker::new(
                &disks,
                current,
                disk_room.max(current),
                quotas.max_disk_mib.max(current),
                disk_label,
            ),
        }
    }
}

struct SecretsTab {
    attached: Vec<VmSecret>,
    restart_required: bool,
    /// Older than what new VMs get, which doesn't prove that it can't apply secrets.
    old_image: bool,
    picker: SecretPicker,
}

enum Tab {
    Overview {
        activity: Vec<ActivityRow>,
    },
    Snapshots,
    Networking {
        /// `None` when the server has no publish domain.
        publications: Option<Vec<PublicationView>>,
    },
    Files,
    Secrets(SecretsTab),
    Activity(ActivityPage),
    Settings {
        resize: ResizeView,
        images: Vec<ImageOption>,
        idle: Vec<IdleOption>,
    },
}

impl Tab {
    const ALL: [(&'static str, &'static str); 7] = [
        ("", "Overview"),
        ("snapshots", "Snapshots"),
        ("networking", "Networking"),
        ("files", "Files"),
        ("secrets", "Secrets"),
        ("activity", "Activity"),
        ("settings", "Settings"),
    ];

    fn slug(&self) -> &'static str {
        match self {
            Self::Overview { .. } => "",
            Self::Snapshots => "snapshots",
            Self::Networking { .. } => "networking",
            Self::Files => "files",
            Self::Secrets(_) => "secrets",
            Self::Activity(_) => "activity",
            Self::Settings { .. } => "settings",
        }
    }

    async fn load(
        state: &AppState,
        user: &UserContext,
        row: &VmRow,
        slug: &str,
        before: Option<i64>,
    ) -> ApiResult<Option<Self>> {
        let events = async |before, limit| {
            crate::audit::list(
                &state.db,
                crate::audit::Scope::Namespace(row.namespace_uuid()?),
                Some(&row.id),
                before,
                limit,
            )
            .await
            .map_err(ApiError::from)
        };
        Ok(Some(match slug {
            "" => Self::Overview {
                activity: events(None, RECENT_EVENTS)
                    .await?
                    .events
                    .iter()
                    .map(ActivityRow::from)
                    .collect(),
            },
            "snapshots" => Self::Snapshots,
            "networking" => Self::Networking {
                publications: match state.publish.domain() {
                    None => None,
                    Some(_) => {
                        let id = Path(row.id.clone());
                        let Json(list) =
                            publish::list(State(state.clone()), user.clone(), id).await?;
                        Some(list.into_iter().map(PublicationView::from).collect())
                    }
                },
            },
            "files" => Self::Files,
            "secrets" => {
                let id = Path(row.id.clone());
                let Json(info) =
                    secrets_api::list_for_vm(State(state.clone()), user.clone(), id).await?;
                let namespace = row.namespace_uuid()?;
                let picker = SecretPicker::load(state, user, &namespace, &info.secrets).await?;
                Self::Secrets(SecretsTab {
                    restart_required: info.restart_required,
                    old_image: info.guest_image_current == Some(false),
                    attached: info.secrets,
                    picker,
                })
            }
            "activity" => {
                let page = events(before, EVENTS_PER_PAGE).await?;
                Self::Activity(ActivityPage {
                    rows: page.events.iter().map(ActivityRow::from).collect(),
                    older: page.next_before,
                })
            }
            "settings" => {
                let (usage, quotas) = load_quota(state, &row.namespace_uuid()?).await?;
                Self::Settings {
                    resize: ResizeView::new(row, &usage, &quotas),
                    images: image_options(state, &row.image).await,
                    idle: idle_options(row.idle_timeout_secs.map(|secs| secs.max(0) as u64)),
                }
            }
            _ => return Ok(None),
        }))
    }
}

#[derive(Template)]
#[template(path = "vm_detail.html")]
struct VmDetailPage {
    nav: Nav,
    vm: VmView,
    tab: Tab,
}

#[derive(Template)]
#[template(path = "vm_live.html")]
struct VmLive {
    vm: VmView,
    tab: Tab,
}

#[derive(Template)]
#[template(path = "terminal.html")]
struct TerminalPage {
    nav: Nav,
    vm: VmView,
}

#[derive(Debug, Default, Deserialize)]
pub struct DetailQuery {
    #[serde(default)]
    pub before: Option<i64>,
    /// Set by the page's own polling; renders only the parts that can change.
    #[serde(default)]
    pub live: Option<String>,
}

async fn detail(
    state: AppState,
    headers: HeaderMap,
    id: String,
    slug: &str,
    query: DetailQuery,
) -> Response {
    let Some(user) = web_user(&state, &headers).await else {
        return login(&headers);
    };
    let row = match find_vm(&state.db, &user, &id).await {
        Ok(row) => row,
        Err(_) => return redirect_or_hx(&headers, "/vms"),
    };
    let loaded = async {
        let vm = VmView::load(&state.db, &user, &row).await?;
        Ok::<_, ApiError>((
            vm,
            Tab::load(&state, &user, &row, slug, query.before).await?,
        ))
    };
    match loaded.await {
        Ok((vm, Some(tab))) if query.live.is_some() => render(VmLive { vm, tab }),
        Ok((vm, Some(tab))) => render(VmDetailPage {
            nav: nav_for(&state, &user, "vms").await,
            vm,
            tab,
        }),
        Ok((vm, None)) => redirect_or_hx(&headers, &format!("/vms/{}", vm.id)),
        Err(err) => failed(&headers, err),
    }
}

pub async fn vm_detail(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(query): Query<DetailQuery>,
) -> Response {
    detail(state, headers, id, "", query).await
}

pub async fn vm_tab(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((id, tab)): Path<(String, String)>,
    Query(query): Query<DetailQuery>,
) -> Response {
    detail(state, headers, id, &tab, query).await
}

/// The tab shares its path with the form below, which hides it from `vm_tab`.
pub async fn vm_secrets_tab(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(query): Query<DetailQuery>,
) -> Response {
    detail(state, headers, id, "secrets", query).await
}

pub async fn vm_terminal(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let Some(user) = web_user(&state, &headers).await else {
        return login(&headers);
    };
    let Ok(row) = find_vm(&state.db, &user, &id).await else {
        return redirect_or_hx(&headers, "/vms");
    };
    match VmView::load(&state.db, &user, &row).await {
        Ok(vm) => render(TerminalPage {
            nav: nav_for(&state, &user, "vms").await,
            vm,
        }),
        Err(err) => failed(&headers, err),
    }
}

/// Resolves the caller and their VM, which every action below starts with.
async fn target(
    state: &AppState,
    headers: &HeaderMap,
    id: &str,
) -> Result<(UserContext, VmRow), Box<Response>> {
    let Some(user) = web_user(state, headers).await else {
        return Err(Box::new(login(headers)));
    };
    match find_vm(&state.db, &user, id).await {
        Ok(vm) => Ok((user, vm)),
        Err(err) => Err(Box::new(failed(headers, err))),
    }
}

fn finish<T>(headers: &HeaderMap, result: ApiResult<T>, message: &str, to: &str) -> Response {
    match result {
        Ok(_) => done(headers, message, to),
        Err(err) => failed(headers, err),
    }
}

pub async fn vm_start(
    State(state): State<AppState>,
    meta: RequestMeta,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let (user, vm) = match target(&state, &headers, &id).await {
        Ok(found) => found,
        Err(response) => return *response,
    };
    let result = vms::start_vm(&state, &user, &vm.id, &meta).await;
    finish(
        &headers,
        result,
        &format!("{} is starting", vm.name),
        "/vms",
    )
}

pub async fn vm_stop(
    State(state): State<AppState>,
    meta: RequestMeta,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let (user, vm) = match target(&state, &headers, &id).await {
        Ok(found) => found,
        Err(response) => return *response,
    };
    let result = vms::stop_vm(&state, &user, &vm.id, &meta).await;
    finish(&headers, result, &format!("{} stopped", vm.name), "/vms")
}

pub async fn vm_restart(
    State(state): State<AppState>,
    meta: RequestMeta,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let (user, vm) = match target(&state, &headers, &id).await {
        Ok(found) => found,
        Err(response) => return *response,
    };
    let to = format!("/vms/{}", vm.id);
    if !matches!(vm.status.as_str(), "running" | "pending") {
        let err = ApiError::conflict("Only a running VM can be restarted. Start it instead.");
        return failed(&headers, err);
    }
    let message = format!("{} is restarting", vm.name);
    let result = detached(async move {
        vms::stop_vm(&state, &user, &vm.id, &meta).await?;
        vms::start_vm(&state, &user, &vm.id, &meta)
            .await
            .map_err(|mut err| {
                err.message = format!("the VM stopped but did not start again: {}", err.message);
                err
            })
    })
    .await;
    finish(&headers, result, &message, &to)
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct SecretsForm {
    pub secrets: Option<String>,
    /// Ids of other users' secrets that the user confirmed to drop.
    pub detach_others: Option<String>,
}

pub async fn vm_secrets(
    State(state): State<AppState>,
    meta: RequestMeta,
    headers: HeaderMap,
    Path(id): Path<String>,
    axum::Form(form): axum::Form<SecretsForm>,
) -> Response {
    let (user, vm) = match target(&state, &headers, &id).await {
        Ok(found) => found,
        Err(response) => return *response,
    };
    let ids = picked_secrets(form.secrets.as_deref());
    let confirmed = picked_secrets(form.detach_others.as_deref());
    let attached = match secrets::attached(&state.db, &vm.id).await {
        Ok(attached) => attached,
        Err(err) => return failed(&headers, err),
    };
    let unconfirmed = attached.iter().find(|row| {
        !row.owned_by(&user.user_id) && !ids.contains(&row.id) && !confirmed.contains(&row.id)
    });
    if let Some(row) = unconfirmed {
        let err = ApiError::conflict(format!(
            "'{}' of another user is attached too. Reload the page to see it.",
            row.name
        ));
        return failed(&headers, err);
    }
    let req = SetVmSecretsRequest {
        secrets: ids,
        detach_others: !confirmed.is_empty(),
    };
    let to = format!("/vms/{}/secrets", vm.id);
    let path = Path(vm.id.clone());
    match secrets_api::set_for_vm(State(state), user, meta, path, Json(req)).await {
        Ok(Json(info)) => {
            let message = match (info.restart_required, vm.status.as_str()) {
                (true, _) => format!("Secrets saved. Restart {} to apply them.", vm.name),
                (false, "stopped" | "failed") => {
                    format!("Secrets saved. {} gets them at its next start.", vm.name)
                }
                _ => "Secrets saved".to_string(),
            };
            done(&headers, &message, &to)
        }
        Err(err) => failed(&headers, picker_error(err)),
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct DeleteQuery {
    /// "detail" when the VM's own page asked, which is gone afterwards.
    pub from: Option<String>,
}

pub async fn vm_delete(
    State(state): State<AppState>,
    meta: RequestMeta,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(query): Query<DeleteQuery>,
) -> Response {
    let (user, vm) = match target(&state, &headers, &id).await {
        Ok(found) => found,
        Err(response) => return *response,
    };
    let message = format!("{} destroyed", vm.name);
    match vms::destroy_internal(&state, &user, &vm.id, &meta).await {
        Ok(_) if query.from.as_deref() == Some("detail") => done_at(&headers, &message, "/vms"),
        result => finish(&headers, result, &message, "/vms"),
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct CloneForm {
    pub name: Option<String>,
}

pub async fn vm_clone(
    State(state): State<AppState>,
    meta: RequestMeta,
    headers: HeaderMap,
    Path(id): Path<String>,
    axum::Form(form): axum::Form<CloneForm>,
) -> Response {
    let (user, vm) = match target(&state, &headers, &id).await {
        Ok(found) => found,
        Err(response) => return *response,
    };
    let req = CloneVmRequest { name: form.name };
    match clone::clone_internal(&state, &user, &vm.id, &req, &meta).await {
        Ok(copy) => done(
            &headers,
            &format!("Cloning {} into {}", vm.name, copy.name),
            "/vms",
        ),
        Err(error) => failed(
            &headers,
            FormError {
                field: Some("name"),
                error,
            },
        ),
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct ResizeForm {
    pub vcpu: Option<String>,
    pub vcpu_custom: Option<String>,
    pub memory_mib: Option<String>,
    pub memory_mib_custom: Option<String>,
    pub disk_mib: Option<String>,
    pub disk_mib_custom: Option<String>,
}

impl ResizeForm {
    fn request(&self) -> Result<ResizeVmRequest, FormError> {
        Ok(ResizeVmRequest {
            vcpu: picked_vcpu(self.vcpu.as_deref(), self.vcpu_custom.as_deref())?,
            memory_mib: picked_memory(
                self.memory_mib.as_deref(),
                self.memory_mib_custom.as_deref(),
            )?,
            disk_mib: picked_disk(self.disk_mib.as_deref(), self.disk_mib_custom.as_deref())?,
        })
    }
}

pub async fn vm_resize(
    State(state): State<AppState>,
    meta: RequestMeta,
    headers: HeaderMap,
    Path(id): Path<String>,
    axum::Form(form): axum::Form<ResizeForm>,
) -> Response {
    let (user, vm) = match target(&state, &headers, &id).await {
        Ok(found) => found,
        Err(response) => return *response,
    };
    let req = match form.request() {
        Ok(req) => req,
        Err(err) => return failed(&headers, err),
    };
    let result = vms::resize(State(state), user, meta, Path(vm.id.clone()), Json(req)).await;
    let to = format!("/vms/{}/settings", vm.id);
    finish(&headers, result, &format!("{} resized", vm.name), &to)
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct RebaseForm {
    pub image: Option<String>,
}

pub async fn vm_rebase(
    State(state): State<AppState>,
    meta: RequestMeta,
    headers: HeaderMap,
    Path(id): Path<String>,
    axum::Form(form): axum::Form<RebaseForm>,
) -> Response {
    let (user, vm) = match target(&state, &headers, &id).await {
        Ok(found) => found,
        Err(response) => return *response,
    };
    let req = RebaseVmRequest { image: form.image };
    let result = detached(async move {
        vms::rebase(State(state), user, meta, Path(vm.id.clone()), Json(req))
            .await
            .map(|_| vm)
    })
    .await;
    match result {
        Ok(vm) => {
            let to = format!("/vms/{}/settings", vm.id);
            done(&headers, &format!("Rebasing {}", vm.name), &to)
        }
        Err(err) => failed(&headers, err),
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct IdleForm {
    pub idle_timeout: Option<String>,
}

pub async fn vm_idle(
    State(state): State<AppState>,
    meta: RequestMeta,
    headers: HeaderMap,
    Path(id): Path<String>,
    axum::Form(form): axum::Form<IdleForm>,
) -> Response {
    let (user, vm) = match target(&state, &headers, &id).await {
        Ok(found) => found,
        Err(response) => return *response,
    };
    let timeout = match picked_idle(form.idle_timeout.as_deref()) {
        Ok(timeout) => timeout,
        Err(err) => return failed(&headers, err),
    };
    let req = UpdateVm {
        idle_timeout_secs: Some(timeout),
    };
    let result = vms::update(State(state), user, meta, Path(vm.id.clone()), Json(req)).await;
    let to = format!("/vms/{}/settings", vm.id);
    finish(&headers, result, "Idle stop saved", &to)
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct WireguardForm {
    pub wireguard_config: Option<String>,
    pub clear: Option<String>,
}

pub async fn vm_wireguard(
    State(state): State<AppState>,
    meta: RequestMeta,
    headers: HeaderMap,
    Path(id): Path<String>,
    axum::Form(form): axum::Form<WireguardForm>,
) -> Response {
    let (user, vm) = match target(&state, &headers, &id).await {
        Ok(found) => found,
        Err(response) => return *response,
    };
    let config = form
        .wireguard_config
        .filter(|config| !config.trim().is_empty());
    let clear = form.clear.is_some();
    if config.is_none() && !clear {
        return failed(
            &headers,
            FormError::field("wireguard_config", "Paste a WireGuard configuration."),
        );
    }
    let req = WireguardRequest {
        wireguard_config: config.filter(|_| !clear),
    };
    let result = vms::set_wireguard(State(state), user, meta, Path(vm.id.clone()), Json(req)).await;
    let message = match clear {
        true => "WireGuard configuration removed",
        false => "WireGuard configuration saved",
    };
    finish(
        &headers,
        result,
        message,
        &format!("/vms/{}/networking", vm.id),
    )
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct PublishForm {
    pub port: Option<String>,
}

pub async fn vm_publish(
    State(state): State<AppState>,
    meta: RequestMeta,
    headers: HeaderMap,
    Path(id): Path<String>,
    axum::Form(form): axum::Form<PublishForm>,
) -> Response {
    let (user, vm) = match target(&state, &headers, &id).await {
        Ok(found) => found,
        Err(response) => return *response,
    };
    let port = form.port.unwrap_or_default().trim().parse::<u16>();
    let Some(port) = port.ok().filter(|port| *port > 0) else {
        return failed(
            &headers,
            FormError::field("port", "Enter a port between 1 and 65535."),
        );
    };
    let req = PublishRequest { port };
    let result = publish::create(State(state), user, meta, Path(vm.id.clone()), Json(req)).await;
    let to = format!("/vms/{}/networking", vm.id);
    finish(&headers, result, &format!("Port {port} published"), &to)
}

pub async fn vm_unpublish(
    State(state): State<AppState>,
    meta: RequestMeta,
    headers: HeaderMap,
    Path((id, name)): Path<(String, String)>,
) -> Response {
    let (user, vm) = match target(&state, &headers, &id).await {
        Ok(found) => found,
        Err(response) => return *response,
    };
    let to = format!("/vms/{}/networking", vm.id);
    let result = publish::delete(State(state), user, meta, Path((vm.id, name))).await;
    finish(&headers, result, "Port unpublished", &to)
}

struct SnapshotView {
    name: String,
    created: TimeView,
    size: String,
}

impl From<SnapshotInfo> for SnapshotView {
    fn from(snapshot: SnapshotInfo) -> Self {
        Self {
            name: snapshot.name,
            created: TimeView::new(snapshot.created_at),
            size: bytes_display(snapshot.size_bytes),
        }
    }
}

#[derive(Template)]
#[template(path = "vm_snapshots.html")]
struct SnapshotList {
    vm: VmView,
    snapshots: Vec<SnapshotView>,
}

#[derive(Template)]
#[template(path = "vm_snapshot_row.html")]
struct SnapshotRow {
    vm: VmView,
    snapshot: SnapshotView,
}

pub async fn vm_snapshots(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let (user, vm) = match target(&state, &headers, &id).await {
        Ok(found) => found,
        Err(response) => return *response,
    };
    let view = match VmView::load(&state.db, &user, &vm).await {
        Ok(view) => view,
        Err(err) => return failed(&headers, err),
    };
    match detached(snapshots::list(State(state), user, Path(vm.id))).await {
        Ok(Json(mut list)) => {
            list.sort_by_key(|snapshot| std::cmp::Reverse(snapshot.created_at));
            render(SnapshotList {
                vm: view,
                snapshots: list.into_iter().map(SnapshotView::from).collect(),
            })
        }
        Err(err) => failed(&headers, err),
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct SnapshotForm {
    pub name: Option<String>,
}

pub async fn vm_snapshot_create(
    State(state): State<AppState>,
    meta: RequestMeta,
    headers: HeaderMap,
    Path(id): Path<String>,
    axum::Form(form): axum::Form<SnapshotForm>,
) -> Response {
    let (user, vm) = match target(&state, &headers, &id).await {
        Ok(found) => found,
        Err(response) => return *response,
    };
    let view = match VmView::load(&state.db, &user, &vm).await {
        Ok(view) => view,
        Err(err) => return failed(&headers, err),
    };
    let name = form.name.unwrap_or_default().trim().to_string();
    if let Err(err) = kletka_types::validate_snapshot_name(&name) {
        return failed(&headers, FormError::field("name", err));
    }
    // The agent refuses this too, but only after a maintenance pod has been scheduled.
    if let Some(reason) = view.needs_stop() {
        return failed(&headers, ApiError::conflict(reason));
    }
    let req = CreateSnapshotRequest {
        name,
        memory: false,
    };
    let to = format!("/vms/{}/snapshots", vm.id);
    match detached(snapshots::create(
        State(state),
        user,
        meta,
        Path(vm.id),
        Json(req),
    ))
    .await
    {
        Ok(Json(snapshot)) => {
            let mut response = done(
                &headers,
                &format!("Snapshot {} created", snapshot.name),
                &to,
            );
            if is_hx(&headers) {
                let row = render(SnapshotRow {
                    vm: view,
                    snapshot: snapshot.into(),
                });
                let (mut parts, body) = row.into_parts();
                parts.headers.extend(std::mem::take(response.headers_mut()));
                response = Response::from_parts(parts, body);
            }
            response
        }
        Err(err) => failed(&headers, err),
    }
}

pub async fn vm_snapshot_rollback(
    State(state): State<AppState>,
    meta: RequestMeta,
    headers: HeaderMap,
    Path((id, name)): Path<(String, String)>,
) -> Response {
    let (user, vm) = match target(&state, &headers, &id).await {
        Ok(found) => found,
        Err(response) => return *response,
    };
    let to = format!("/vms/{}/snapshots", vm.id);
    let message = format!("{} rolled back to {name}", vm.name);
    let result = detached(snapshots::rollback(
        State(state),
        user,
        meta,
        Path((vm.id, name)),
    ))
    .await;
    finish(&headers, result, &message, &to)
}

pub async fn vm_snapshot_delete(
    State(state): State<AppState>,
    meta: RequestMeta,
    headers: HeaderMap,
    Path((id, name)): Path<(String, String)>,
) -> Response {
    let (user, vm) = match target(&state, &headers, &id).await {
        Ok(found) => found,
        Err(response) => return *response,
    };
    let to = format!("/vms/{}/snapshots", vm.id);
    let message = format!("Snapshot {name} deleted");
    let result = detached(snapshots::delete(
        State(state),
        user,
        meta,
        Path((vm.id, name)),
    ))
    .await;
    finish(&headers, result, &message, &to)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{panel_ajax, panel_register, panel_send, test_state};

    const KEY: &str = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";

    async fn user_id(state: &AppState, email: &str) -> String {
        let (id,): (String,) = crate::db::query_as("SELECT id FROM users WHERE email = ?")
            .bind(email)
            .fetch_one(&state.db)
            .await
            .unwrap();
        id
    }

    async fn seed(state: &AppState, ns: &str, by: &str, name: &str, status: &str) -> String {
        let id = uuid::Uuid::new_v4().to_string();
        crate::db::query(
            "INSERT INTO vms (id, namespace_id, created_by, name, image, vcpu, memory_mib, \
             disk_mib, nat, status, created_at) \
             VALUES (?, ?, ?, ?, 'default', 1, 512, 4096, TRUE, ?, 1)",
        )
        .bind(&id)
        .bind(ns)
        .bind(by)
        .bind(name)
        .bind(status)
        .execute(&state.db)
        .await
        .unwrap();
        id
    }

    async fn specs(state: &AppState, id: &str) -> (i64, i64, Option<i64>) {
        crate::db::query_as("SELECT vcpu, disk_mib, idle_timeout_secs FROM vms WHERE id = ?")
            .bind(id)
            .fetch_one(&state.db)
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn create_errors_name_the_field_and_store_nothing() {
        let (state, _guard) = test_state().await;
        let app = crate::router(state.clone());
        let cookie = panel_register(&app, "u@example.com").await;
        for (form, field) in [
            ("name=Bad+Name", "name"),
            ("vcpu=custom&vcpu_custom=33", "vcpu_custom"),
            ("vcpu=custom&vcpu_custom=", "vcpu_custom"),
            ("memory_mib=custom&memory_mib_custom=1", "memory_mib_custom"),
            ("disk_mib=custom&disk_mib_custom=100", "disk_mib_custom"),
            ("ssh_keys=ssh-ed25519+AAAA%0Anot-a-key", "ssh_keys"),
            ("idle_timeout=soon", "idle_timeout"),
            (
                "wireguard_config=%5BInterface%5D%0APrivateKey+%3D+x",
                "wireguard_config",
            ),
        ] {
            let page = panel_ajax(&app, "/vms", &cookie, form).await;
            assert_eq!(
                page.status,
                StatusCode::BAD_REQUEST,
                "{form}: {}",
                page.text
            );
            assert_eq!(page.header("x-field"), Some(field), "{form}: {}", page.text);
        }
        let (vms,): (i64,) = crate::db::query_as("SELECT COUNT(*) FROM vms")
            .fetch_one(&state.db)
            .await
            .unwrap();
        assert_eq!(vms, 0);
    }

    #[tokio::test]
    async fn plain_members_use_shared_vms_but_cannot_destroy_them() {
        let (state, _guard) = test_state().await;
        let app = crate::router(state.clone());
        let owner = panel_register(&app, "owner@example.com").await;
        let member = panel_register(&app, "member@example.com").await;
        let stranger = panel_register(&app, "stranger@example.com").await;
        let page = panel_send(&app, "POST", "/namespaces", &owner, "name=team").await;
        let detail = page.location.unwrap();
        let team = detail.trim_start_matches("/namespaces/").to_string();
        let add = "email=member%40example.com&role=member";
        panel_send(&app, "POST", &format!("{detail}/members"), &owner, add).await;
        let owner_id = user_id(&state, "owner@example.com").await;
        let member_id = user_id(&state, "member@example.com").await;
        let theirs = seed(&state, &team, &owner_id, "theirs", "stopped").await;
        let own = seed(&state, &team, &member_id, "own", "stopped").await;

        let both = format!("{member}; kletka_ns={team}");
        let page = panel_send(&app, "GET", "/vms", &both, "").await;
        assert!(page.text.contains("Create VM in team"));
        assert!(page.text.contains("Destroy own?") && !page.text.contains("Destroy theirs?"));
        assert!(
            page.text
                .contains("Only its creator or a namespace admin can")
        );

        let page = panel_ajax(&app, &format!("/vms/{theirs}/delete"), &member, "").await;
        assert_eq!(page.status, StatusCode::FORBIDDEN, "{}", page.text);
        let page = panel_ajax(&app, &format!("/vms/{own}/delete?from=detail"), &member, "").await;
        assert_eq!(page.header("hx-redirect"), Some("/vms"), "{}", page.text);

        // Everything else on a shared VM is open to members, as in the API.
        let resize = "vcpu=2&memory_mib=1024&disk_mib=4096";
        let page = panel_ajax(&app, &format!("/vms/{theirs}/resize"), &member, resize).await;
        assert_eq!(page.status, StatusCode::OK, "{}", page.text);
        assert_eq!(specs(&state, &theirs).await, (2, 4096, None));

        for tab in ["", "/snapshots", "/networking", "/activity", "/settings"] {
            let page = panel_send(&app, "GET", &format!("/vms/{theirs}{tab}"), &stranger, "").await;
            assert_eq!(page.location.as_deref(), Some("/vms"), "{tab}");
        }
        for (action, form) in [
            ("resize", "vcpu=1"),
            ("rebase", "image=default"),
            ("idle", "idle_timeout=0"),
            ("wireguard", "clear=1"),
            ("publish", "port=80"),
            ("publish/some-name/delete", ""),
            ("snapshots/create", "name=a"),
            ("snapshots/a/rollback", ""),
            ("snapshots/a/delete", ""),
            ("clone", "name=copy"),
            ("start", ""),
            ("stop", ""),
            ("delete", ""),
        ] {
            let uri = format!("/vms/{theirs}/{action}");
            let page = panel_ajax(&app, &uri, &stranger, form).await;
            assert_eq!(
                page.status,
                StatusCode::NOT_FOUND,
                "{action}: {}",
                page.text
            );
            let page = panel_ajax(&app, &uri, "", form).await;
            assert_eq!(page.header("hx-redirect"), Some("/login"), "{action}");
        }
        assert_eq!(specs(&state, &theirs).await, (2, 4096, None));
    }

    #[tokio::test]
    async fn settings_change_the_vm_and_refuse_what_the_api_refuses() {
        let (state, _guard) = test_state().await;
        let app = crate::router(state.clone());
        let cookie = panel_register(&app, "u@example.com").await;
        let user = user_id(&state, "u@example.com").await;
        let stopped = seed(&state, &user, &user, "stopped", "stopped").await;
        let running = seed(&state, &user, &user, "running", "running").await;

        let uri = format!("/vms/{stopped}/idle");
        let page = panel_ajax(&app, &uri, &cookie, "idle_timeout=3600").await;
        assert_eq!(page.status, StatusCode::OK, "{}", page.text);
        assert_eq!(specs(&state, &stopped).await.2, Some(3600));
        panel_ajax(&app, &uri, &cookie, "idle_timeout=").await;
        let idle = specs(&state, &stopped).await.2;
        assert_eq!(idle, None, "an empty choice means the server default");

        for (action, form) in [
            ("resize", "vcpu=2"),
            ("rebase", "image=default"),
            ("snapshots/create", "name=before"),
            ("clone", ""),
        ] {
            let uri = format!("/vms/{running}/{action}");
            let page = panel_ajax(&app, &uri, &cookie, form).await;
            assert_eq!(page.status, StatusCode::CONFLICT, "{action}: {}", page.text);
        }
        let page = panel_ajax(
            &app,
            &format!("/vms/{running}/snapshots/create"),
            &cookie,
            "name=Not+Valid",
        )
        .await;
        assert_eq!(page.header("x-field"), Some("name"));
        let page = panel_ajax(&app, &format!("/vms/{running}/publish"), &cookie, "port=0").await;
        assert_eq!(page.header("x-field"), Some("port"));

        let page = panel_send(
            &app,
            "GET",
            &format!("/vms/{running}/settings"),
            &cookie,
            "",
        )
        .await;
        assert!(page.text.contains("Stop the VM first"));
        assert!(!page.text.contains(r#"data-modal="resize-vm""#));
        let page = panel_send(
            &app,
            "GET",
            &format!("/vms/{stopped}/settings"),
            &cookie,
            "",
        )
        .await;
        assert!(page.text.contains(r#"data-modal="resize-vm""#));
        let page = panel_send(&app, "GET", &format!("/vms/{stopped}/nope"), &cookie, "").await;
        assert_eq!(page.location, Some(format!("/vms/{stopped}")));
    }

    #[tokio::test]
    async fn wireguard_keys_are_never_echoed() {
        let (state, _guard) = test_state().await;
        let app = crate::router(state.clone());
        let cookie = panel_register(&app, "u@example.com").await;
        let user = user_id(&state, "u@example.com").await;
        let vm = seed(&state, &user, &user, "web", "stopped").await;
        let key = KEY.replace('+', "%2B").replace('=', "%3D");
        let narrow = format!(
            "wireguard_config=%5BInterface%5D%0APrivateKey+%3D+{key}%0A%5BPeer%5D%0AAllowedIPs+%3D+10.0.0.0/8"
        );
        let uri = format!("/vms/{vm}/wireguard");
        let ajax = panel_ajax(&app, &uri, &cookie, &narrow).await;
        assert_eq!(ajax.status, StatusCode::BAD_REQUEST, "{}", ajax.text);
        let plain = panel_send(&app, "POST", &uri, &cookie, &narrow).await;
        let create = panel_send(&app, "POST", "/vms", &cookie, &narrow).await;
        let tab = panel_send(&app, "GET", &format!("/vms/{vm}/networking"), &cookie, "").await;
        for page in [ajax, plain, create, tab] {
            assert!(!page.text.contains(KEY), "{}", page.text);
        }
        let empty = panel_ajax(&app, &uri, &cookie, "wireguard_config=").await;
        assert_eq!(empty.header("x-field"), Some("wireguard_config"));
    }

    #[tokio::test]
    async fn live_partials_leave_out_the_page_around_them() {
        let (state, _guard) = test_state().await;
        let app = crate::router(state.clone());
        let cookie = panel_register(&app, "u@example.com").await;
        let user = user_id(&state, "u@example.com").await;
        let vm = seed(&state, &user, &user, "web", "running").await;

        let page = panel_send(&app, "GET", "/vms/table", &cookie, "").await;
        assert!(page.text.contains(&format!("id=\"vm-{vm}\"")));
        assert!(page.text.contains("id=\"vm-counts\"") && page.text.contains("id=\"vm-meters\""));
        assert!(!page.text.contains("<html"));
        for tab in [
            "",
            "/snapshots",
            "/networking",
            "/files",
            "/activity",
            "/settings",
        ] {
            let page =
                panel_send(&app, "GET", &format!("/vms/{vm}{tab}?live=1"), &cookie, "").await;
            assert_eq!(page.status, StatusCode::OK, "{tab}");
            assert!(page.text.contains("id=\"vm-head\"") && !page.text.contains("<html"));
        }
        let page = panel_send(&app, "GET", "/vms/table", "", "").await;
        assert_eq!(page.status, StatusCode::UNAUTHORIZED);
    }
}
