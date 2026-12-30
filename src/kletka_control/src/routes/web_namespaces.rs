use askama::Template;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use serde::Deserialize;

use crate::audit::RequestMeta;
use crate::auth::{Identity, UserContext};
use crate::error::ApiError;
use crate::namespaces::{self, NamespaceRow, NsAccess};
use crate::routes::admin::{self, AdminCaller};
use crate::routes::namespaces as ops;
use crate::routes::web::{Nav, login, namespace_cookie, nav_for, redirect_or_hx, render, web_user};
use crate::routes::web_view::{
    ActivityRow, FormError, Meter, TimeView, count, done_at, failed, meters, mib_display,
};
use crate::routes::web_vms::{ActivityPage, Before};
use crate::state::{AppState, CreationPolicy};
use kletka_types::{NamespaceRole as Role, QuotaInfo, UpdateUserRequest, UsageInfo};

const EVENTS_PER_PAGE: usize = 30;

struct NamespaceView {
    id: String,
    name: String,
    owner: String,
    personal: bool,
    role: String,
    members: usize,
    vms: usize,
    meters: Vec<Meter>,
    quotas: QuotaInfo,
    created: TimeView,
}

async fn namespace_view(state: &AppState, row: &NamespaceRow, role: Option<Role>) -> NamespaceView {
    let info = namespaces::info(&state.db, row, role).await.ok();
    let quotas = info
        .as_ref()
        .map_or(crate::quota::DEFAULT_QUOTAS, |info| info.quotas);
    let usage = info.as_ref().map_or(
        UsageInfo {
            vms: 0,
            vcpu: 0,
            mem_mib: 0,
            disk_mib: 0,
        },
        |info| info.usage,
    );
    NamespaceView {
        id: row.id.clone(),
        name: row.name.clone(),
        owner: namespaces::owner_emails(&state.db, row)
            .await
            .unwrap_or_default()
            .join(", "),
        personal: row.personal(),
        role: role.map_or_else(|| "platform admin".to_string(), |role| role.to_string()),
        members: info.as_ref().map_or(0, |info| info.members),
        vms: usage.vms,
        meters: meters(&usage, &quotas),
        quotas,
        created: TimeView::from_unix(row.created_at),
    }
}

#[derive(Template)]
#[template(path = "namespaces.html")]
struct NamespacesPage {
    nav: Nav,
    rows: Vec<NamespaceView>,
    allowance: String,
    /// Why the account cannot create a namespace.
    blocked: Option<String>,
}

struct MemberView {
    user_id: String,
    email: String,
    role: String,
    added: TimeView,
    is_self: bool,
    can_edit: bool,
    can_remove: bool,
    /// The last owner can neither leave nor be demoted.
    last_owner: bool,
}

enum NsTab {
    Members {
        members: Vec<MemberView>,
        grantable: Vec<Role>,
    },
    Activity(ActivityPage),
    Settings {
        default_quota: String,
    },
}

impl NsTab {
    fn slug(&self) -> &'static str {
        match self {
            Self::Members { .. } => "",
            Self::Activity(_) => "activity",
            Self::Settings { .. } => "settings",
        }
    }
}

#[derive(Template)]
#[template(path = "namespace_detail.html")]
struct NamespaceDetailPage {
    nav: Nav,
    ns: NamespaceView,
    tab: NsTab,
    tabs: Vec<(&'static str, &'static str)>,
    can_manage: bool,
}

struct UserView {
    id: String,
    email: String,
    platform_admin: bool,
    via_config: bool,
    owned: usize,
    max_namespaces: String,
    status: String,
    created: TimeView,
    is_self: bool,
}

enum AdminTab {
    Users(Vec<UserView>),
    Namespaces(Vec<NamespaceView>),
}

impl AdminTab {
    const ALL: [(&'static str, &'static str); 2] = [("", "Users"), ("namespaces", "Namespaces")];
}

#[derive(Template)]
#[template(path = "admin.html")]
struct AdminPage {
    nav: Nav,
    tab: AdminTab,
    policy: &'static str,
    default_allowance: String,
    default_quota: String,
}

fn quota_text(quotas: &QuotaInfo) -> String {
    format!(
        "{}, {} vCPU, {} memory, {} disk",
        count(&quotas.max_vms, "VM"),
        quotas.max_vcpu,
        mib_display(quotas.max_mem_mib),
        mib_display(quotas.max_disk_mib)
    )
}

pub async fn namespaces_list(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let Some(user) = web_user(&state, &headers).await else {
        return login(&headers);
    };
    let mut rows = Vec::new();
    for (row, role) in namespaces::list_for_user(&state.db, &user.user_id)
        .await
        .unwrap_or_default()
    {
        rows.push(namespace_view(&state, &row, Some(role)).await);
    }
    let allowance = match namespaces::allowance(
        &state.db,
        &state.namespaces,
        &user.user_id,
        user.platform_admin,
    )
    .await
    {
        Ok(allowance) => allowance,
        Err(err) => return failed(&headers, err),
    };
    let (allowance_text, blocked) = match allowance.limit {
        None => (format!("You own {}", allowance.used), None),
        Some(0) => (
            String::new(),
            Some(
                "Creating namespaces is not enabled for your account. Ask a platform admin."
                    .to_string(),
            ),
        ),
        Some(limit) => (
            format!("You own {} of {limit}", allowance.used),
            (!allowance.can_create()).then(|| {
                format!("You already own {limit}. Delete one or ask a platform admin for more.")
            }),
        ),
    };
    render(NamespacesPage {
        nav: nav_for(&state, &user, "namespaces").await,
        rows,
        allowance: allowance_text,
        blocked,
    })
}

#[derive(Debug, Deserialize)]
pub struct NameForm {
    pub name: Option<String>,
}

fn on_field(field: &'static str) -> impl FnOnce(ApiError) -> FormError {
    move |error| FormError {
        field: Some(field),
        error,
    }
}

pub async fn namespaces_create(
    State(state): State<AppState>,
    meta: RequestMeta,
    headers: HeaderMap,
    axum::Form(form): axum::Form<NameForm>,
) -> Response {
    let Some(user) = web_user(&state, &headers).await else {
        return login(&headers);
    };
    let name = form.name.unwrap_or_default();
    match ops::create_ns(&state, &user.identity(), &meta, &name).await {
        Ok(row) => done_at(
            &headers,
            &format!("Namespace {} created", row.name),
            &format!("/namespaces/{}", row.id),
        ),
        Err(err) => failed(&headers, on_field("name")(err)),
    }
}

#[derive(Debug, Deserialize)]
pub struct SwitchForm {
    pub namespace: Option<String>,
}

pub async fn switch(
    State(state): State<AppState>,
    headers: HeaderMap,
    axum::Form(form): axum::Form<SwitchForm>,
) -> Response {
    let Some(user) = web_user(&state, &headers).await else {
        return login(&headers);
    };
    let key = form.namespace.unwrap_or_default();
    let target = match user.identity().in_namespace(&state.db, Some(&key)).await {
        Ok(target) => target,
        Err(err) => return failed(&headers, err),
    };
    (
        [(
            axum::http::header::SET_COOKIE,
            namespace_cookie(&state, &headers, &target.ns.id.to_string()),
        )],
        Redirect::to("/vms"),
    )
        .into_response()
}

async fn open_web(
    state: &AppState,
    identity: &Identity,
    key: &str,
) -> Result<(NamespaceRow, NsAccess), ApiError> {
    ops::open(state, identity, key).await
}

async fn members_tab(
    state: &AppState,
    user: &UserContext,
    row: &NamespaceRow,
    access: &NsAccess,
) -> Result<NsTab, ApiError> {
    let can_manage = access.role >= Role::Admin;
    let is_owner = access.role == Role::Owner;
    let members = namespaces::members(&state.db, &access.id).await?;
    let owners = members.iter().filter(|m| m.role == Role::Owner).count();
    Ok(NsTab::Members {
        members: members
            .into_iter()
            .map(|m| {
                let is_self = m.user_id == user.user_id;
                let touchable =
                    can_manage && (m.role != Role::Owner || is_owner) && !row.personal();
                MemberView {
                    user_id: m.user_id.to_string(),
                    email: m.email,
                    last_owner: m.role == Role::Owner && owners == 1,
                    role: m.role.to_string(),
                    added: TimeView::new(m.added_at),
                    is_self,
                    can_edit: touchable,
                    can_remove: touchable || (is_self && !row.personal()),
                }
            })
            .collect(),
        grantable: Role::ALL
            .into_iter()
            .filter(|role| *role != Role::Owner || is_owner)
            .collect(),
    })
}

async fn detail_page(
    state: AppState,
    headers: HeaderMap,
    key: String,
    slug: &str,
    before: Option<i64>,
) -> Response {
    let Some(user) = web_user(&state, &headers).await else {
        return login(&headers);
    };
    let (row, access) = match open_web(&state, &user.identity(), &key).await {
        Ok(found) => found,
        Err(err) => return failed(&headers, err),
    };
    let can_manage = access.role >= Role::Admin;
    let is_owner = access.role == Role::Owner;
    let tab = match slug {
        "" => members_tab(&state, &user, &row, &access).await,
        "activity" if can_manage => crate::audit::list(
            &state.db,
            crate::audit::Scope::Namespace(access.id),
            None,
            before,
            EVENTS_PER_PAGE,
        )
        .await
        .map(|page| {
            NsTab::Activity(ActivityPage {
                rows: page.events.iter().map(ActivityRow::from).collect(),
                older: page.next_before,
            })
        })
        .map_err(ApiError::from),
        "settings" if is_owner => Ok(NsTab::Settings {
            default_quota: quota_text(&match row.personal() {
                true => crate::quota::DEFAULT_QUOTAS,
                false => state.namespaces.default_quotas,
            }),
        }),
        _ => return Redirect::to(&format!("/namespaces/{}", row.id)).into_response(),
    };
    let tab = match tab {
        Ok(tab) => tab,
        Err(err) => return failed(&headers, err),
    };
    let role = access.member.then_some(access.role);
    let mut tabs = vec![("", "Members")];
    if can_manage {
        tabs.push(("activity", "Activity"));
    }
    if is_owner {
        tabs.push(("settings", "Settings"));
    }
    render(NamespaceDetailPage {
        nav: nav_for(&state, &user, "namespaces").await,
        ns: namespace_view(&state, &row, role).await,
        tab,
        tabs,
        can_manage,
    })
}

pub async fn namespace_detail(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(key): Path<String>,
) -> Response {
    detail_page(state, headers, key, "", None).await
}

pub async fn namespace_tab(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((key, tab)): Path<(String, String)>,
    Query(query): Query<Before>,
) -> Response {
    detail_page(state, headers, key, &tab, query.before).await
}

/// Reloads `to` on success: these pages are not polled.
fn after(headers: &HeaderMap, result: Result<(), FormError>, message: &str, to: &str) -> Response {
    match result {
        Ok(()) => done_at(headers, message, to),
        Err(err) => failed(headers, err),
    }
}

pub async fn namespace_rename(
    State(state): State<AppState>,
    meta: RequestMeta,
    headers: HeaderMap,
    Path(key): Path<String>,
    axum::Form(form): axum::Form<NameForm>,
) -> Response {
    let Some(user) = web_user(&state, &headers).await else {
        return login(&headers);
    };
    let identity = user.identity();
    let (row, access) = match open_web(&state, &identity, &key).await {
        Ok(found) => found,
        Err(err) => return failed(&headers, err),
    };
    let name = form.name.unwrap_or_default();
    let result = ops::rename_ns(&state, &identity, &meta, &access, &name)
        .await
        .map_err(on_field("name"));
    let to = format!("/namespaces/{}/settings", row.id);
    after(&headers, result, "Namespace renamed", &to)
}

pub async fn namespace_delete(
    State(state): State<AppState>,
    meta: RequestMeta,
    headers: HeaderMap,
    Path(key): Path<String>,
) -> Response {
    let Some(user) = web_user(&state, &headers).await else {
        return login(&headers);
    };
    let identity = user.identity();
    let (row, access) = match open_web(&state, &identity, &key).await {
        Ok(found) => found,
        Err(err) => return failed(&headers, err),
    };
    let result = ops::delete_ns(&state, &identity, &meta, &access).await;
    let message = format!("Namespace {} deleted", row.name);
    after(
        &headers,
        result.map_err(FormError::from),
        &message,
        "/namespaces",
    )
}

#[derive(Debug, Deserialize)]
pub struct MemberForm {
    pub email: Option<String>,
    pub role: Option<String>,
}

fn parse_role(raw: Option<&str>) -> Result<Role, FormError> {
    let raw = raw.unwrap_or("member");
    Role::parse(raw).ok_or_else(|| FormError::field("role", format!("unknown role '{raw}'")))
}

pub async fn member_add(
    State(state): State<AppState>,
    meta: RequestMeta,
    headers: HeaderMap,
    Path(key): Path<String>,
    axum::Form(form): axum::Form<MemberForm>,
) -> Response {
    let Some(user) = web_user(&state, &headers).await else {
        return login(&headers);
    };
    let identity = user.identity();
    let email = form.email.unwrap_or_default().trim().to_string();
    let result = async {
        let role = parse_role(form.role.as_deref())?;
        let (_, access) = open_web(&state, &identity, &key).await?;
        ops::add_member_op(&state, &identity, &meta, &access, &email, role)
            .await
            .map_err(|mut error| {
                if error.status == StatusCode::NOT_FOUND {
                    error.message =
                        format!("No account uses '{email}'. They have to register first.");
                }
                on_field("email")(error)
            })
    }
    .await;
    let to = format!("/namespaces/{key}");
    after(&headers, result, &format!("{email} added"), &to)
}

pub async fn member_role(
    State(state): State<AppState>,
    meta: RequestMeta,
    headers: HeaderMap,
    Path((key, member)): Path<(String, String)>,
    axum::Form(form): axum::Form<MemberForm>,
) -> Response {
    let Some(user) = web_user(&state, &headers).await else {
        return login(&headers);
    };
    let identity = user.identity();
    let result = async {
        let role = parse_role(form.role.as_deref())?;
        let (_, access) = open_web(&state, &identity, &key).await?;
        ops::set_role_op(&state, &identity, &meta, &access, &member, role).await?;
        Ok(())
    }
    .await;
    after(
        &headers,
        result,
        "Role changed",
        &format!("/namespaces/{key}"),
    )
}

pub async fn member_remove(
    State(state): State<AppState>,
    meta: RequestMeta,
    headers: HeaderMap,
    Path((key, member)): Path<(String, String)>,
) -> Response {
    let Some(user) = web_user(&state, &headers).await else {
        return login(&headers);
    };
    let identity = user.identity();
    let result = async {
        let (row, access) = open_web(&state, &identity, &key).await?;
        ops::remove_member_op(&state, &identity, &meta, &access, &member).await?;
        Ok(row.name)
    }
    .await;
    match result {
        Ok(name) if member == user.user_id.to_string() => {
            done_at(&headers, &format!("You left {name}"), "/namespaces")
        }
        other => after(
            &headers,
            other.map(drop),
            "Member removed",
            &format!("/namespaces/{key}"),
        ),
    }
}

#[derive(Debug, Deserialize)]
pub struct QuotaForm {
    pub max_vms: Option<String>,
    pub max_vcpu: Option<String>,
    pub max_mem_mib: Option<String>,
    pub max_disk_mib: Option<String>,
    pub reset: Option<String>,
}

fn number(raw: Option<&str>, field: &'static str, what: &str) -> Result<usize, FormError> {
    raw.map(str::trim)
        .and_then(|raw| raw.parse().ok())
        .ok_or_else(|| FormError::field(field, format!("{what} must be a whole number.")))
}

pub async fn namespace_quota(
    State(state): State<AppState>,
    meta: RequestMeta,
    headers: HeaderMap,
    Path(key): Path<String>,
    axum::Form(form): axum::Form<QuotaForm>,
) -> Response {
    let Some(user) = web_user(&state, &headers).await else {
        return login(&headers);
    };
    if !user.platform_admin {
        return failed(&headers, ApiError::forbidden("this needs a platform admin"));
    }
    let admin = AdminCaller::User(user.identity());
    let result = async {
        let row = namespaces::find(&state.db, &key)
            .await?
            .ok_or_else(|| ApiError::not_found(format!("namespace '{key}' not found")))?;
        let limits = if form.reset.is_some() {
            None
        } else {
            Some(QuotaInfo {
                max_vms: number(form.max_vms.as_deref(), "max_vms", "VMs")?,
                max_vcpu: number(form.max_vcpu.as_deref(), "max_vcpu", "vCPU")?,
                max_mem_mib: number(form.max_mem_mib.as_deref(), "max_mem_mib", "Memory")?,
                max_disk_mib: number(form.max_disk_mib.as_deref(), "max_disk_mib", "Disk")?,
            })
        };
        ops::set_quota_op(&state, &admin, &meta, &row, limits).await?;
        Ok(())
    }
    .await;
    let to = format!("/namespaces/{key}/settings");
    after(&headers, result, "Quota saved", &to)
}

async fn admin_page(state: AppState, headers: HeaderMap, slug: &str) -> Response {
    let Some(user) = web_user(&state, &headers).await else {
        return login(&headers);
    };
    if !user.platform_admin {
        return Redirect::to("/vms").into_response();
    }
    let tab = if slug == "namespaces" {
        let mut all = Vec::new();
        for row in namespaces::list_all(&state.db).await.unwrap_or_default() {
            let role = namespaces::role_of(&state.db, &row.id, &user.user_id)
                .await
                .ok()
                .flatten();
            all.push(namespace_view(&state, &row, role).await);
        }
        AdminTab::Namespaces(all)
    } else {
        let mut users: Vec<UserView> = admin::user_summaries(&state)
            .await
            .unwrap_or_default()
            .into_iter()
            .map(|u| UserView {
                id: u.user_id.to_string(),
                via_config: state.namespaces.is_configured_admin(&u.email),
                email: u.email,
                platform_admin: u.platform_admin,
                owned: u.namespaces_owned,
                max_namespaces: u.max_namespaces.map(|n| n.to_string()).unwrap_or_default(),
                status: u.status,
                created: TimeView::new(u.created_at),
                is_self: u.user_id == user.user_id,
            })
            .collect();
        users.sort_by_key(|u| u.status != "pending");
        AdminTab::Users(users)
    };
    let settings = &state.namespaces;
    render(AdminPage {
        nav: nav_for(&state, &user, "admin").await,
        tab,
        policy: match settings.creation {
            CreationPolicy::Everyone => "Everyone",
            CreationPolicy::PlatformAdmins => "Platform admins",
        },
        default_allowance: match settings.creation {
            CreationPolicy::Everyone => settings.max_per_user.to_string(),
            CreationPolicy::PlatformAdmins => "0".to_string(),
        },
        default_quota: quota_text(&settings.default_quotas),
    })
}

pub async fn admin_index(State(state): State<AppState>, headers: HeaderMap) -> Response {
    admin_page(state, headers, "").await
}

pub async fn admin_namespaces(State(state): State<AppState>, headers: HeaderMap) -> Response {
    admin_page(state, headers, "namespaces").await
}

#[derive(Debug, Deserialize)]
pub struct UserForm {
    pub platform_admin: Option<String>,
    pub max_namespaces: Option<String>,
    pub status: Option<String>,
}

pub async fn admin_user_update(
    State(state): State<AppState>,
    meta: RequestMeta,
    headers: HeaderMap,
    Path(target): Path<String>,
    axum::Form(form): axum::Form<UserForm>,
) -> Response {
    let Some(user) = web_user(&state, &headers).await else {
        return login(&headers);
    };
    if !user.platform_admin {
        return redirect_or_hx(&headers, "/vms");
    }
    let admin = AdminCaller::User(user.identity());
    let result = async {
        let (target, email) = namespaces::user_by_key(&state.db, &target).await?;
        let platform_admin = match form.platform_admin.as_deref() {
            None => None,
            Some("true") => Some(true),
            Some("false") => Some(false),
            Some(other) => {
                return Err(ApiError::bad_request(format!(
                    "platform_admin must be true or false, not '{other}'"
                ))
                .into());
            }
        };
        let max_namespaces = match form.max_namespaces.as_deref().map(str::trim) {
            None => None,
            Some("") => Some(None),
            Some(raw) => Some(Some(raw.parse::<usize>().map_err(|_| {
                FormError::field(
                    "max_namespaces",
                    "Enter a whole number, or leave it empty for the default.",
                )
            })?)),
        };
        let status = match form.status.as_deref().map(str::trim) {
            None | Some("") => None,
            Some(raw) => Some(raw.to_string()),
        };
        let req = UpdateUserRequest {
            platform_admin,
            max_namespaces,
            status,
        };
        admin::apply_user_update(&state, &admin, &meta, target, &req).await?;
        Ok::<_, FormError>(email)
    }
    .await;
    match result {
        Ok(email) => done_at(&headers, &format!("{email} updated"), "/admin"),
        Err(err) => failed(&headers, err),
    }
}

pub async fn admin_user_delete(
    State(state): State<AppState>,
    meta: RequestMeta,
    headers: HeaderMap,
    Path(target): Path<String>,
) -> Response {
    let Some(user) = web_user(&state, &headers).await else {
        return login(&headers);
    };
    if !user.platform_admin {
        return redirect_or_hx(&headers, "/vms");
    }
    let admin = AdminCaller::User(user.identity());
    let result = async {
        let (target, email) = namespaces::user_by_key(&state.db, &target).await?;
        admin::apply_user_delete(&state, &admin, &meta, target).await?;
        Ok::<_, ApiError>(email)
    }
    .await;
    match result {
        Ok(email) => done_at(&headers, &format!("{email} deleted"), "/admin"),
        Err(err) => failed(&headers, err),
    }
}

#[cfg(test)]
mod tests {
    use axum::http::StatusCode;

    use crate::state::NamespaceSettings;
    use crate::testing::{
        call, json_req, panel_ajax, panel_register as register, panel_send as send,
    };

    #[tokio::test]
    async fn panel_manages_namespaces_end_to_end() {
        let (mut state, _guard) = crate::testing::test_state().await;
        state.namespaces = std::sync::Arc::new(NamespaceSettings {
            platform_admins: vec!["boss@example.com".into()],
            ..NamespaceSettings::default()
        });
        let app = crate::router(state.clone());
        let owner = register(&app, "owner@example.com").await;
        let mate = register(&app, "mate@example.com").await;
        let boss = register(&app, "boss@example.com").await;

        let page = send(&app, "GET", "/namespaces", &owner, "").await;
        assert_eq!(page.status, StatusCode::OK);
        assert!(page.text.contains("personal") && page.text.contains(">owner<"));
        assert!(
            !page.text.contains("href=\"/admin\""),
            "non-admins get no admin link"
        );

        let page = send(&app, "POST", "/namespaces", &owner, "name=Bad Name").await;
        assert!(
            page.text.contains("Invalid namespace name"),
            "errors are shown"
        );
        let page = send(&app, "POST", "/namespaces", &owner, "name=team").await;
        let detail = page.location.expect("redirect to the new namespace");
        let team_id = detail.trim_start_matches("/namespaces/").to_string();

        let page = send(
            &app,
            "POST",
            &format!("{detail}/members"),
            &owner,
            "email=nobody%40example.com&role=member",
        )
        .await;
        assert!(page.text.contains("nobody@example.com") && page.text.contains("register first"));
        let page = send(
            &app,
            "POST",
            &format!("{detail}/members"),
            &owner,
            "email=mate%40example.com&role=admin",
        )
        .await;
        assert!(page.status.is_redirection(), "{}", page.text);
        let page = send(&app, "GET", &detail, &owner, "").await;
        assert!(page.text.contains("mate@example.com"));
        let page = send(&app, "GET", &format!("{detail}/activity"), &owner, "").await;
        assert!(
            page.text.contains("namespace.member.add"),
            "owners see activity"
        );
        let page = send(&app, "GET", &format!("{detail}/settings"), &mate, "").await;
        assert_eq!(
            page.location.as_deref(),
            Some(detail.as_str()),
            "only owners get settings"
        );

        let page = send(
            &app,
            "POST",
            "/ns/switch",
            &mate,
            &format!("namespace={team_id}"),
        )
        .await;
        let ns_cookie = page
            .cookies
            .iter()
            .find(|c| c.starts_with("kletka_ns="))
            .expect("namespace cookie")
            .clone();
        let both = format!("{mate}; {ns_cookie}");
        let page = send(&app, "GET", "/vms", &both, "").await;
        assert!(page.text.contains("Create VM in team"), "{}", page.text);

        let page = send(&app, "POST", &format!("{detail}/delete"), &mate, "").await;
        assert!(
            page.text.to_lowercase().contains("needs the owner role"),
            "admins cannot delete"
        );

        let page = send(&app, "GET", "/admin", &owner, "").await;
        assert_eq!(page.location.as_deref(), Some("/vms"));
        let page = send(&app, "GET", "/admin", &boss, "").await;
        assert_eq!(page.status, StatusCode::OK);
        assert!(
            page.text.contains("owner@example.com")
                && page.text.contains("Set in KLETKA_PLATFORM_ADMINS")
        );

        let owner_id: (String,) =
            crate::db::query_as("SELECT id FROM users WHERE email = 'owner@example.com'")
                .fetch_one(&state.db)
                .await
                .unwrap();
        let page = send(
            &app,
            "POST",
            &format!("/admin/users/{}", owner_id.0),
            &boss,
            "max_namespaces=0",
        )
        .await;
        assert_eq!(page.location.as_deref(), Some("/admin"));
        let page = send(&app, "GET", "/namespaces", &owner, "").await;
        assert!(page.text.contains("not enabled for your account"));

        let page = send(
            &app,
            "POST",
            &format!("{detail}/quota"),
            &boss,
            "max_vms=3&max_vcpu=4&max_mem_mib=4096&max_disk_mib=20480",
        )
        .await;
        assert!(page.status.is_redirection(), "{}", page.text);
        let page = send(&app, "GET", &detail, &boss, "").await;
        assert!(
            page.text.contains("<b>0</b> / 3"),
            "quota visible on the namespace page"
        );
        let page = send(
            &app,
            "POST",
            &format!("{detail}/quota"),
            &owner,
            "max_vms=99&max_vcpu=1&max_mem_mib=1&max_disk_mib=1",
        )
        .await;
        assert_eq!(page.status, StatusCode::FORBIDDEN);

        let page = send(&app, "POST", &format!("{detail}/delete"), &owner, "").await;
        assert_eq!(page.location.as_deref(), Some("/namespaces"));
        let page = send(&app, "GET", "/vms", &both, "").await;
        assert!(
            page.text.contains("Create VM in mate"),
            "a dead namespace cookie falls back to personal"
        );
    }

    #[tokio::test]
    async fn admin_panel_shows_owners_and_deletes_users() {
        let (mut state, _guard) = crate::testing::test_state().await;
        state.namespaces = std::sync::Arc::new(NamespaceSettings {
            platform_admins: vec!["boss@example.com".into()],
            ..NamespaceSettings::default()
        });
        let app = crate::router(state.clone());
        let owner = register(&app, "owner@example.com").await;
        register(&app, "mate@example.com").await;
        let boss = register(&app, "boss@example.com").await;

        let page = send(&app, "POST", "/namespaces", &owner, "name=team").await;
        assert!(page.status.is_redirection(), "{}", page.text);

        let page = send(&app, "GET", "/admin/namespaces", &owner, "").await;
        assert_eq!(page.location.as_deref(), Some("/vms"));
        let page = send(&app, "GET", "/admin/namespaces", &boss, "").await;
        assert_eq!(page.status, StatusCode::OK);
        assert!(
            page.text.contains("owner@example.com"),
            "the owner column lists the owning user"
        );

        let user_id = |email: &'static str| {
            let state = state.clone();
            async move {
                let (id,): (String,) = crate::db::query_as("SELECT id FROM users WHERE email = ?")
                    .bind(email)
                    .fetch_one(&state.db)
                    .await
                    .unwrap();
                id
            }
        };
        let owner_id = user_id("owner@example.com").await;
        let mate_id = user_id("mate@example.com").await;
        let boss_id = user_id("boss@example.com").await;

        let page = send(
            &app,
            "POST",
            &format!("/admin/users/{boss_id}/delete"),
            &boss,
            "",
        )
        .await;
        assert!(
            page.text.contains("cannot delete your own account"),
            "{}",
            page.text
        );

        let page = send(
            &app,
            "POST",
            &format!("/admin/users/{owner_id}/delete"),
            &boss,
            "",
        )
        .await;
        assert!(page.text.contains("only owner"), "{}", page.text);

        let page = send(
            &app,
            "POST",
            &format!("/admin/users/{mate_id}/delete"),
            &boss,
            "",
        )
        .await;
        assert_eq!(page.location.as_deref(), Some("/admin"));
        let page = send(&app, "GET", "/admin", &boss, "").await;
        assert!(!page.text.contains("mate@example.com"), "{}", page.text);
        let (left,): (i64,) =
            crate::db::query_as("SELECT COUNT(*) FROM namespaces WHERE personal_user_id = ?")
                .bind(&mate_id)
                .fetch_one(&state.db)
                .await
                .unwrap();
        assert_eq!(left, 0, "the personal namespace cascades away");

        let (status, body) = call(
            app,
            json_req(
                "POST",
                "/v1/auth/login",
                None,
                serde_json::json!({"email": "mate@example.com", "password": "test-password-123"}),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    }

    #[tokio::test]
    async fn plain_members_see_the_namespace_but_cannot_change_it() {
        let (state, _guard) = crate::testing::test_state().await;
        let app = crate::router(state);
        let owner = register(&app, "owner@example.com").await;
        let member = register(&app, "member@example.com").await;
        let page = send(&app, "POST", "/namespaces", &owner, "name=team").await;
        let detail = page.location.expect("redirect to the new namespace");
        let add = "email=member%40example.com&role=member";
        send(&app, "POST", &format!("{detail}/members"), &owner, add).await;

        let page = send(&app, "GET", &detail, &member, "").await;
        assert_eq!(page.status, StatusCode::OK);
        assert!(page.text.contains("owner@example.com"));
        for hidden in [
            "add-member",
            "Change role",
            "/activity",
            "/settings",
            "/delete",
        ] {
            assert!(!page.text.contains(hidden), "{hidden}");
        }
        assert!(page.text.contains("Leave team?"), "members can leave");
        let page = send(&app, "GET", &format!("{detail}/activity"), &member, "").await;
        assert_eq!(page.location.as_deref(), Some(detail.as_str()));

        for (action, form) in [
            ("members", "email=owner%40example.com&role=owner"),
            ("rename", "name=mine"),
            ("delete", ""),
            (
                "quota",
                "max_vms=9&max_vcpu=9&max_mem_mib=9999&max_disk_mib=9999",
            ),
        ] {
            let page = send(&app, "POST", &format!("{detail}/{action}"), &member, form).await;
            assert_eq!(page.status, StatusCode::FORBIDDEN, "{action}");
        }
    }

    #[tokio::test]
    async fn script_submissions_get_plain_errors_and_redirect_headers() {
        let (state, _guard) = crate::testing::test_state().await;
        let app = crate::router(state);
        let owner = register(&app, "owner@example.com").await;
        let page = panel_ajax(&app, "/namespaces", &owner, "name=Bad Name").await;
        assert_eq!(page.status, StatusCode::BAD_REQUEST);
        assert_eq!(page.header("x-field"), Some("name"));
        assert!(
            page.text.starts_with("Invalid namespace name"),
            "{}",
            page.text
        );
        assert!(!page.text.contains('<'));

        let page = panel_ajax(&app, "/namespaces", &owner, "name=team").await;
        assert_eq!(page.status, StatusCode::OK);
        let to = page.header("hx-redirect").unwrap();
        assert!(to.starts_with("/namespaces/"), "{to}");
        assert_eq!(
            page.header("hx-trigger"),
            Some(r#"{"toast":"Namespace team created"}"#)
        );
    }
}
