use axum::Json;
use axum::extract::State;
use kletka_types::ImageInfo;

use crate::auth::UserContext;
use crate::error::ApiResult;
use crate::routes::web::list_images;
use crate::state::AppState;

pub async fn list(
    State(state): State<AppState>,
    _user: UserContext,
) -> ApiResult<Json<Vec<ImageInfo>>> {
    Ok(Json(list_images(&state).await))
}
