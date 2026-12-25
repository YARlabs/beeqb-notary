use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use serde_json::Value;

#[derive(Debug, Serialize)]
pub struct ErrorBody {
    pub code: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action_required: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<Value>,
}

#[derive(Debug, Serialize)]
pub struct ErrorEnvelope {
    pub error: ErrorBody,
}

#[derive(Debug, Clone)]
pub struct ApiError {
    pub status: StatusCode,
    pub code: String,
    pub message: String,
    pub action_required: Option<String>,
    pub details: Option<Value>,
}

impl ApiError {
    pub fn new(status: StatusCode, code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            status,
            code: code.into(),
            message: message.into(),
            action_required: None,
            details: None,
        }
    }

    pub fn with_action(mut self, action: impl Into<String>) -> Self {
        self.action_required = Some(action.into());
        self
    }

    pub fn with_details(mut self, details: Value) -> Self {
        self.details = Some(details);
        self
    }

    pub fn bad_request(code: &str, msg: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, code, msg)
    }

    pub fn unauthorized(code: &str, msg: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, code, msg)
    }

    pub fn forbidden(code: &str, msg: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, code, msg)
    }

    pub fn not_found(code: &str, msg: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, code, msg)
    }

    pub fn conflict(code: &str, msg: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, code, msg)
    }

    pub fn needs_human(msg: impl Into<String>, details: Value) -> Self {
        Self::new(StatusCode::UNPROCESSABLE_ENTITY, "needs_human", msg)
            .with_action("needs_human")
            .with_details(details)
    }

    pub fn mandate_exceeded(msg: impl Into<String>, details: Value) -> Self {
        Self::new(StatusCode::UNPROCESSABLE_ENTITY, "mandate_exceeded", msg).with_details(details)
    }

    pub fn rate_limited() -> Self {
        Self::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "Rate limit exceeded",
        )
    }

    /// A temporary fault; the caller may retry.
    pub fn unavailable(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::SERVICE_UNAVAILABLE, "unavailable", msg)
    }

    /// A fault of the server. The message goes to the server log, not to the caller.
    pub fn internal(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, "internal_error", msg)
    }
}

impl IntoResponse for ApiError {
    fn into_response(mut self) -> Response {
        if self.status == StatusCode::INTERNAL_SERVER_ERROR {
            let error_id = uuid::Uuid::new_v4().to_string();
            tracing::error!(error_id, error = %self.message, "request failed");
            self.message = "Internal error; the server log has the details".into();
            self.details = Some(serde_json::json!({ "error_id": error_id }));
        }
        let body = ErrorEnvelope {
            error: ErrorBody {
                code: self.code,
                message: self.message,
                action_required: self.action_required,
                details: self.details,
            },
        };
        (self.status, Json(body)).into_response()
    }
}

impl From<notary_core::CoreError> for ApiError {
    fn from(e: notary_core::CoreError) -> Self {
        match e {
            notary_core::CoreError::Canonicalization(m) => {
                Self::bad_request("invalid_canonical_json", m)
            }
            notary_core::CoreError::InvalidHash(m) | notary_core::CoreError::InvalidKey(m) => {
                Self::bad_request("invalid_hash", m)
            }
            notary_core::CoreError::InvalidSignature(m) => {
                Self::unauthorized("invalid_signature", m)
            }
            notary_core::CoreError::InvalidMandate(m) => Self::forbidden("scope_denied", m),
            notary_core::CoreError::InvalidCommitment(m) => {
                Self::bad_request("invalid_commitment", m)
            }
            other => Self::bad_request("invalid_request", other.to_string()),
        }
    }
}

impl From<sqlx::Error> for ApiError {
    fn from(e: sqlx::Error) -> Self {
        match e {
            sqlx::Error::PoolTimedOut | sqlx::Error::PoolClosed | sqlx::Error::Io(_) => {
                tracing::error!(error = %e, "database unavailable");
                Self::unavailable("The database is unavailable; retry later")
            }
            e => Self::internal(format!("database error: {e}")),
        }
    }
}
