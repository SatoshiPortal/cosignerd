use axum::extract::rejection::{BytesRejection, JsonRejection};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};

use snot_protocol::protocol::ErrorResponse;
use snot_protocol::sighash::DataError;

use crate::auth::AuthError;
use crate::session::SessionError;
use crate::store::StoreError;

/// Every error the API answers.
pub struct Error(pub(super) StatusCode, pub(super) String);

impl From<StoreError> for Error {
	fn from(e: StoreError) -> Self {
		let status = match &e {
			StoreError::NotFound => StatusCode::NOT_FOUND,
			StoreError::Full => StatusCode::SERVICE_UNAVAILABLE,
			StoreError::Session(s) => match s {
				SessionError::Finished => StatusCode::CONFLICT,
				SessionError::NonceCount { .. } => StatusCode::BAD_REQUEST,
				SessionError::InvalidData(_) => StatusCode::BAD_REQUEST,
				SessionError::InvalidCosign(_) => StatusCode::BAD_REQUEST,
				SessionError::Poisoned => StatusCode::INTERNAL_SERVER_ERROR,
			},
			StoreError::Db(db) => {
				// What the database said is for the log. It can name hosts, users and tables.
				tracing::error!("database: {}", db);
				return Error(StatusCode::INTERNAL_SERVER_ERROR, "database error".into());
			},
		};
		Error(status, e.to_string())
	}
}

impl From<DataError> for Error {
	fn from(e: DataError) -> Self {
		Error(StatusCode::BAD_REQUEST, e.to_string())
	}
}

impl From<AuthError> for Error {
	fn from(e: AuthError) -> Self {
		let status = match e {
			AuthError::NotAllowed(_) => StatusCode::FORBIDDEN,
			_ => StatusCode::UNAUTHORIZED,
		};
		Error(status, e.to_string())
	}
}

impl From<BytesRejection> for Error {
	fn from(e: BytesRejection) -> Self {
		let status = if e.status() == StatusCode::PAYLOAD_TOO_LARGE {
			StatusCode::PAYLOAD_TOO_LARGE
		} else {
			StatusCode::BAD_REQUEST
		};
		Error(status, e.body_text())
	}
}

impl From<JsonRejection> for Error {
	fn from(e: JsonRejection) -> Self {
		let status = if e.status() == StatusCode::PAYLOAD_TOO_LARGE {
			StatusCode::PAYLOAD_TOO_LARGE
		} else {
			StatusCode::BAD_REQUEST
		};
		Error(status, e.body_text())
	}
}

impl IntoResponse for Error {
	fn into_response(self) -> Response {
		(self.0, axum::Json(ErrorResponse { message: self.1 })).into_response()
	}
}

#[cfg(test)]
mod test {
	use super::*;
	use crate::db::DbError;

	#[test]
	fn what_the_database_said_stays_in_the_log() {
		let secret = "password authentication failed for user \"snot\" at db.internal:5432";
		let db = DbError::Json(serde::de::Error::custom(secret));
		assert!(db.to_string().contains("db.internal"));
		let Error(status, message) = StoreError::Db(db).into();
		assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
		assert_eq!(message, "database error");
	}

	#[test]
	fn what_a_caller_got_wrong_is_told() {
		let Error(status, message) = StoreError::NotFound.into();
		assert_eq!((status, message.as_str()), (StatusCode::NOT_FOUND, "unknown session"));
		let Error(status, _) = StoreError::Full.into();
		assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
		let Error(status, _) = StoreError::Session(SessionError::Finished).into();
		assert_eq!(status, StatusCode::CONFLICT);
		let Error(status, message) =
			StoreError::Session(SessionError::NonceCount { got: 0, max: 5 }).into();
		assert_eq!(status, StatusCode::BAD_REQUEST);
		assert!(message.contains("between 1 and 5"), "{}", message);
	}
}
