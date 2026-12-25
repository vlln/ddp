use thiserror::Error;

/// Structured error codes aligned with Spec 01–05.
#[derive(Debug, Error)]
pub enum DdpError {
    #[error("NOT_INITIALIZED: {0}")]
    NotInitialized(String),

    #[error("NOT_STARTED: {0}")]
    NotStarted(String),

    #[error("WRONG_ROOT: {0}")]
    WrongRoot(String),

    #[error("KEY_MISSING: {0}")]
    KeyMissing(String),

    #[error("LAYER1_REFUSAL: {0}")]
    Layer1(String),

    #[error("LAYER2_REFUSAL: {0}")]
    Layer2(String),

    #[error("LAYER3_REFUSAL ({code}): {hint}")]
    Layer3 { code: String, hint: String },

    #[error("IDEMPOTENCY_CONFLICT: {0}")]
    IdempotencyConflict(String),

    #[error("FENCE_IN_PROGRESS: {0}")]
    FenceInProgress(String),

    #[error("FENCE_UNCERTAIN: {0}")]
    FenceUncertain(String),

    #[error("DB_BUSY: {0}")]
    DbBusy(String),

    #[error("EXEC_ERROR: {0}")]
    ExecError(String),

    #[error("UNPACK_ERROR: {0}")]
    UnpackError(String),

    #[error("IO_ERROR: {0}")]
    Io(#[from] std::io::Error),

    #[error("SQLITE_ERROR: {0}")]
    Sqlite(#[from] rusqlite::Error),

    #[error("INVALID_INPUT: {0}")]
    InvalidInput(String),
}

impl DdpError {
    pub fn code(&self) -> &'static str {
        match self {
            DdpError::NotInitialized(_) => "NOT_INITIALIZED",
            DdpError::NotStarted(_) => "NOT_STARTED",
            DdpError::WrongRoot(_) => "WRONG_ROOT",
            DdpError::KeyMissing(_) => "KEY_MISSING",
            DdpError::Layer1(_) => "LAYER1_REFUSAL",
            DdpError::Layer2(_) => "LAYER2_REFUSAL",
            DdpError::Layer3 { .. } => "LAYER3_REFUSAL",
            DdpError::IdempotencyConflict(_) => "IDEMPOTENCY_CONFLICT",
            DdpError::FenceInProgress(_) => "FENCE_IN_PROGRESS",
            DdpError::FenceUncertain(_) => "FENCE_UNCERTAIN",
            DdpError::DbBusy(_) => "DB_BUSY",
            DdpError::ExecError(_) => "EXEC_ERROR",
            DdpError::UnpackError(_) => "UNPACK_ERROR",
            DdpError::Io(_) => "IO_ERROR",
            DdpError::Sqlite(_) => "SQLITE_ERROR",
            DdpError::InvalidInput(_) => "INVALID_INPUT",
        }
    }
}

pub type Result<T> = std::result::Result<T, DdpError>;
