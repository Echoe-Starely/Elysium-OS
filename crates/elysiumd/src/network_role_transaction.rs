use serde::{Deserialize, Serialize};
use std::fmt;

pub const MIN_CONFIRMATION_WINDOW_SECONDS: u64 = 10;
pub const MAX_CONFIRMATION_WINDOW_SECONDS: u64 = 300;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum NetworkRoleTransactionState {
    Prepared,
    AwaitingConfirmation,
    Committed,
    RollbackRequired,
    RolledBack,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetworkRoleTransactionAction {
    ApplyCandidate,
    AwaitConfirmation { deadline_epoch_seconds: u64 },
    CommitCandidate,
    RestorePrevious,
    None,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NetworkRoleTransaction {
    pub transaction_id: String,
    pub previous_config_sha256: String,
    pub candidate_config_sha256: String,
    pub confirmation_window_seconds: u64,
    pub confirmation_deadline_epoch_seconds: Option<u64>,
    pub state: NetworkRoleTransactionState,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetworkRoleTransactionError {
    EmptyTransactionId,
    InvalidSha256(&'static str),
    IdenticalConfigurations,
    InvalidConfirmationWindow(u64),
    InvalidDeadlineForState(NetworkRoleTransactionState),
    ClockOverflow,
    InvalidTransition {
        operation: &'static str,
        state: NetworkRoleTransactionState,
    },
}

impl fmt::Display for NetworkRoleTransactionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyTransactionId => formatter.write_str("transaction ID must not be empty"),
            Self::InvalidSha256(field) => write!(formatter, "{field} must be a lowercase SHA-256"),
            Self::IdenticalConfigurations => {
                formatter.write_str("candidate configuration must differ from the previous one")
            }
            Self::InvalidConfirmationWindow(seconds) => write!(
                formatter,
                "confirmation window {seconds}s is outside the supported range"
            ),
            Self::InvalidDeadlineForState(state) => {
                write!(formatter, "confirmation deadline is invalid for {state:?}")
            }
            Self::ClockOverflow => {
                formatter.write_str("confirmation deadline overflowed the clock")
            }
            Self::InvalidTransition { operation, state } => {
                write!(
                    formatter,
                    "cannot {operation} while transaction is {state:?}"
                )
            }
        }
    }
}

impl std::error::Error for NetworkRoleTransactionError {}

impl NetworkRoleTransaction {
    pub fn prepare(
        transaction_id: impl Into<String>,
        previous_config_sha256: impl Into<String>,
        candidate_config_sha256: impl Into<String>,
        confirmation_window_seconds: u64,
    ) -> Result<Self, NetworkRoleTransactionError> {
        let transaction_id = transaction_id.into();
        let previous_config_sha256 = previous_config_sha256.into();
        let candidate_config_sha256 = candidate_config_sha256.into();
        if transaction_id.trim().is_empty() {
            return Err(NetworkRoleTransactionError::EmptyTransactionId);
        }
        if !is_lowercase_sha256(&previous_config_sha256) {
            return Err(NetworkRoleTransactionError::InvalidSha256(
                "previous configuration hash",
            ));
        }
        if !is_lowercase_sha256(&candidate_config_sha256) {
            return Err(NetworkRoleTransactionError::InvalidSha256(
                "candidate configuration hash",
            ));
        }
        if previous_config_sha256 == candidate_config_sha256 {
            return Err(NetworkRoleTransactionError::IdenticalConfigurations);
        }
        if !(MIN_CONFIRMATION_WINDOW_SECONDS..=MAX_CONFIRMATION_WINDOW_SECONDS)
            .contains(&confirmation_window_seconds)
        {
            return Err(NetworkRoleTransactionError::InvalidConfirmationWindow(
                confirmation_window_seconds,
            ));
        }
        Ok(Self {
            transaction_id,
            previous_config_sha256,
            candidate_config_sha256,
            confirmation_window_seconds,
            confirmation_deadline_epoch_seconds: None,
            state: NetworkRoleTransactionState::Prepared,
        })
    }

    pub fn validate_snapshot(&self) -> Result<(), NetworkRoleTransactionError> {
        if self.transaction_id.trim().is_empty() {
            return Err(NetworkRoleTransactionError::EmptyTransactionId);
        }
        if !is_lowercase_sha256(&self.previous_config_sha256) {
            return Err(NetworkRoleTransactionError::InvalidSha256(
                "previous configuration hash",
            ));
        }
        if !is_lowercase_sha256(&self.candidate_config_sha256) {
            return Err(NetworkRoleTransactionError::InvalidSha256(
                "candidate configuration hash",
            ));
        }
        if self.previous_config_sha256 == self.candidate_config_sha256 {
            return Err(NetworkRoleTransactionError::IdenticalConfigurations);
        }
        if !(MIN_CONFIRMATION_WINDOW_SECONDS..=MAX_CONFIRMATION_WINDOW_SECONDS)
            .contains(&self.confirmation_window_seconds)
        {
            return Err(NetworkRoleTransactionError::InvalidConfirmationWindow(
                self.confirmation_window_seconds,
            ));
        }
        let deadline_is_valid = match self.state {
            NetworkRoleTransactionState::Prepared => {
                self.confirmation_deadline_epoch_seconds.is_none()
            }
            NetworkRoleTransactionState::AwaitingConfirmation
            | NetworkRoleTransactionState::Committed => {
                self.confirmation_deadline_epoch_seconds.is_some()
            }
            NetworkRoleTransactionState::RollbackRequired
            | NetworkRoleTransactionState::RolledBack => true,
        };
        if !deadline_is_valid {
            return Err(NetworkRoleTransactionError::InvalidDeadlineForState(
                self.state,
            ));
        }
        Ok(())
    }

    pub fn next_action(&self) -> NetworkRoleTransactionAction {
        match self.state {
            NetworkRoleTransactionState::Prepared => NetworkRoleTransactionAction::ApplyCandidate,
            NetworkRoleTransactionState::AwaitingConfirmation => {
                NetworkRoleTransactionAction::AwaitConfirmation {
                    deadline_epoch_seconds: self
                        .confirmation_deadline_epoch_seconds
                        .expect("awaiting confirmation always has a deadline"),
                }
            }
            NetworkRoleTransactionState::RollbackRequired => {
                NetworkRoleTransactionAction::RestorePrevious
            }
            NetworkRoleTransactionState::Committed | NetworkRoleTransactionState::RolledBack => {
                NetworkRoleTransactionAction::None
            }
        }
    }

    pub fn mark_candidate_applied(
        &mut self,
        now_epoch_seconds: u64,
    ) -> Result<NetworkRoleTransactionAction, NetworkRoleTransactionError> {
        self.require_state(
            "mark candidate applied",
            NetworkRoleTransactionState::Prepared,
        )?;
        let deadline = now_epoch_seconds
            .checked_add(self.confirmation_window_seconds)
            .ok_or(NetworkRoleTransactionError::ClockOverflow)?;
        self.confirmation_deadline_epoch_seconds = Some(deadline);
        self.state = NetworkRoleTransactionState::AwaitingConfirmation;
        Ok(NetworkRoleTransactionAction::AwaitConfirmation {
            deadline_epoch_seconds: deadline,
        })
    }

    pub fn confirm(
        &mut self,
        now_epoch_seconds: u64,
    ) -> Result<NetworkRoleTransactionAction, NetworkRoleTransactionError> {
        self.require_state(
            "confirm candidate",
            NetworkRoleTransactionState::AwaitingConfirmation,
        )?;
        let deadline = self
            .confirmation_deadline_epoch_seconds
            .expect("awaiting confirmation always has a deadline");
        if now_epoch_seconds > deadline {
            self.state = NetworkRoleTransactionState::RollbackRequired;
            return Ok(NetworkRoleTransactionAction::RestorePrevious);
        }
        self.state = NetworkRoleTransactionState::Committed;
        Ok(NetworkRoleTransactionAction::CommitCandidate)
    }

    pub fn evaluate_deadline(
        &mut self,
        now_epoch_seconds: u64,
    ) -> Result<NetworkRoleTransactionAction, NetworkRoleTransactionError> {
        self.require_state(
            "evaluate deadline",
            NetworkRoleTransactionState::AwaitingConfirmation,
        )?;
        let deadline = self
            .confirmation_deadline_epoch_seconds
            .expect("awaiting confirmation always has a deadline");
        if now_epoch_seconds <= deadline {
            return Ok(NetworkRoleTransactionAction::AwaitConfirmation {
                deadline_epoch_seconds: deadline,
            });
        }
        self.state = NetworkRoleTransactionState::RollbackRequired;
        Ok(NetworkRoleTransactionAction::RestorePrevious)
    }

    pub fn request_rollback(
        &mut self,
    ) -> Result<NetworkRoleTransactionAction, NetworkRoleTransactionError> {
        self.require_state(
            "request rollback",
            NetworkRoleTransactionState::AwaitingConfirmation,
        )?;
        self.state = NetworkRoleTransactionState::RollbackRequired;
        Ok(NetworkRoleTransactionAction::RestorePrevious)
    }

    pub fn recover_after_restart(&mut self) -> NetworkRoleTransactionAction {
        match self.state {
            NetworkRoleTransactionState::Prepared
            | NetworkRoleTransactionState::AwaitingConfirmation
            | NetworkRoleTransactionState::RollbackRequired => {
                self.state = NetworkRoleTransactionState::RollbackRequired;
                NetworkRoleTransactionAction::RestorePrevious
            }
            NetworkRoleTransactionState::Committed | NetworkRoleTransactionState::RolledBack => {
                NetworkRoleTransactionAction::None
            }
        }
    }

    pub fn mark_rollback_complete(
        &mut self,
    ) -> Result<NetworkRoleTransactionAction, NetworkRoleTransactionError> {
        self.require_state(
            "mark rollback complete",
            NetworkRoleTransactionState::RollbackRequired,
        )?;
        self.state = NetworkRoleTransactionState::RolledBack;
        Ok(NetworkRoleTransactionAction::None)
    }

    fn require_state(
        &self,
        operation: &'static str,
        expected: NetworkRoleTransactionState,
    ) -> Result<(), NetworkRoleTransactionError> {
        if self.state == expected {
            Ok(())
        } else {
            Err(NetworkRoleTransactionError::InvalidTransition {
                operation,
                state: self.state,
            })
        }
    }
}

fn is_lowercase_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn transaction() -> NetworkRoleTransaction {
        NetworkRoleTransaction::prepare("network-role-1", "a".repeat(64), "b".repeat(64), 60)
            .expect("prepare transaction")
    }

    #[test]
    fn candidate_must_be_applied_before_confirmation() {
        let mut transaction = transaction();
        assert_eq!(
            transaction.next_action(),
            NetworkRoleTransactionAction::ApplyCandidate
        );
        assert!(matches!(
            transaction.confirm(100),
            Err(NetworkRoleTransactionError::InvalidTransition { .. })
        ));

        assert_eq!(
            transaction.mark_candidate_applied(100),
            Ok(NetworkRoleTransactionAction::AwaitConfirmation {
                deadline_epoch_seconds: 160
            })
        );
        assert_eq!(
            transaction.confirm(160),
            Ok(NetworkRoleTransactionAction::CommitCandidate)
        );
        assert_eq!(transaction.state, NetworkRoleTransactionState::Committed);
    }

    #[test]
    fn expired_confirmation_requires_rollback() {
        let mut transaction = transaction();
        transaction
            .mark_candidate_applied(100)
            .expect("mark candidate applied");

        assert_eq!(
            transaction.evaluate_deadline(160),
            Ok(NetworkRoleTransactionAction::AwaitConfirmation {
                deadline_epoch_seconds: 160
            })
        );
        assert_eq!(
            transaction.evaluate_deadline(161),
            Ok(NetworkRoleTransactionAction::RestorePrevious)
        );
        assert_eq!(
            transaction.mark_rollback_complete(),
            Ok(NetworkRoleTransactionAction::None)
        );
        assert_eq!(transaction.state, NetworkRoleTransactionState::RolledBack);
    }

    #[test]
    fn late_confirmation_fails_closed_to_rollback() {
        let mut transaction = transaction();
        transaction
            .mark_candidate_applied(100)
            .expect("mark candidate applied");

        assert_eq!(
            transaction.confirm(161),
            Ok(NetworkRoleTransactionAction::RestorePrevious)
        );
        assert_eq!(
            transaction.state,
            NetworkRoleTransactionState::RollbackRequired
        );
    }

    #[test]
    fn restart_rolls_back_every_unconfirmed_state() {
        let mut prepared = transaction();
        assert_eq!(
            prepared.recover_after_restart(),
            NetworkRoleTransactionAction::RestorePrevious
        );

        let mut awaiting = transaction();
        awaiting
            .mark_candidate_applied(100)
            .expect("mark candidate applied");
        assert_eq!(
            awaiting.recover_after_restart(),
            NetworkRoleTransactionAction::RestorePrevious
        );

        let mut committed = transaction();
        committed
            .mark_candidate_applied(100)
            .expect("mark candidate applied");
        committed.confirm(120).expect("confirm transaction");
        assert_eq!(
            committed.recover_after_restart(),
            NetworkRoleTransactionAction::None
        );
    }

    #[test]
    fn user_can_undo_an_applied_candidate_before_it_is_saved() {
        let mut transaction = transaction();
        transaction
            .mark_candidate_applied(100)
            .expect("mark candidate applied");

        assert_eq!(
            transaction.request_rollback(),
            Ok(NetworkRoleTransactionAction::RestorePrevious)
        );
        assert_eq!(
            transaction.state,
            NetworkRoleTransactionState::RollbackRequired
        );
        assert!(transaction.request_rollback().is_err());
    }

    #[test]
    fn malformed_or_noop_transactions_are_rejected() {
        assert!(matches!(
            NetworkRoleTransaction::prepare("", "a".repeat(64), "b".repeat(64), 60),
            Err(NetworkRoleTransactionError::EmptyTransactionId)
        ));
        assert!(matches!(
            NetworkRoleTransaction::prepare("id", "A".repeat(64), "b".repeat(64), 60),
            Err(NetworkRoleTransactionError::InvalidSha256(_))
        ));
        assert!(matches!(
            NetworkRoleTransaction::prepare("id", "a".repeat(64), "a".repeat(64), 60),
            Err(NetworkRoleTransactionError::IdenticalConfigurations)
        ));
        assert!(matches!(
            NetworkRoleTransaction::prepare("id", "a".repeat(64), "b".repeat(64), 9),
            Err(NetworkRoleTransactionError::InvalidConfirmationWindow(9))
        ));
    }
}
