//! The ways to sign in that a setting of the installation switches off and on, with the command line:
//! what switching does to both of them, and its entry in the security record. What is of one only is in
//! [`crate::local_sign_in`] and [`crate::email_link`].

use sqlx::{PgConnection, PgPool, Postgres, Transaction};

use crate::auth::{self, OpenedWith, SessionLimits, SessionStore};
use crate::error::Result;
use crate::security_record::{self, Concerned, Recording, What};

#[derive(Clone, Copy)]
pub enum WayToSignIn {
    /// Agents', with a local password.
    Local,
    /// Requesters', to the portal, with a link sent by e-mail.
    PortalEmailLink,
}

impl WayToSignIn {
    /// Whether it is on, with the settings held until the transaction ends: sign-ins under way finish
    /// first, and none starts until then.
    pub async fn hold(self, tx: &mut PgConnection) -> sqlx::Result<bool> {
        let held = match self {
            WayToSignIn::Local => "SELECT local_sign_in FROM installation_settings FOR UPDATE",
            WayToSignIn::PortalEmailLink => {
                "SELECT portal_email_link FROM installation_settings FOR UPDATE"
            }
        };
        sqlx::query_scalar(held).fetch_one(tx).await
    }

    async fn set(self, tx: &mut PgConnection, on: bool) -> sqlx::Result<()> {
        let set = match self {
            WayToSignIn::Local => "UPDATE installation_settings SET local_sign_in = $1",
            WayToSignIn::PortalEmailLink => {
                "UPDATE installation_settings SET portal_email_link = $1"
            }
        };
        sqlx::query(set).bind(on).execute(tx).await?;
        Ok(())
    }

    fn switched(self, on: bool) -> What<'static> {
        match self {
            WayToSignIn::Local => What::LocalSignInSwitched { on },
            WayToSignIn::PortalEmailLink => What::PortalEmailLinkSwitched { on },
        }
    }

    fn sessions_ended(self, ended: i64) -> What<'static> {
        match self {
            WayToSignIn::Local => What::LocalSignInSessionsEnded(ended),
            WayToSignIn::PortalEmailLink => What::PortalEmailLinkSessionsEnded(ended),
        }
    }

    fn concerned(self) -> Concerned {
        match self {
            WayToSignIn::Local => Concerned::LocalSignIn,
            WayToSignIn::PortalEmailLink => Concerned::PortalEmailLink,
        }
    }

    /// Ends every session opened this way. Returns how many were still open by `limits`: the others had
    /// ended on their own. The links not yet followed are void first, with their e-mail if still queued,
    /// so that one being followed at the same moment either opens nothing or opens its session before
    /// the sessions are ended.
    async fn end_sessions(
        self,
        tx: &mut PgConnection,
        limits: &SessionLimits,
    ) -> sqlx::Result<i64> {
        let (store, opened_with) = match self {
            WayToSignIn::Local => {
                crate::sign_in_under_way::end_all(&mut *tx).await?;
                (SessionStore::Agents, OpenedWith::Password)
            }
            WayToSignIn::PortalEmailLink => {
                sqlx::query("DELETE FROM portal_sign_in_links")
                    .execute(&mut *tx)
                    .await?;
                (SessionStore::Requesters, OpenedWith::EmailLink)
            }
        };
        auth::end_all_opened_with(tx, store, opened_with, limits).await
    }

    /// Switches it on, and says so in the security record; where it is on already nothing is done.
    pub async fn switch_on(self, db: &PgPool, recording: Recording<'_>) -> Result<()> {
        let mut tx = db.begin().await?;
        if self.hold(&mut tx).await? {
            return Ok(());
        }
        self.set(&mut tx, true).await?;
        let what = self.switched(true);
        let entry = security_record::write(&mut *tx, recording, what, &self.concerned()).await?;
        tx.commit().await?;
        entry.log();
        Ok(())
    }

    /// Switches it off, which ends the sessions opened this way, and says so in the security record;
    /// where it is off already, as [`WayToSignIn::end_those_left`]. Returns how many still open by
    /// `limits` ended.
    pub async fn switch_off(
        self,
        db: &PgPool,
        recording: Recording<'_>,
        limits: &SessionLimits,
    ) -> Result<i64> {
        let mut tx = db.begin().await?;
        if !self.hold(&mut tx).await? {
            return self.end_those_left(tx, recording, limits).await;
        }
        // Before the setting changes, whose trigger would end agents' too without saying how many.
        let ended = self.end_sessions(&mut tx, limits).await?;
        self.set(&mut tx, false).await?;
        let what = self.switched(false);
        let entry = security_record::write(&mut *tx, recording, what, &self.concerned()).await?;
        tx.commit().await?;
        entry.log();
        Ok(ended)
    }

    /// Ends, in `tx`, which holds the settings and is committed, the sessions still there that were
    /// opened this way, while it is off. How many of them were still open by `limits` is returned and in
    /// the security record, which has no entry when none was.
    pub async fn end_those_left(
        self,
        mut tx: Transaction<'_, Postgres>,
        recording: Recording<'_>,
        limits: &SessionLimits,
    ) -> Result<i64> {
        let ended = self.end_sessions(&mut tx, limits).await?;
        let entry = if ended > 0 {
            let what = self.sessions_ended(ended);
            Some(security_record::write(&mut *tx, recording, what, &self.concerned()).await?)
        } else {
            None
        };
        tx.commit().await?;
        security_record::log(entry);
        Ok(ended)
    }
}
