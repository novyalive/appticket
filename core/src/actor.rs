//! Who changes access or signs in or out, and from where. Every function that changes what agents or
//! add-ons may do takes an [`Actor`]: agents, their passwords and identities, roles, customer access,
//! add-ons, whether local sign-in and the portal's e-mail link are on, and figures per agent; so does
//! every one that changes a setting of the installation, a customer, a requester, a site, an asset or a
//! service. So do those that sign an agent in or out, also
//! when the attempt fails, and the entries of the activity record say who it is.

use std::net::IpAddr;

use uuid::Uuid;

use crate::auth::{self, SignedIn};
use crate::error::{Error, Result};
use crate::roles::Grant;

/// Who makes a change of access, or signs in or out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Who {
    Agent(Uuid),
    /// Whoever runs the server, with an `hd` command.
    CommandLine,
    /// The core itself: no agent is signed in and no command was given.
    Core,
    /// Nobody known: whoever tries to sign in, until they do.
    Nobody,
    /// An add-on, on itself, with its token.
    Addon,
}

/// Who makes a change of access, or signs in or out, with what they are allowed and the address they
/// ask from. There is no default: each way to make one says who acts. An agent's customer access is
/// not in it (ADR 0012): the caller checks it.
#[derive(Debug, Clone)]
pub struct Actor {
    who: Who,
    grant: Grant,
    address: Option<IpAddr>,
    /// The hash of the token of the session an agent acts from.
    session: Option<Vec<u8>>,
}

impl Actor {
    /// The agent who made a request, which came from `address`. A route gets it from
    /// `http::ActingAgent`.
    pub fn agent(agent: &SignedIn, address: IpAddr) -> Actor {
        Actor {
            who: Who::Agent(agent.id),
            grant: agent.grant.clone(),
            address: Some(address),
            session: Some(auth::token_hash(&agent.token)),
        }
    }

    /// An `hd` command, which may do everything and comes from no address.
    pub fn command_line() -> Actor {
        Actor {
            who: Who::CommandLine,
            grant: Grant::command_line(),
            address: None,
            session: None,
        }
    }

    /// The core by itself, such as when it starts. No role limits it, as none limits the command
    /// line.
    pub fn core() -> Actor {
        Actor {
            who: Who::Core,
            ..Actor::command_line()
        }
    }

    /// The core by itself, on a request from `address` that no agent is signed in with: a sign-in
    /// through the identity provider, which links an agent or makes one before anybody is signed in.
    /// Allowed nothing: such a sign-in follows its own rules, not a role's.
    pub fn core_on_request(address: IpAddr) -> Actor {
        Actor {
            who: Who::Core,
            grant: Grant::nothing(),
            address: Some(address),
            session: None,
        }
    }

    /// Whoever tries to sign in from `address`, whom nobody knows until they do. Allowed nothing.
    pub fn nobody(address: impl Into<Option<IpAddr>>) -> Actor {
        Actor {
            who: Who::Nobody,
            grant: Grant::nothing(),
            address: address.into(),
            session: None,
        }
    }

    /// An add-on that changes something of its own from `address`, with its token. Allowed nothing: what it
    /// may do is for its scopes to say.
    pub fn addon(address: impl Into<Option<IpAddr>>) -> Actor {
        Actor {
            who: Who::Addon,
            grant: Grant::nothing(),
            address: address.into(),
            session: None,
        }
    }

    /// `agent`, whose session is what the same request opens or ends. Allowed nothing: signing in
    /// and out asks nothing of a role.
    pub fn as_agent(&self, agent: Uuid) -> Actor {
        Actor {
            who: Who::Agent(agent),
            grant: Grant::nothing(),
            address: self.address,
            session: None,
        }
    }

    /// The agent `id`, allowed what `grant` says, from an address of the documentation and no session.
    #[cfg(test)]
    pub fn for_tests(id: Uuid, grant: Grant) -> Actor {
        Actor {
            who: Who::Agent(id),
            grant,
            address: Some(IpAddr::from([192, 0, 2, 1])),
            session: None,
        }
    }

    pub fn who(&self) -> Who {
        self.who
    }

    /// The agent who acts, if one does.
    pub fn agent_id(&self) -> Option<Uuid> {
        match self.who {
            Who::Agent(id) => Some(id),
            Who::CommandLine | Who::Core | Who::Nobody | Who::Addon => None,
        }
    }

    /// What whoever acts is allowed.
    pub fn grant(&self) -> &Grant {
        &self.grant
    }

    /// The address the request came from, as the sign-in limits see it; none for what no request
    /// asked for.
    pub fn address(&self) -> Option<IpAddr> {
        self.address
    }

    /// The hash of the token of the session the agent asks from; none for whoever is no agent signed in
    /// already.
    pub fn session(&self) -> Option<&[u8]> {
        self.session.as_deref()
    }

    /// Whether it is `agent` who acts, for the rules on acting on oneself.
    pub fn is(&self, agent: Uuid) -> bool {
        self.who == Who::Agent(agent)
    }

    /// The agent who acts, for `what` only an agent can do: it is about themselves, or is kept with
    /// who did it.
    pub fn require_agent(&self, what: &str) -> Result<Uuid> {
        self.agent_id()
            .ok_or_else(|| Error::Forbidden(format!("only an agent can {what}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_the_core_does_by_itself_is_told_apart_from_the_command_line() {
        assert_eq!(Actor::core().who(), Who::Core);
        assert_eq!(Actor::command_line().who(), Who::CommandLine);
        assert_eq!(Actor::core().address(), None);
        assert_eq!(Actor::command_line().address(), None);

        let address = IpAddr::from([203, 0, 113, 7]);
        let signing_in = Actor::core_on_request(address);
        assert_eq!(signing_in.who(), Who::Core);
        assert_eq!(signing_in.address(), Some(address));
    }

    #[test]
    fn a_request_nobody_is_signed_in_with_is_allowed_nothing() {
        let address = IpAddr::from([203, 0, 113, 7]);
        let nobody = Actor::nobody(address);
        let signed_in = nobody.as_agent(Uuid::new_v4());
        for signing_in in [Actor::core_on_request(address), nobody, signed_in] {
            assert!(!signing_in.grant().administrator);
            assert_eq!(signing_in.grant().effective(), []);
            assert_eq!(signing_in.address(), Some(address));
        }
    }

    #[test]
    fn only_an_agent_is_oneself() {
        let ada = Uuid::new_v4();
        let acting = Actor::for_tests(ada, Grant::command_line());
        assert!(acting.is(ada));
        assert!(!acting.is(Uuid::new_v4()));
        assert_eq!(acting.require_agent("do this").unwrap(), ada);
        for other in [Actor::command_line(), Actor::core()] {
            assert!(!other.is(ada));
            assert!(matches!(
                other.require_agent("do this"),
                Err(Error::Forbidden(_))
            ));
        }
    }
}
