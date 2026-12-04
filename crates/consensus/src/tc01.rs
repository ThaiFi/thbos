//! THBOS TC01 (ThaiFi): emergency validator override for a chain whose
//! validator key was lost.
//!
//! The chain spec schedules a recovery with `tc01Time` (activation timestamp)
//! and `tc01Outcome` (the codec-encoded DKG outcome of the replacement
//! committee, produced with its signing key and share by `tempo-xtask
//! generate-genesis`). Neither field is hashed into the genesis header, so an
//! existing datadir stays compatible.
//!
//! Once active, any on-chain DKG outcome that carries a different network
//! identity is treated as predating the takeover and is replaced by the TC01
//! outcome for that epoch. Ceremonies stay reshares while a recovery is
//! configured, so the identity TC01 installs never rotates on its own and the
//! rule stays unambiguous: an outcome with the TC01 identity is governed by
//! the chain again, and removing both fields from the chain spec is a no-op.

use std::time::{SystemTime, UNIX_EPOCH};

use commonware_codec::ReadExt as _;
use commonware_consensus::{simplex::scheme::bls12381_threshold::vrf::Scheme, types::Epoch};
use commonware_cryptography::{
    bls12381::primitives::variant::{MinSig, Variant},
    ed25519::PublicKey,
};
use commonware_utils::ordered;
use eyre::WrapErr as _;
use tempo_chainspec::TempoChainSpec;
use tempo_dkg_onchain_artifacts::OnchainDkgOutcome;

use crate::config::NAMESPACE;

/// A TC01 recovery scheduled by the chain spec whose activation time has passed.
#[derive(Clone, Debug)]
pub(crate) struct Tc01 {
    outcome: OnchainDkgOutcome,
}

impl Tc01 {
    pub(crate) fn new(outcome: OnchainDkgOutcome) -> Self {
        Self { outcome }
    }

    /// Returns the recovery carried by `chain_spec`, if it is scheduled and already active.
    pub(crate) fn from_chain_spec(chain_spec: &TempoChainSpec) -> eyre::Result<Option<Self>> {
        let Some((activation_time, encoded)) = chain_spec.tc01() else {
            return Ok(None);
        };
        let activated = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .is_ok_and(|elapsed| elapsed.as_secs() >= activation_time);
        if !activated {
            return Ok(None);
        }
        let outcome = OnchainDkgOutcome::read(&mut commonware_codec::Copying(encoded.as_ref()))
            .wrap_err("failed to decode the genesis `tc01Outcome` as a DKG outcome")?;
        Ok(Some(Self { outcome }))
    }

    /// The threshold public key of the TC01 committee.
    pub(crate) fn identity(&self) -> <MinSig as Variant>::Public {
        *self.outcome.network_identity()
    }

    /// Returns whether `onchain` predates the takeover, i.e. was produced by
    /// a committee that TC01 replaces.
    pub(crate) fn supersedes(&self, onchain: &OnchainDkgOutcome) -> bool {
        self.supersedes_identity(onchain.network_identity())
    }

    /// Returns whether the DKG output authenticated by `identity` predates the takeover.
    pub(crate) fn supersedes_identity(&self, identity: &<MinSig as Variant>::Public) -> bool {
        identity != &self.identity()
    }

    /// The committee members TC01 installs.
    pub(crate) fn committee(&self) -> &ordered::Set<PublicKey> {
        self.outcome.players()
    }

    /// The TC01 outcome, carrying the committee for `epoch`.
    pub(crate) fn rebased(&self, epoch: Epoch) -> OnchainDkgOutcome {
        OnchainDkgOutcome {
            epoch: epoch.get(),
            ..self.outcome.clone()
        }
    }

    /// A scheme that verifies certificates produced by the TC01 committee.
    pub(crate) fn verifier(&self) -> Scheme<PublicKey, MinSig> {
        Scheme::verifier(
            NAMESPACE,
            self.outcome.players().clone(),
            self.outcome.sharing().clone(),
        )
    }
}

#[cfg(test)]
mod tests {
    use commonware_runtime::{Runner as _, deterministic};

    use super::*;
    use crate::test_utils::dkg_fixture;

    #[test]
    fn tc01_supersedes_only_outcomes_of_other_committees() {
        deterministic::Runner::default().start(|mut context| async move {
            let previous = dkg_fixture(&mut context, Epoch::new(7));
            let replacement = dkg_fixture(&mut context, Epoch::new(0));
            let tc01 = Tc01 {
                outcome: replacement.outcome.clone(),
            };

            assert!(tc01.supersedes(&previous.outcome));
            assert!(!tc01.supersedes(&replacement.outcome));
            assert_eq!(tc01.identity(), *replacement.outcome.network_identity());
        });
    }

    #[test]
    fn tc01_rebases_only_the_epoch() {
        deterministic::Runner::default().start(|mut context| async move {
            let replacement = dkg_fixture(&mut context, Epoch::new(0));
            let tc01 = Tc01 {
                outcome: replacement.outcome.clone(),
            };

            let rebased = tc01.rebased(Epoch::new(1388));
            assert_eq!(rebased.epoch(), Epoch::new(1388));
            assert_eq!(rebased.output, replacement.outcome.output);
            assert_eq!(rebased.next_players, replacement.outcome.next_players);
            assert_eq!(
                rebased.is_next_full_dkg,
                replacement.outcome.is_next_full_dkg
            );
            assert_eq!(*tc01.verifier().identity(), tc01.identity());
        });
    }
}
