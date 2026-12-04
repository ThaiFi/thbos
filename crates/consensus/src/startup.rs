//! Authenticate the startup tip and register its trusted identity before actors start.

use commonware_consensus::{
    simplex::scheme::bls12381_threshold::vrf::Scheme,
    types::{Epoch, Height},
};
use commonware_cryptography::ed25519::PublicKey;
use commonware_parallel::Sequential;
use eyre::ensure;
use rand_core::CryptoRng;
use tempo_chainspec::NetworkIdentity;
use tracing::{info, instrument, warn};

use crate::{config::NAMESPACE, epoch::SchemeProvider, gossip::Certificate, tc01::Tc01};

/// Select the newest configured or persisted identity, authenticate the tip, and register its schemes.
/// Returns the selected identity. Historical tips are accepted with the future identity pinned.
#[instrument(skip_all, err)]
pub(crate) fn verify_finalized_tip(
    rng: &mut impl CryptoRng,
    configured_identity: &NetworkIdentity,
    persisted: Option<&NetworkIdentity>,
    tip: Option<(Height, &Certificate)>,
    finalized_floor: Height,
    scheme_provider: &SchemeProvider,
) -> eyre::Result<NetworkIdentity> {
    if let Some(tc01) = scheme_provider.tc01() {
        return verify_finalized_tip_with_tc01(
            rng,
            tc01,
            configured_identity,
            persisted,
            tip,
            finalized_floor,
            scheme_provider,
        );
    }
    let mut trusted = configured_identity.clone();
    if let Some(persisted) = persisted {
        if persisted.from_epoch == configured_identity.from_epoch {
            ensure!(
                persisted.identity == configured_identity.identity,
                "persisted DKG network identity differs from the configured identity in epoch `{}`",
                persisted.from_epoch,
            );
        }
        if persisted.from_epoch > configured_identity.from_epoch {
            if persisted.identity != configured_identity.identity {
                warn!(
                    configured_from_epoch = configured_identity.from_epoch,
                    configured_network_identity = %configured_identity.identity,
                    persisted_from_epoch = persisted.from_epoch,
                    persisted_network_identity = %persisted.identity,
                    "Persisted network identity differs from the configured network identity!!! Using the persisted identity; update the binary with the latest network identity"
                );
            }
            trusted = persisted.clone();
        }
    }

    let scheme = Scheme::<PublicKey, _>::certificate_verifier(NAMESPACE, trusted.identity);
    if let Some((height, certificate)) = tip {
        ensure!(!height.is_zero(), "genesis must not have a certificate");
        ensure!(height >= finalized_floor, "tip is below the floor");

        let cert_epoch = certificate.proposal.round.epoch();
        if cert_epoch.get() < trusted.from_epoch {
            // A rotation's outgoing boundary certificate can precede the latest
            // persisted DKG identity. This means historical certs are trusted
            // by default, but all future certs must are verified against the
            // trusted identity by marshal.
            info!(
                tip_height = %height,
                tip_epoch = %cert_epoch,
                identity_from_epoch = trusted.from_epoch,
                "finalized tip predates the trusted network identity; accepting historical bootstrap",
            );
        } else {
            // Any available certs must match against the newest identity we
            // have available. Otherwise we cannot trust them.
            ensure!(
                certificate.verify(rng, &scheme, &Sequential),
                "finalized tip certificate at height `{}` in epoch `{cert_epoch}` failed verification \
                 against the trusted network identity from epoch `{}`; configure an updated network \
                 identity if a full DKG rotation occurred while the node was offline",
                height,
                trusted.from_epoch,
            );
            // IMPORTANT: we register trusted identity A for the tip cert's
            // epoch. Assume the tip is for epoch 20 but we start with a
            // manipulated finalized block registry that contains a malicious
            // identity B in outcome(epoch=19). Then pre-registering A prevents
            // installation of B (since `scheme_provider.register` rejects
            // differing identities).
            scheme_provider.register(cert_epoch, scheme.clone());
        }
    } else {
        ensure!(
            finalized_floor.is_zero(),
            "only genesis may lack a finalized tip certificate"
        );
    }
    // Pin the trusted identity even when the tip predates it or startup is at genesis.
    scheme_provider.register(Epoch::new(trusted.from_epoch), scheme);
    Ok(trusted)
}

/// Authenticates the startup tip while a THBOS TC01 recovery is active.
///
/// The tip is certified either by the committee that TC01 replaces or, once
/// the chain has produced blocks under TC01, by the TC01 committee itself.
/// Either way the tip's epoch is governed by TC01 from this startup on, so the
/// replaced committee's scheme is never registered for it. Returns the TC01
/// identity, valid from the tip's epoch.
#[instrument(skip_all, fields(identity = %tc01.identity()), err)]
fn verify_finalized_tip_with_tc01(
    rng: &mut impl CryptoRng,
    tc01: &Tc01,
    configured_identity: &NetworkIdentity,
    persisted: Option<&NetworkIdentity>,
    tip: Option<(Height, &Certificate)>,
    finalized_floor: Height,
    scheme_provider: &SchemeProvider,
) -> eyre::Result<NetworkIdentity> {
    // The newest identity the node trusted before the takeover. TC01 replaces it, so a
    // mismatch with the chain spec is expected here instead of rejected.
    let mut trusted = configured_identity;
    if let Some(persisted) = persisted
        && persisted.from_epoch >= trusted.from_epoch
    {
        trusted = persisted;
    }

    let scheme = tc01.verifier();
    let mut from_epoch = trusted.from_epoch;
    if let Some((height, certificate)) = tip {
        ensure!(!height.is_zero(), "genesis must not have a certificate");
        ensure!(height >= finalized_floor, "tip is below the floor");

        let cert_epoch = certificate.proposal.round.epoch();
        if certificate.verify(rng, &scheme, &Sequential) {
            info!(
                tip_height = %height,
                tip_epoch = %cert_epoch,
                "finalized tip was certified by the TC01 committee",
            );
        } else if cert_epoch.get() < trusted.from_epoch {
            info!(
                tip_height = %height,
                tip_epoch = %cert_epoch,
                identity_from_epoch = trusted.from_epoch,
                "finalized tip predates the trusted network identity; accepting historical bootstrap",
            );
        } else {
            // A node that has not adopted TC01 yet cannot be asked to vouch for the
            // tip: the committee that certified it is the one being replaced, and a
            // node restored from an execution-only snapshot has no record of it at
            // all. Once TC01 is persisted, only the tip finalized before the takeover
            // in the epoch of the takeover may still be certified by the replaced
            // committee. Any other unverifiable tip means the datadir does not
            // belong to the TC01 chain.
            ensure!(
                tc01.supersedes_identity(&trusted.identity)
                    || cert_epoch.get() == trusted.from_epoch,
                "finalized tip certificate at height `{height}` in epoch `{cert_epoch}` failed \
                 verification against the TC01 network identity from epoch `{}`; the datadir \
                 does not belong to the TC01 chain",
                trusted.from_epoch,
            );
            warn!(
                tip_height = %height,
                tip_epoch = %cert_epoch,
                trusted_from_epoch = trusted.from_epoch,
                "TC01 recovery active; the finalized tip predates the takeover; accepting it \
                 without verifying its certificate",
            );
        }
        scheme_provider.register(cert_epoch, scheme.clone());
        from_epoch = cert_epoch.get();
    } else {
        ensure!(
            finalized_floor.is_zero(),
            "only genesis may lack a finalized tip certificate"
        );
    }
    // Pin TC01 for the epoch it is adopted in, so that no stale identity can be
    // installed for that epoch afterwards.
    scheme_provider.register(Epoch::new(from_epoch), scheme);
    Ok(NetworkIdentity {
        from_epoch,
        identity: tc01.identity(),
    })
}

/// Ensures a startup DKG outcome is at most one epoch past the finalized tip's epoch.
///
/// [`verify_finalized_tip`] accepts a tip older than the trusted identity without
/// verifying it. Bounding the startup outcome by that tip forces the node to cross every
/// boundary up to the identity's epoch, where the pinned identity is checked.
pub(crate) fn ensure_outcome_within_tip_epoch(
    outcome_epoch: Epoch,
    tip: Option<&Certificate>,
) -> eyre::Result<()> {
    if let Some(tip) = tip {
        let tip_epoch = tip.proposal.round.epoch();
        ensure!(
            outcome_epoch <= tip_epoch.next(),
            "startup DKG outcome is for epoch `{outcome_epoch}`, past the epoch after the \
             finalized tip's epoch `{tip_epoch}`",
        );
    }
    Ok(())
}
