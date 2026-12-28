use openmls::prelude::{tls_codec::*, *};
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::OpenMlsProvider;
use serde_json::Value;

const CORPUS: &str = include_str!("../../../protocol/vectors/state-v1.json");
const SUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;

fn corpus() -> Value {
    serde_json::from_str(CORPUS).expect("versioned protocol corpus")
}

fn assert_vector(id: &str, observed: &[&str]) {
    let vectors = corpus();
    let case = vectors["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["id"] == id)
        .unwrap_or_else(|| panic!("missing protocol case {id}"));
    assert!(case["owner"] == "openmls" || case["owner"] == "shared");
    assert_eq!(case["expect"], serde_json::json!(observed), "{id}");
}

fn credential(
    identity: &[u8],
    suite: Ciphersuite,
    provider: &impl OpenMlsProvider,
) -> (CredentialWithKey, SignatureKeyPair) {
    let credential = BasicCredential::new(identity.to_vec());
    let signer = SignatureKeyPair::new(suite.signature_algorithm()).unwrap();
    signer.store(provider.storage()).unwrap();
    (
        CredentialWithKey {
            credential: credential.into(),
            signature_key: signer.public().into(),
        },
        signer,
    )
}

#[derive(Default)]
struct OpaqueRelay {
    objects: Vec<Vec<u8>>,
}

impl OpaqueRelay {
    fn put(&mut self, bytes: Vec<u8>) -> usize {
        self.objects.push(bytes);
        self.objects.len() - 1
    }

    fn get(&self, index: usize) -> &[u8] {
        &self.objects[index]
    }
}

struct GroupPair {
    alice_provider: OpenMlsRustCrypto,
    bob_provider: OpenMlsRustCrypto,
    alice_signer: SignatureKeyPair,
    bob_signer: SignatureKeyPair,
    alice: MlsGroup,
    bob: MlsGroup,
    relay: OpaqueRelay,
}

fn joined_pair() -> GroupPair {
    let alice_provider = OpenMlsRustCrypto::default();
    let bob_provider = OpenMlsRustCrypto::default();
    let (alice_credential, alice_signer) = credential(b"alice", SUITE, &alice_provider);
    let (bob_credential, bob_signer) = credential(b"bob", SUITE, &bob_provider);

    let bob_key_package = KeyPackage::builder()
        .build(SUITE, &bob_provider, &bob_signer, bob_credential)
        .unwrap();

    let mut alice = MlsGroup::new(
        &alice_provider,
        &alice_signer,
        &MlsGroupCreateConfig::default(),
        alice_credential,
    )
    .unwrap();

    let (_commit, welcome_out, _group_info) = alice
        .add_members(
            &alice_provider,
            &alice_signer,
            core::slice::from_ref(bob_key_package.key_package()),
        )
        .unwrap();
    alice.merge_pending_commit(&alice_provider).unwrap();

    let mut relay = OpaqueRelay::default();
    let welcome_slot = relay.put(welcome_out.tls_serialize_detached().unwrap());
    let welcome_in = MlsMessageIn::tls_deserialize_exact(relay.get(welcome_slot).to_vec()).unwrap();
    let welcome = match welcome_in.extract() {
        MlsMessageBodyIn::Welcome(welcome) => welcome,
        _ => panic!("relay object is not a Welcome"),
    };
    let staged = StagedWelcome::new_from_welcome(
        &bob_provider,
        &MlsGroupJoinConfig::default(),
        welcome,
        Some(alice.export_ratchet_tree().into()),
    )
    .unwrap();
    let bob = staged.into_group(&bob_provider).unwrap();
    GroupPair {
        alice_provider,
        bob_provider,
        alice_signer,
        bob_signer,
        alice,
        bob,
        relay,
    }
}

fn protocol_message(bytes: &[u8]) -> ProtocolMessage {
    MlsMessageIn::tls_deserialize_exact(bytes)
        .unwrap()
        .try_into_protocol_message()
        .unwrap()
}

impl GroupPair {
    fn application(&mut self, plaintext: &[u8]) -> Vec<u8> {
        self.alice
            .create_message(&self.alice_provider, &self.alice_signer, plaintext)
            .unwrap()
            .tls_serialize_detached()
            .unwrap()
    }

    fn assert_opened(&mut self, bytes: &[u8], plaintext: &[u8]) {
        let processed = self
            .bob
            .process_message(&self.bob_provider, protocol_message(bytes))
            .unwrap();
        match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(message) => {
                assert_eq!(message.into_bytes(), plaintext);
            }
            _ => panic!("expected application message"),
        }
    }

    fn merge_bob(&mut self, commit: &MlsMessageOut) {
        let bytes = commit.tls_serialize_detached().unwrap();
        let staged = self
            .bob
            .process_message(&self.bob_provider, protocol_message(&bytes))
            .unwrap();
        match staged.into_content() {
            ProcessedMessageContent::StagedCommitMessage(staged) => {
                self.bob
                    .merge_staged_commit(&self.bob_provider, *staged)
                    .unwrap();
            }
            _ => panic!("expected staged commit"),
        }
    }
}

fn assert_distinct_case_ids(cases: &[Value]) {
    let mut identifiers = std::collections::BTreeSet::new();
    for case in cases {
        let id = case["id"].as_str().expect("protocol case ID");
        assert!(identifiers.insert(id), "duplicate protocol case ID: {id}");
    }
}

#[test]
#[should_panic(expected = "duplicate protocol case ID")]
fn duplicate_case_ids_are_rejected_across_lanes() {
    assert_distinct_case_ids(&[
        serde_json::json!({"id": "example", "owner": "python"}),
        serde_json::json!({"id": "example", "owner": "openmls"}),
    ]);
}

#[test]
fn corpus_version_and_endpoint_case_coverage() {
    let vectors = corpus();
    assert_eq!(vectors["corpus_version"], 1);
    assert_eq!(vectors["protocol"]["mls"], "1.0");
    assert_eq!(vectors["protocol"]["longband"], "0.1.0-alpha");
    let baseline = vectors["baseline_source_revision"].as_str().unwrap();
    assert_eq!(baseline.len(), 40);
    assert!(
        baseline
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    );
    let cases = vectors["cases"].as_array().unwrap();
    assert_distinct_case_ids(cases);
    let actual: std::collections::BTreeSet<_> = cases
        .iter()
        .filter(|case| case["owner"] == "openmls" || case["owner"] == "shared")
        .map(|case| case["id"].as_str().unwrap())
        .collect();
    let tested = [
        "opaque-roundtrip",
        "mls-wire",
        "mls-wrong-group",
        "mls-delayed",
        "mls-epoch-order",
        "mls-commit-conflict",
        "mls-member-removed",
    ];
    assert_eq!(actual, tested.into_iter().collect());
}

#[test]
fn opaque_roundtrip() {
    let vectors = corpus();
    let hex = vectors["opaque_payload_hex"].as_str().unwrap();
    let bytes: Vec<_> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect();
    let mut relay = OpaqueRelay::default();
    let slot = relay.put(bytes.clone());
    assert_eq!(relay.get(slot), bytes);
    assert_vector("opaque-roundtrip", &["exact-bytes"]);
}

#[test]
fn two_party_message_crosses_ciphertext_only_relay() {
    let mut pair = joined_pair();
    let plaintext = b"public synthetic application fixture";
    let bytes = pair.application(plaintext);
    let slot = pair.relay.put(bytes.clone());
    assert_eq!(pair.relay.get(slot), bytes);
    assert!(
        !pair
            .relay
            .get(slot)
            .windows(plaintext.len())
            .any(|w| w == plaintext)
    );
    assert!(MlsMessageIn::tls_deserialize_exact(&bytes[..1]).is_err());

    let provider = OpenMlsRustCrypto::default();
    let (credential, signer) = credential(b"version-fixture", SUITE, &provider);
    let package = KeyPackage::builder()
        .build(SUITE, &provider, &signer, credential)
        .unwrap();
    let encoded = package.key_package().tls_serialize_detached().unwrap();
    let decode = || KeyPackageIn::tls_deserialize_exact(encoded.as_slice()).unwrap();
    assert!(
        decode()
            .validate(provider.crypto(), ProtocolVersion::Other(2))
            .is_err()
    );
    assert!(
        decode()
            .validate(provider.crypto(), ProtocolVersion::Mls10)
            .is_ok()
    );
    pair.assert_opened(&bytes, plaintext);
    let epoch = pair.bob.epoch();
    assert!(
        pair.bob
            .process_message(&pair.bob_provider, protocol_message(&bytes))
            .is_err()
    );
    assert_eq!(pair.bob.epoch(), epoch);
    assert_vector(
        "mls-wire",
        &[
            "malformed-rejected",
            "version-rejected",
            "opened",
            "duplicate-rejected",
        ],
    );
}

#[test]
fn mls_wrong_group() {
    let mut local = joined_pair();
    let mut unrelated = joined_pair();
    let epoch = local.bob.epoch();
    let message = unrelated.application(b"different group fixture");
    assert!(matches!(
        local
            .bob
            .process_message(&local.bob_provider, protocol_message(&message)),
        Err(ProcessMessageError::ValidationError(
            ValidationError::WrongGroupId
        ))
    ));
    assert_eq!(local.bob.epoch(), epoch);
    let valid = local.application(b"same group fixture");
    local.assert_opened(&valid, b"same group fixture");
    assert_vector(
        "mls-wrong-group",
        &["group-rejected", "epoch-unchanged", "opened"],
    );
}

#[test]
fn mls_delayed() {
    let mut pair = joined_pair();
    let first = pair.application(b"first application fixture");
    let second = pair.application(b"second application fixture");
    let epoch = pair.bob.epoch();
    pair.assert_opened(&second, b"second application fixture");
    pair.assert_opened(&first, b"first application fixture");
    assert!(
        pair.bob
            .process_message(&pair.bob_provider, protocol_message(&first))
            .is_err()
    );
    assert_eq!(pair.bob.epoch(), epoch);
    assert_vector(
        "mls-delayed",
        &["newer-opened", "delayed-opened", "duplicate-rejected"],
    );
}

#[test]
fn mls_epoch_order() {
    let mut pair = joined_pair();
    let stale = pair.application(b"previous epoch fixture");
    let epoch = pair.bob.epoch();
    let commit = pair
        .alice
        .self_update(
            &pair.alice_provider,
            &pair.alice_signer,
            LeafNodeParameters::default(),
        )
        .unwrap()
        .into_commit();
    pair.alice
        .merge_pending_commit(&pair.alice_provider)
        .unwrap();
    let future = pair.application(b"next epoch fixture");
    assert!(matches!(
        pair.bob
            .process_message(&pair.bob_provider, protocol_message(&future)),
        Err(ProcessMessageError::ValidationError(
            ValidationError::WrongEpoch
        ))
    ));
    assert_eq!(pair.bob.epoch(), epoch);
    pair.merge_bob(&commit);
    assert_eq!(pair.bob.epoch(), pair.alice.epoch());
    assert_ne!(pair.bob.epoch(), epoch);
    assert!(
        pair.bob
            .process_message(&pair.bob_provider, protocol_message(&stale))
            .is_err()
    );
    pair.assert_opened(&future, b"next epoch fixture");
    assert_vector(
        "mls-epoch-order",
        &[
            "future-rejected",
            "commit-merged",
            "stale-rejected",
            "opened",
        ],
    );
}

#[test]
fn mls_commit_conflict() {
    let mut pair = joined_pair();
    let epoch = pair.bob.epoch();
    let competing = pair
        .bob
        .self_update(
            &pair.bob_provider,
            &pair.bob_signer,
            LeafNodeParameters::default(),
        )
        .unwrap()
        .into_commit();
    let chosen = pair
        .alice
        .self_update(
            &pair.alice_provider,
            &pair.alice_signer,
            LeafNodeParameters::default(),
        )
        .unwrap()
        .into_commit();
    assert!(
        pair.bob
            .self_update(
                &pair.bob_provider,
                &pair.bob_signer,
                LeafNodeParameters::default()
            )
            .is_err()
    );
    assert!(pair.bob.pending_commit().is_some());
    assert_eq!(pair.bob.epoch(), epoch);
    pair.bob
        .clear_pending_commit(pair.bob_provider.storage())
        .unwrap();
    assert!(pair.bob.pending_commit().is_none());
    pair.alice
        .merge_pending_commit(&pair.alice_provider)
        .unwrap();
    pair.merge_bob(&chosen);
    assert_eq!(pair.bob.epoch(), pair.alice.epoch());
    let competing = competing.tls_serialize_detached().unwrap();
    assert!(
        pair.alice
            .process_message(&pair.alice_provider, protocol_message(&competing))
            .is_err()
    );
    assert_eq!(pair.bob.epoch(), pair.alice.epoch());
    let valid = pair.application(b"resolved commit fixture");
    pair.assert_opened(&valid, b"resolved commit fixture");
    assert_vector(
        "mls-commit-conflict",
        &[
            "second-local-commit-rejected",
            "local-commit-cleared",
            "peer-commit-merged",
            "conflict-rejected",
            "opened",
        ],
    );
}

#[test]
fn mls_member_removed() {
    let mut pair = joined_pair();
    let index = pair.bob.own_leaf_index();
    let (commit, _, _) = pair
        .alice
        .remove_members(&pair.alice_provider, &pair.alice_signer, &[index])
        .unwrap();
    pair.alice
        .merge_pending_commit(&pair.alice_provider)
        .unwrap();
    pair.merge_bob(&commit);
    assert!(!pair.bob.is_active());
    assert!(
        pair.bob
            .create_message(&pair.bob_provider, &pair.bob_signer, b"inactive")
            .is_err()
    );
    let later = pair.application(b"post-removal fixture");
    assert!(
        pair.bob
            .process_message(&pair.bob_provider, protocol_message(&later))
            .is_err()
    );
    assert!(!pair.bob.is_active());
    assert_vector(
        "mls-member-removed",
        &[
            "inactive",
            "inactive-send-rejected",
            "inactive-receive-rejected",
        ],
    );
}

#[test]
fn mls_tampered_ciphertext_preserves_group_state() {
    let mut pair = joined_pair();
    let epoch = pair.bob.epoch();
    let mut tampered = pair.application(b"authenticated fixture");
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    assert!(
        pair.bob
            .process_message(&pair.bob_provider, protocol_message(&tampered))
            .is_err()
    );
    assert_eq!(pair.bob.epoch(), epoch);
    let valid = pair.application(b"untampered fixture");
    pair.assert_opened(&valid, b"untampered fixture");
}

#[test]
fn mls_incompatible_ciphersuite_and_wrong_recipient_welcome_rejected() {
    let mut pair = joined_pair();
    let epoch = pair.alice.epoch();
    let other_suite = Ciphersuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519;
    let charlie_provider = OpenMlsRustCrypto::default();
    let (charlie_cred, charlie_signer) = credential(b"charlie", other_suite, &charlie_provider);
    let charlie_kp = KeyPackage::builder()
        .build(other_suite, &charlie_provider, &charlie_signer, charlie_cred)
        .unwrap();
    assert!(
        pair.alice
            .add_members(
                &pair.alice_provider,
                &pair.alice_signer,
                core::slice::from_ref(charlie_kp.key_package()),
            )
            .is_err()
    );
    assert_eq!(pair.alice.epoch(), epoch);

    let (bob2_cred, bob2_signer) = credential(b"bob-second", SUITE, &pair.bob_provider);
    let bob2_kp = KeyPackage::builder()
        .build(SUITE, &pair.bob_provider, &bob2_signer, bob2_cred)
        .unwrap();
    let (_commit, welcome_out, _) = pair
        .alice
        .add_members(
            &pair.alice_provider,
            &pair.alice_signer,
            core::slice::from_ref(bob2_kp.key_package()),
        )
        .unwrap();
    let welcome_in =
        MlsMessageIn::tls_deserialize_exact(welcome_out.tls_serialize_detached().unwrap()).unwrap();
    let welcome = match welcome_in.extract() {
        MlsMessageBodyIn::Welcome(welcome) => welcome,
        _ => panic!("expected Welcome"),
    };
    let wrong_provider = OpenMlsRustCrypto::default();
    assert!(
        StagedWelcome::new_from_welcome(
            &wrong_provider,
            &MlsGroupJoinConfig::default(),
            welcome,
            Some(pair.alice.export_ratchet_tree().into()),
        )
        .is_err()
    );
}

#[test]
fn mls_removed_member_rejoin_rejects_pre_rejoin_messages() {
    let mut pair = joined_pair();
    let index = pair.bob.own_leaf_index();
    let (remove_commit, _, _) = pair
        .alice
        .remove_members(&pair.alice_provider, &pair.alice_signer, &[index])
        .unwrap();
    pair.alice
        .merge_pending_commit(&pair.alice_provider)
        .unwrap();
    pair.merge_bob(&remove_commit);
    assert!(!pair.bob.is_active());

    let while_removed = pair.application(b"sent while bob was removed");

    let (rejoin_cred, rejoin_signer) = credential(b"bob-rejoin", SUITE, &pair.bob_provider);
    let rejoin_kp = KeyPackage::builder()
        .build(SUITE, &pair.bob_provider, &rejoin_signer, rejoin_cred)
        .unwrap();
    let (_add_commit, welcome_out, _) = pair
        .alice
        .add_members(
            &pair.alice_provider,
            &pair.alice_signer,
            core::slice::from_ref(rejoin_kp.key_package()),
        )
        .unwrap();
    pair.alice
        .merge_pending_commit(&pair.alice_provider)
        .unwrap();
    // OpenMLS 0.9.0 rejects staging a Welcome while an inactive group with the same ID
    // remains in local storage; delete the evicted record before processing the rejoin Welcome.
    pair.bob.delete(pair.bob_provider.storage()).unwrap();
    let welcome_in =
        MlsMessageIn::tls_deserialize_exact(welcome_out.tls_serialize_detached().unwrap()).unwrap();
    let welcome = match welcome_in.extract() {
        MlsMessageBodyIn::Welcome(welcome) => welcome,
        _ => panic!("expected Welcome"),
    };
    let mut bob_rejoined = StagedWelcome::new_from_welcome(
        &pair.bob_provider,
        &MlsGroupJoinConfig::default(),
        welcome,
        Some(pair.alice.export_ratchet_tree().into()),
    )
    .unwrap()
    .into_group(&pair.bob_provider)
    .unwrap();
    assert!(
        bob_rejoined
            .process_message(&pair.bob_provider, protocol_message(&while_removed))
            .is_err()
    );
    let post_rejoin = pair.application(b"post-rejoin fixture");
    let opened = bob_rejoined
        .process_message(&pair.bob_provider, protocol_message(&post_rejoin))
        .unwrap();
    match opened.into_content() {
        ProcessedMessageContent::ApplicationMessage(msg) => {
            assert_eq!(msg.into_bytes(), b"post-rejoin fixture");
        }
        _ => panic!("expected application message"),
    }
}
