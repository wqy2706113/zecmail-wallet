//! NU2 on Regtest: branch id 0x03524D5A from the node's "NU6.3" height, transactions still v5,
//! and Orchard only from NU2 (zecnerod `check::sapling_shielded_allowed`), crossed with the
//! wallet and its `move-to-orchard` command.
//!
//! Regtest NU1 at block 2 ("NU6.2", shielded-only in force), NU2 at block 160. Before NU2: a
//! shield into Sapling and payments to Sapling addresses carry NU1's branch 0x02524D5A, and
//! their change goes to Orchard because NU2 is ahead. Wallet B's two Sapling notes are moved
//! to Orchard with the CLI's `move-to-orchard` within 40 blocks of NU2: one transaction, every
//! note spent, all value out of Sapling, expiry below NU2. Wallet C does not move. From NU2:
//! the wallet refuses a Sapling recipient, a Sapling shield and C's move, and shows C's note
//! as frozen; a Sapling payment signed before NU2 is refused by the node; a transaction built
//! by hand for NU2 with a Sapling output is refused by the node; B spends its moved funds as
//! Orchard; mined coins are shielded into Orchard. Every transaction from NU2 is v5 with
//! branch 0x03524D5A and no Sapling bundle. Balances are exact throughout.
//!
//! Run: ZECNEROD_BIN=<zecnerod from v2-node/orchard-only-regtest-nodate or later>
//!      cargo test --release --test regtest_nu2 -- --ignored --nocapture

mod common;
use common::{mine, start_node_with};

use std::path::Path;
use std::process::{Command, Stdio};

use serde_json::json;
use zcash_primitives::transaction::builder::{BuildConfig, BundlePadding};
use zcash_primitives::transaction::fees::zip317::FeeRule;
use zcash_primitives::transaction::{Transaction, TxVersion};
use zcash_protocol::consensus::BranchId;
use zcash_protocol::memo::MemoBytes;
use zcash_protocol::value::Zatoshis as Zats;
use zcash_transparent::address::TransparentAddress;
use zcash_transparent::builder::TransparentSigningSet;
use zcash_transparent::bundle::{OutPoint, TxOut};
use zecnero_wallet::keys::{derive_secret, hash160, pubkey_of, Chain};
use zecnero_wallet::rpc::Rpc;
use zecnero_wallet::{Network, Pool, RpcConfig, Wallet, WalletError};

const ELSEWHERE: &str = "nmFjRjhupgdgVhG9GW8USBQyWhoJ84tLMND";
const NU1: u32 = 2;
const NU2: u32 = 160;
const NU1_BRANCH: u32 = 0x0252_4D5A;
const NU2_BRANCH: u32 = 0x0352_4D5A;
const ZMR: u64 = 100_000_000;

fn tx_of(rpc: &Rpc, txid: &str) -> Transaction {
    let raw = rpc.call("getrawtransaction", json!([txid, 0])).unwrap();
    Transaction::read(
        &hex::decode(raw.as_str().unwrap()).unwrap()[..],
        BranchId::Nu6,
    )
    .unwrap()
}

/// Branch id, version and whether it has a Sapling bundle, of a mined or mempool transaction.
fn shape_of(rpc: &Rpc, txid: &str) -> (u32, TxVersion, bool) {
    let tx = tx_of(rpc, txid);
    (
        u32::from(tx.consensus_branch_id()),
        tx.version(),
        tx.sapling_bundle().is_some(),
    )
}

fn mine_to(rpc: &Rpc, h: u32) {
    let tip = rpc.block_count().unwrap();
    if h > tip {
        mine(rpc, h - tip, ELSEWHERE);
    }
}

fn cli(rpc: &RpcConfig, wallet: &Path, pass: &str, args: &[&str]) -> (bool, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_zecnero-wallet"))
        .args(["--network", "regtest", "--wallet"])
        .arg(wallet)
        .args(["--node", "own", "--rpc-url", &rpc.url, "--cookie"])
        .arg(rpc.cookie_path.as_ref().unwrap())
        .args(args)
        .env("ZWALLET_PASSPHRASE", pass)
        .env("ZWALLET_TEST_FAST_KDF", "1")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    println!(
        "$ zecnero-wallet {} -> {}\n{text}",
        args.join(" "),
        o.status
    );
    (o.status.success(), text)
}

/// A shield of `utxo` (a coinbase output to `sk`'s address) into a Sapling output to `to`,
/// built with zcash_primitives directly for block `target`, so no wallet rule stops it.
fn sapling_shield_by_hand(
    target: u32,
    sk: secp256k1::SecretKey,
    utxo: &zecnero_wallet::rpc::NodeUtxo,
    to: sapling::PaymentAddress,
) -> (String, String) {
    let prover = zecnero_wallet::sapling::load_prover().unwrap();
    let config = BuildConfig::Standard {
        sapling_anchor: Some(sapling::Anchor::empty_tree()),
        orchard_anchor: Some(orchard::Anchor::empty_tree()),
        ironwood_anchor: None,
        orchard_padding: BundlePadding::DEFAULT,
        ironwood_padding: BundlePadding::DEFAULT,
    };
    let mut b = zecnero_wallet::shield::new_builder(Network::Regtest, target, config).unwrap();
    let pk = pubkey_of(&sk);
    let mut signing = TransparentSigningSet::new();
    signing.add_key(sk);
    let coin = TxOut::new(
        Zats::from_u64(utxo.satoshis).unwrap(),
        TransparentAddress::PublicKeyHash(hash160(&pk))
            .script()
            .into(),
    );
    let txid = zecnero_wallet::tx::txid_to_internal(&utxo.txid).unwrap();
    b.add_transparent_p2pkh_input(pk, OutPoint::new(txid, utxo.output_index), coin)
        .unwrap();
    let shape = zecnero_wallet::shield::Shape {
        t_inputs: 1,
        sapling_outputs: 1,
        ..Default::default()
    };
    let fee = zecnero_wallet::shield::zip317_fee(Network::Regtest, target, &shape).unwrap();
    b.add_sapling_output::<std::convert::Infallible>(
        None,
        to,
        Zats::from_u64(utxo.satoshis - fee).unwrap(),
        MemoBytes::empty(),
    )
    .unwrap();
    let res = b
        .build(
            &signing,
            &[],
            &[],
            rand::rngs::OsRng,
            &prover,
            &prover,
            &FeeRule::standard(),
        )
        .unwrap();
    let tx = res.transaction();
    assert!(tx.sapling_bundle().is_some());
    let mut raw = vec![];
    tx.write(&mut raw).unwrap();
    (hex::encode(raw), tx.txid().to_string())
}

#[test]
#[ignore = "needs a zecnerod binary with NU2 and the Orchard-only rule, and the Sapling params"]
fn regtest_nu2_orchard_only_and_move_to_orchard() {
    std::env::set_var("ZWALLET_TEST_FAST_KDF", "1");
    let extra = format!("[network.testnet_parameters.activation_heights]\nNU6 = 1\n\"NU6.2\" = {NU1}\n\"NU6.3\" = {NU2}\n");
    let node = start_node_with(false, &extra, Some(41000..41999));
    let rpc = Rpc::new(node.rpc.clone()).unwrap();
    let info = rpc.blockchain_info().unwrap();
    assert_eq!(
        info["upgrades"]["03524d5a"]["activationheight"].as_u64(),
        Some(NU2 as u64),
        "the node lists NU2"
    );

    let dir = tempfile::tempdir().unwrap();
    let open = |name: &str, pass: &str| {
        let (w, _) = Wallet::create(
            &dir.path().join(name),
            pass,
            Network::Regtest,
            node.rpc.clone(),
        )
        .unwrap();
        w
    };
    let mut m = open("m.wallet", "pm");
    let mut b = open("b.wallet", "pb");
    let mut c = open("c.wallet", "pc");
    let mut o = open("o.wallet", "po");
    let m_t = m.receive_address().unwrap().address;
    let b_z = b.sapling_address().unwrap().address;
    let c_z = c.sapling_address().unwrap().address;
    let o_u = o.unified_address().unwrap().address;

    // M mines blocks 1-2 (shielded before NU2) and 60-61 (mature only from NU2).
    mine(&rpc, 2, &m_t);
    mine_to(&rpc, 59);
    mine(&rpc, 2, &m_t);
    mine_to(&rpc, 104);

    // ---------------------------------------------------------------- before NU2 (NU1)
    m.sync().unwrap();
    assert!(
        m.shielded_only() && m.sapling_allowed(),
        "NU1 is active, NU2 is not"
    );
    assert_eq!(m.orchard_only_ahead(), Some(NU2));
    let s1 = m.preview_shield_to(Pool::Sapling).unwrap();
    assert_eq!(s1.own_pool, "sapling");
    let t = m.confirm_send(&s1).unwrap().txid;
    mine(&rpc, 1, ELSEWHERE);
    assert_eq!(shape_of(&rpc, &t), (NU1_BRANCH, TxVersion::V5, true));
    assert_eq!(m.balance().unwrap().shielded_spendable, s1.amount);

    // Sapling to Sapling: the change goes to Orchard, NU2 being ahead.
    let p = m
        .preview_send_shielded(&b_z, ZMR, Some("before NU2"))
        .unwrap();
    assert_eq!(
        (p.own_pool.as_str(), p.notes, p.orchard_notes),
        ("orchard", 1, 0)
    );
    let t = m.confirm_send(&p).unwrap().txid;
    mine(&rpc, 1, ELSEWHERE);
    assert_eq!(shape_of(&rpc, &t), (NU1_BRANCH, TxVersion::V5, true));
    let mut m_orchard = s1.amount - ZMR - p.fee;
    let mut fees = vec![p.fee];
    for (to, amount) in [(&b_z, ZMR / 4), (&c_z, ZMR / 2)] {
        let p = m.preview_send_shielded(to, amount, None).unwrap();
        assert_eq!(p.own_pool, "orchard");
        let t = m.confirm_send(&p).unwrap().txid;
        mine(&rpc, 1, ELSEWHERE);
        assert_eq!(shape_of(&rpc, &t), (NU1_BRANCH, TxVersion::V5, true));
        m_orchard -= amount + p.fee;
        fees.push(p.fee);
    }
    let bm = m.balance().unwrap();
    assert_eq!(
        (bm.shielded_spendable, bm.orchard_spendable),
        (0, m_orchard),
        "{bm:?} fees {fees:?}"
    );
    let bb = b.balance().unwrap();
    assert_eq!(
        (bb.shielded_spendable, bb.orchard_spendable),
        (ZMR + ZMR / 4, 0)
    );
    assert_eq!(c.balance().unwrap().shielded_spendable, ZMR / 2);

    // B moves every Sapling note with the CLI, within 40 blocks of NU2: one transaction,
    // expiring below NU2.
    mine_to(&rpc, NU2 - 11);
    let b_path = b.path().to_path_buf();
    drop(b);
    let (ok, text) = cli(&node.rpc, &b_path, "pb", &["balance"]);
    assert!(
        ok && text.contains("move-to-orchard") && text.contains(&format!("before block {NU2}")),
        "{text}"
    );
    let (ok, text) = cli(&node.rpc, &b_path, "pb", &["move-to-orchard", "--yes"]);
    assert!(ok, "{text}");
    let moves: Vec<&str> = text
        .lines()
        .filter_map(|l| l.strip_prefix("Move sent. txid "))
        .collect();
    assert_eq!(moves.len(), 1, "{text}");
    assert!(
        text.contains(&format!("expires at block {}", NU2 - 1)),
        "{text}"
    );
    let (ok, text) = cli(&node.rpc, &b_path, "pb", &["move-to-orchard", "--yes"]);
    assert!(
        ok && text.contains("No Sapling notes to move."),
        "nothing left to move: {text}"
    );
    mine(&rpc, 1, ELSEWHERE);
    let mv = tx_of(&rpc, moves[0]);
    assert_eq!(
        (
            u32::from(mv.consensus_branch_id()),
            u32::from(mv.expiry_height())
        ),
        (NU1_BRANCH, NU2 - 1)
    );
    let sb = mv.sapling_bundle().expect("the move spends Sapling notes");
    assert_eq!(sb.shielded_spends().len(), 2, "both of B's notes");
    assert_eq!(
        i64::from(*sb.value_balance()),
        (ZMR + ZMR / 4) as i64,
        "all the value leaves Sapling"
    );
    let ob = mv.orchard_bundle().expect("into Orchard");
    let move_fee = (ZMR + ZMR / 4) - (-i64::from(*ob.value_balance())) as u64;
    assert_eq!(
        move_fee, 20_000,
        "2 Sapling spends (padded to 2 outputs), 2 Orchard actions"
    );
    let mut b = Wallet::open(&b_path, "pb").unwrap();
    let bb = b.balance().unwrap();
    assert_eq!(
        (
            bb.shielded_spendable,
            bb.orchard_spendable,
            bb.sapling_frozen
        ),
        (0, ZMR + ZMR / 4 - move_fee, 0)
    );

    // A Sapling payment signed now and kept: it expires below NU2.
    let stale = m.preview_send_shielded(&c_z, ZMR / 10, None).unwrap();
    let stale = m.sign_send(&stale).unwrap();
    assert_eq!(stale.expiry_height, NU2 - 1);

    // ---------------------------------------------------------------- next block is NU2's
    mine_to(&rpc, NU2 - 1);
    let info = rpc.blockchain_info().unwrap();
    assert_eq!(
        info["consensus"]["nextblock"].as_str(),
        Some("03524d5a"),
        "{}",
        info["consensus"]
    );
    for w in [&mut m, &mut b, &mut c, &mut o] {
        w.sync().unwrap();
        assert!(!w.sapling_allowed() && w.orchard_only_ahead().is_none());
    }
    // The wallet refuses Sapling from here, naming NU2's height.
    let e = m.preview_send_shielded(&c_z, ZMR / 10, None).unwrap_err();
    assert!(
        matches!(e, WalletError::OrchardOnly(_))
            && e.to_string().contains(&format!("from block {NU2} (NU2)")),
        "{e}"
    );
    assert!(matches!(
        m.preview_shield_to(Pool::Sapling),
        Err(WalletError::OrchardOnly(_))
    ));
    assert!(matches!(
        c.preview_move_to_orchard(),
        Err(WalletError::OrchardOnly(_))
    ));
    assert!(matches!(
        c.sapling_address(),
        Err(WalletError::OrchardOnly(_))
    ));
    let bc = c.balance().unwrap();
    assert_eq!(
        (bc.shielded_spendable, bc.sapling_frozen, bc.total),
        (0, ZMR / 2, 0),
        "C's note is frozen"
    );
    // The node refuses the payment signed before NU2.
    let r = m.broadcast(&stale);
    assert!(
        r.is_err(),
        "a Sapling payment signed for NU1 cannot be mined from NU2"
    );
    // And a Sapling output built by hand for NU2's first block.
    let seed = m.reveal_seed("pm").unwrap().to_seed();
    let sk = derive_secret(Network::Regtest, &seed[..], Chain::External, 0).unwrap();
    let utxos = rpc.address_utxos(std::slice::from_ref(&m_t)).unwrap();
    let cb60 = utxos
        .iter()
        .find(|u| u.height == 60)
        .expect("block 60's coinbase");
    let c_pa = zecnero_wallet::sapling::decode_address(Network::Regtest, &c_z).unwrap();
    let (raw, txid) = sapling_shield_by_hand(NU2, sk, cb60, c_pa);
    let e = rpc
        .send_raw_transaction(&raw, &txid)
        .unwrap_err()
        .to_string();
    assert!(e.contains("not allowed from NU2"), "{e}");

    // ---------------------------------------------------------------- from NU2
    // B spends what it moved, as Orchard, in NU2's first block.
    let p = b
        .preview_send_shielded(&o_u, ZMR / 2, Some("after NU2"))
        .unwrap();
    assert_eq!(
        (p.notes, p.orchard_notes, p.own_pool.as_str()),
        (1, 1, "orchard")
    );
    let t = b.confirm_send(&p).unwrap().txid;
    mine(&rpc, 1, ELSEWHERE);
    assert_eq!(
        rpc.raw_transaction_verbose(&t).unwrap()["height"].as_u64(),
        Some(NU2 as u64)
    );
    assert_eq!(shape_of(&rpc, &t), (NU2_BRANCH, TxVersion::V5, false));
    let b_orchard = ZMR + ZMR / 4 - move_fee - ZMR / 2 - p.fee;

    // Coinbase of blocks 60-61, mature now, shielded into Orchard under NU2.
    mine_to(&rpc, NU2 + 3);
    let s2 = m.preview_shield().unwrap();
    assert_eq!((s2.own_pool.as_str(), s2.inputs), ("orchard", 2));
    let t = m.confirm_send(&s2).unwrap().txid;
    mine(&rpc, 1, ELSEWHERE);
    assert_eq!(shape_of(&rpc, &t), (NU2_BRANCH, TxVersion::V5, false));
    m_orchard += s2.amount;

    // ---------------------------------------------------------------- blocks parse
    let tip = rpc.block_count().unwrap();
    for h in [NU2 - 2, NU2 - 1, NU2, NU2 + 1, tip] {
        let hash = rpc.block_hash(h).unwrap();
        let raw = rpc.call("getblock", json!([hash, 0])).unwrap();
        let txs =
            zecnero_wallet::sapling::parse_block_txs(&hex::decode(raw.as_str().unwrap()).unwrap())
                .unwrap();
        let want = if h >= NU2 { NU2_BRANCH } else { NU1_BRANCH };
        for tx in &txs {
            assert_eq!(
                (u32::from(tx.consensus_branch_id()), tx.version()),
                (want, TxVersion::V5),
                "block {h}"
            );
            assert!(
                h < NU2 || tx.sapling_bundle().is_none(),
                "block {h}: a Sapling bundle from NU2"
            );
        }
    }

    let bm = m.balance().unwrap();
    let bb = b.balance().unwrap();
    let bc = c.balance().unwrap();
    let bo = o.balance().unwrap();
    println!("end:\n  M {bm:?}\n  B {bb:?}\n  C {bc:?}\n  O {bo:?}");
    assert_eq!(
        (
            bm.spendable,
            bm.coinbase_shield_only,
            bm.shielded_spendable,
            bm.orchard_spendable
        ),
        (0, 0, 0, m_orchard)
    );
    assert_eq!(
        (
            bb.shielded_spendable,
            bb.orchard_spendable,
            bb.sapling_frozen
        ),
        (0, b_orchard, 0)
    );
    assert_eq!((bc.orchard_spendable, bc.sapling_frozen), (0, ZMR / 2));
    assert_eq!((bo.orchard_spendable, bo.total), (ZMR / 2, ZMR / 2));
}
