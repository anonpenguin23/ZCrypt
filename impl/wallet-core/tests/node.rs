//! Node replies as CometBFT 0.38 writes them (shapes taken from a local ZCrypt devnet).

use base64::Engine;
use zcrypt_wallet_core::node::*;
use zcrypt_wallet_core::Error;

const B64: base64::engine::general_purpose::GeneralPurpose =
    base64::engine::general_purpose::STANDARD;

#[test]
fn status_names_the_chain_generation() {
    let json = r#"{"jsonrpc":"2.0","id":-1,"result":{"node_info":{"network":"zcrypt-1","version":"0.38.17"},
        "sync_info":{"latest_block_height":"1114320","earliest_block_hash":"8E2C0F","catching_up":false}}}"#;
    let s = parse_status(json).unwrap();
    assert_eq!(
        s,
        NodeStatus {
            chain_id: "zcrypt-1".into(),
            genesis_hash: "8E2C0F".into(),
            latest_height: 1_114_320
        }
    );
    assert_eq!(s.chain_tag(), "zcrypt-1:8E2C0F");
    assert!(matches!(
        parse_status(r#"{"result":{}}"#),
        Err(Error::Node(_))
    ));
    assert!(matches!(parse_status("<html>"), Err(Error::Node(_))));
}

#[test]
fn abci_queries_and_the_chain_id() {
    let ok = format!(
        r#"{{"result":{{"response":{{"code":0,"value":"{}"}}}}}}"#,
        B64.encode("zcrypt-dev")
    );
    assert_eq!(parse_abci_query(&ok).unwrap(), b"zcrypt-dev");
    // CometBFT writes an empty value as null.
    assert_eq!(
        parse_abci_query(r#"{"result":{"response":{"code":0,"value":null}}}"#).unwrap(),
        b""
    );
    let refused = r#"{"result":{"response":{"code":1,"log":"unknown path"}}}"#;
    assert!(matches!(parse_abci_query(refused), Err(Error::NodeRefused(m)) if m == "unknown path"));

    let status = NodeStatus {
        chain_id: "zcrypt-1".into(),
        genesis_hash: "AA".into(),
        latest_height: 1,
    };
    assert_eq!(chain_id(b"zcrypt-dev\n", &status), "zcrypt-dev");
    assert_eq!(chain_id(b"", &status), "zcrypt-1");
    assert_eq!(
        abci_query_path(CHAIN_ID_QUERY),
        "/abci_query?path=%22/chain_id%22"
    );
}

#[test]
fn leaves_are_64_byte_little_endian_limbs() {
    assert_eq!(leaves_query(0), "/commit/leaves");
    assert_eq!(leaves_query(40_000), "/commit/leaves/40000");
    let mut raw = Vec::new();
    for leaf in 0u64..3 {
        for limb in 0u64..8 {
            raw.extend_from_slice(&(leaf * 10 + limb).to_le_bytes());
        }
    }
    let leaves = parse_leaves(hex::encode(&raw).as_bytes()).unwrap();
    assert_eq!(leaves.len(), 3);
    assert_eq!(leaves[2], [20, 21, 22, 23, 24, 25, 26, 27]);
    assert!(parse_leaves(b"").unwrap().is_empty());
    assert!(parse_leaves(hex::encode(&raw[..70]).as_bytes()).is_err());
    assert_eq!(parse_leaf_page(b"20000").unwrap(), 20_000);
}

#[test]
fn tx_search_page_is_bounded_to_one_transaction() {
    // A mainnet transfer is up to 5.8 MB as JSON; a page must stay under 6 MB.
    assert_eq!(TX_SEARCH_PER_PAGE, 1);
    assert!(tx_search_path(1, 1_000, 1).contains("&per_page=1&"));
}

#[test]
fn tx_search_pages() {
    assert_eq!(
        tx_search_path(5, 9, 2),
        "/tx_search?query=%22tx.height%3E%3D5%20AND%20tx.height%3C%3D9%22&per_page=1&page=2&order_by=%22asc%22"
    );
    assert_eq!(
        tx_search_page_path(5, 9, 3, 2),
        "/tx_search?query=%22tx.height%3E%3D5%20AND%20tx.height%3C%3D9%22&per_page=2&page=3&order_by=%22asc%22"
    );
    assert!(
        tx_search_page_path(5, 9, 1, 0).contains("&per_page=1&"),
        "a page holds at least one"
    );
    let json = format!(
        r#"{{"result":{{"txs":[{{"height":"7","index":1,"tx":"{}","tx_result":{{"code":0}}}},{{"height":"7","index":0,"tx":"{}","tx_result":{{}}}}],"total_count":"12"}}}}"#,
        B64.encode([0x6A, 1]),
        B64.encode([0x58])
    );
    let page = parse_tx_search(&json).unwrap();
    assert_eq!(page.total, 12);
    assert_eq!(
        page.txs[0],
        IndexedTx {
            height: 7,
            index: 1,
            code: 0,
            tx: vec![0x6A, 1]
        }
    );
    let err = r#"{"error":{"code":-32603,"message":"Internal error","data":"page should be within [1, 2] range"}}"#;
    assert!(matches!(parse_tx_search(err), Err(Error::NodeRefused(_))));
    // Not a shield transaction: nothing to scan, but the block is still reported.
    let blocks = zcrypt_wallet_core::scan::compact_blocks(&page.txs);
    assert_eq!(blocks.len(), 1);
    assert_eq!(blocks[0].height, 7);
    assert!(blocks[0].shields.is_empty());
}

#[test]
fn broadcast_is_accepted_only_when_check_and_block_pass() {
    let body: serde_json::Value = serde_json::from_str(&broadcast_body(&[0x6A, 0, 1])).unwrap();
    assert_eq!(body["method"], "broadcast_tx_commit");
    assert_eq!(body["params"]["tx"], B64.encode([0x6A, 0, 1]));

    let ok =
        r#"{"result":{"check_tx":{"code":0},"tx_result":{"code":0},"hash":"ab12","height":"42"}}"#;
    assert_eq!(
        parse_broadcast(ok).unwrap(),
        Broadcast {
            hash: "AB12".into(),
            height: 42
        }
    );
    let mempool = r#"{"result":{"check_tx":{"code":5,"log":"nullifier already spent"},"tx_result":{"code":0},"hash":"AB","height":"0"}}"#;
    assert!(
        matches!(parse_broadcast(mempool), Err(Error::NodeRefused(m)) if m.contains("nullifier already spent"))
    );
    let block = r#"{"result":{"check_tx":{"code":0},"tx_result":{"code":7,"log":"anchor"},"hash":"AB","height":"9"}}"#;
    assert!(matches!(parse_broadcast(block), Err(Error::NodeRefused(m)) if m.contains("anchor")));
    let rpc = r#"{"error":{"code":-32603,"message":"Internal error","data":"tx too large"}}"#;
    assert!(matches!(parse_broadcast(rpc), Err(Error::NodeRefused(m)) if m == "tx too large"));
}

#[test]
fn tx_search_rows_carry_their_result_code() {
    let row = |result: &str| {
        format!(
            r#"{{"result":{{"txs":[{{"height":"7","index":0,"tx":"{}"{result}}}],"total_count":"1"}}}}"#,
            B64.encode([0x58])
        )
    };
    let failed = parse_tx_search(&row(r#","tx_result":{"code":11,"log":"anchor"}"#)).unwrap();
    assert_eq!(failed.txs[0].code, 11);
    assert!(!failed.txs[0].landed() && failed.txs[0].shields().is_empty());
    assert!(parse_tx_search(&row(r#","tx_result":{"code":0}"#))
        .unwrap()
        .txs[0]
        .landed());
    assert!(parse_tx_search(&row(r#","tx_result":{}"#)).unwrap().txs[0].landed());
    // A row with no result, or a code that is no code, is refused rather than taken as landed.
    for bad in [
        "",
        r#","tx_result":{"code":-1}"#,
        r#","tx_result":{"code":"0"}"#,
    ] {
        assert!(
            matches!(parse_tx_search(&row(bad)), Err(Error::Node(_))),
            "{bad}"
        );
    }
}
