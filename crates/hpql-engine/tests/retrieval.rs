#![forbid(unsafe_code)]
use hpql_core::{HpqlError, Value, budget::QueryLimits};
use hpql_engine::{Engine, Params, QueryResult, Session};
use hpql_storage::RedbStorage;
use serde_json::{Value as Json, json};
use std::sync::Arc;

fn engine() -> Engine {
    Engine::open(Arc::new(RedbStorage::in_memory().unwrap())).unwrap()
}

fn exec(db: &Engine, s: &mut Session, sql: &str) {
    db.execute_str(s, sql, &Params::new())
        .unwrap_or_else(|e| panic!("{sql} {e}"));
}

#[allow(clippy::needless_pass_by_value)]
fn try_call(db: &Engine, s: &mut Session, sql: &str, j: Json) -> Result<Json, HpqlError> {
    let p = Params::from([("r".into(), Value::Json(j.to_string()))]);
    let statement = hpql_lang::parse_statement(sql)?;
    let limits = QueryLimits::new(128 << 20, 64 << 20, 10_000_000);
    let QueryResult::Rows { rows, .. } = db.execute_limited(s, &statement, &p, &limits)? else {
        panic!()
    };
    let Value::Json(body) = &rows[0].values[0] else {
        panic!()
    };
    Ok(serde_json::from_str(body).unwrap())
}

fn call(db: &Engine, s: &mut Session, sql: &str, j: Json) -> Json {
    try_call(db, s, sql, j).unwrap_or_else(|e| panic!("{sql} {e}"))
}

#[test]
fn collapse_before_limit_and_pin_one_snapshot_across_batches() {
    let db = engine();
    let mut s = Session::default();
    exec(
        &db,
        &mut s,
        "TABLE docs { id i64 PRIMARY KEY, owner i64, profile_id str, family i64?, version i64, v vec<f32,2>, INDEX scope(owner,profile_id), VECTOR INDEX idx (v) USING HNSW METRIC cosine };",
    );
    for id in 1..=104 {
        let group = if id <= 100 { 1 } else { id - 99 };
        let y = if group == 1 { 0 } else { group };
        exec(
            &db,
            &mut s,
            &format!(
                "PUT docs {{id:{id},owner:1,profile_id:'e5',family:{group},version:3,v:[1.0,{y}.0]}};"
            ),
        );
    }
    exec(
        &db,
        &mut s,
        "PUT docs {id:0,owner:2,profile_id:'e5',family:0,version:1,v:[1.0,0.0]}, {id:-1,owner:1,profile_id:'other',family:0,version:1,v:[1.0,0.0]}, {id:-2,owner:1,profile_id:'e5',family:null,version:1,v:[1.0,0.0]};",
    );
    let sql = "SEARCH docs $r;";
    let mut j = json!({"column":"v","filter":{"owner":1,"profile_id":"e5"},"group_by":"family","version":"version","limit":5});
    exec(&db, &mut s, "BEGIN;");
    let mut boundary = None;
    for n in [1, 8, 32, 128] {
        j["inputs"] = Json::Array(
            (0..n)
                .map(|id| json!({"id":id.to_string(),"profile":"e5","vector":[1,0]}))
                .collect(),
        );
        let res = call(&db, &mut s, sql, j.clone());
        assert_eq!(res["vectors_scored"], 104 * n);
        assert_eq!(res["eligible_keys"], 104);
        assert_eq!(res["rows_fetched"], 105);
        assert_eq!(res["whole_index_passes"], 0);
        assert_eq!(
            boundary.get_or_insert(res["boundary"].clone()),
            &res["boundary"]
        );
        for (i, input) in res["results"].as_array().unwrap().iter().enumerate() {
            assert_eq!(input["input_id"], i.to_string());
            let hits = input["hits"].as_array().unwrap();
            assert_eq!(
                hits.iter()
                    .map(|h| h["id"].as_i64().unwrap())
                    .collect::<Vec<_>>(),
                [1, 101, 102, 103, 104]
            );
            assert_eq!(hits[0]["version"], 3);
        }
    }
    exec(&db, &mut s, "DELETE docs WHERE id=1;");
    j["inputs"] = json!([{"id":"test","profile":"e5","vector":[1,0]}]);
    assert_eq!(
        call(&db, &mut s, sql, j.clone())["results"][0]["hits"][0]["id"],
        2
    );
    j["filter"]["owner"] = json!(7);
    assert_eq!(
        call(&db, &mut s, sql, j.clone())["results"][0]["hits"],
        json!([])
    );
    j["inputs"][0]["profile"] = json!("incompatible");
    assert!(try_call(&db, &mut s, sql, j).is_err());
    exec(&db, &mut s, "ROLLBACK;");
}

#[test]
fn explicit_hnsw_is_generation_scoped() {
    let db = engine();
    let mut s = Session::default();
    exec(
        &db,
        &mut s,
        "TABLE docs {id i64 PRIMARY KEY, v vec<f32,2>, VECTOR INDEX idx (v) USING HNSW METRIC l2};",
    );
    for id in 1..=128 {
        exec(
            &db,
            &mut s,
            &format!("PUT docs {{ id:{id},v:[1.0,{id}.0] }};"),
        );
    }
    let sql = "SEARCH docs $r;";
    let mut req = json!({"inputs":[{"id":"a","vector":[1,50]}],"column":"v","limit":5});
    let exact = call(&db, &mut s, sql, req.clone());
    req["mode"] = json!("approximate");
    let graph = call(&db, &mut s, sql, req.clone());
    assert_eq!(graph["results"], exact["results"]);
    assert!(graph["build_comparisons"].as_u64().unwrap() > 0);
    assert_eq!(call(&db, &mut s, sql, req.clone())["build_comparisons"], 0);
    exec(&db, &mut s, "DELETE docs WHERE id=50;");
    assert_ne!(
        call(&db, &mut s, sql, req.clone())["results"][0]["hits"][0]["id"],
        50
    );
    req["timeout_ms"] = json!(0);
    assert!(try_call(&db, &mut s, sql, req).is_err());
}

#[test]
fn bm25_phrase_rrf_and_correction_budget() {
    let db = engine();
    let mut s = Session::default();
    exec(
        &db,
        &mut s,
        "TABLE docs {id i64 PRIMARY KEY, body str, cost i64, correction bool, v vec<f32,2>, VECTOR INDEX idx(v) USING HNSW METRIC cosine};",
    );
    exec(
        &db,
        &mut s,
        "PUT docs {id:1,body:'Verksted ledig v1.2',cost:3,correction:false,v:[1.0,0.0]}, {id:2,body:'v1.2 is cancelled',cost:4,correction:true,v:[0.0,1.0]};",
    );
    let sql = "SEARCH docs $r;";
    let mut req = json!({"limit":5,"inputs":[{"id":"p","text":"v1.2 is"}],"lexical":{"column":"body","phrase":true,"keep_punctuation":true}});
    let res = call(&db, &mut s, sql, req.clone());
    assert_eq!(res["results"][0]["hits"].as_array().unwrap().len(), 1);
    assert_eq!(res["results"][0]["hits"][0]["id"], 2);
    req["column"] = json!("v");
    req["inputs"][0]["vector"] = json!([1, 0]);
    req["cost"] = json!({"column":"cost","profile":"tokens","budget":4,"required":"correction"});
    let res = call(&db, &mut s, sql, req.clone());
    assert_eq!(res["results"][0]["hits"][0]["text_rank"], 1);
    assert_eq!(res["results"][0]["hits"][0]["vector_rank"], 2);
    assert_eq!(res["results"][0]["omitted"], 1);
    req["cost"]["budget"] = json!(3);
    assert_eq!(
        call(&db, &mut s, sql, req)["results"][0]["incomplete"],
        true
    );
}

#[test]
fn journal_is_atomic_resumable_and_scoped_across_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("archive.hpqldb");
    let key = hpql_crypto::MasterKey::generate();
    let open =
        || Engine::open(Arc::new(RedbStorage::open_encrypted(&path, &key).unwrap())).unwrap();
    let mut s = Session::default();
    let db = open();
    let feed = "CHANGES docs $r;";
    exec(
        &db,
        &mut s,
        "TABLE docs {id i64 PRIMARY KEY, version i64, valid_from i64, valid_to i64?, body str, v vec<f32,2>, VECTOR INDEX idx (v) USING HNSW METRIC cosine};",
    );
    call(
        &db,
        &mut s,
        "TRACK docs $r;",
        json!({"retention":5,"history":true,"version":"version"}),
    );
    let before = call(&db, &mut s, feed, json!({}))["through"].clone();
    let put = "PUT docs {id:1,version:1,valid_from:10,valid_to:20,body:'march',v:[1.0,0.0]}, {id:2,version:1,valid_from:11,body:'may',v:[0.0,1.0]};";
    exec(&db, &mut s, "BEGIN;");
    exec(&db, &mut s, put);
    assert_eq!(call(&db, &mut s, feed, json!({}))["through"], before);
    exec(&db, &mut s, "ROLLBACK;");
    assert_eq!(call(&db, &mut s, feed, json!({}))["through"], before);
    exec(&db, &mut s, put);
    let first = call(&db, &mut s, feed, json!({"since":before,"limit":1}));
    assert_eq!(first["events"][0]["end"], false);
    assert_eq!(first["events"][0]["event"]["ordinal"], 0);
    assert!(try_call(&db, &mut s, feed, json!({"through": first["next"]})).is_err());
    assert!(
        try_call(
            &db,
            &mut s,
            "HISTORY docs $r;",
            json!({"id":1,"as_of":first["next"], "fields":["body"]})
        )
        .is_err()
    );
    drop(db);
    let db = open();
    exec(
        &db,
        &mut s,
        "UPDATE docs WHERE id=1 SET version=2,body='july';",
    );
    let next = call(
        &db,
        &mut s,
        feed,
        json!({"since":first["next"],"through":first["through"]}),
    );
    assert_eq!(
        next["events"][0]["event"]["commit"],
        first["events"][0]["event"]["commit"]
    );
    assert_eq!(next["events"][0]["end"], true);
    assert_eq!(next["backlog"], 0);
    assert_eq!(next["lag"], 1);
    let h = "HISTORY docs $r;";
    let mut req = json!({"id":1,"as_of":first["through"],"fields":["body"],"valid_at":15,"valid_from":"valid_from","valid_to":"valid_to"});
    assert_eq!(call(&db, &mut s, h, req.clone())["row"]["body"], "march");
    req["valid_at"] = json!(20);
    assert_eq!(call(&db, &mut s, h, req.clone())["row"], Json::Null);
    req["valid_at"] = json!(10);
    let QueryResult::Rows { rows, .. } = db
        .execute_str(
            &mut s,
            "GET docs NEAR(v,[1.0,0.0],LIMIT 1) SELECT id;",
            &Params::new(),
        )
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(rows[0].values[0], Value::I64(1));
    exec(&db, &mut s, "DELETE docs WHERE id=1;");
    assert_eq!(call(&db, &mut s, h, req.clone())["row"], Json::Null);
    exec(
        &db,
        &mut s,
        "PUT docs {id:1,version:3,valid_from:1,body:'new',v:[1.0,0.0]};",
    );
    assert_eq!(call(&db, &mut s, h, req)["row"], Json::Null);
    exec(&db, &mut s, "DELETE docs WHERE id=1;");
    assert!(matches!(
        try_call(&db, &mut s, feed, json!({"since":before})),
        Err(HpqlError::Resnapshot)
    ));
    call(
        &db,
        &mut s,
        "TRACK docs $r;",
        json!({"reset":true,"retention":3}),
    );
    assert!(matches!(
        try_call(&db, &mut s, feed, json!({"since":next["next"]})),
        Err(HpqlError::Resnapshot)
    ));
}

#[test]
fn traversal_detects_cycles_and_rejects_unapproved_links() {
    let db = engine();
    let mut s = Session::default();
    exec(
        &db,
        &mut s,
        "TABLE edges {id i64 PRIMARY KEY, a i64,b i64,kind str,status str, INDEX src(a), INDEX dst(b)};",
    );
    exec(
        &db,
        &mut s,
        "PUT edges {id:1,a:1,b:2,kind:'supports',status:'accepted'}, {id:2,a:2,b:1,kind:'supports',status:'accepted'}, {id:3,a:2,b:3,kind:'supports',status:'rejected'}, {id:4,a:2,b:4,kind:'supports',status:'accepted'};",
    );
    let q = "TRAVERSE edges $r;";
    let mut req = json!({"start":1,"source":"a","target":"b","direction":"out","filter":{"status":"accepted"},"kind":"kind","types":["supports"],"max_hops":3,"fan_out":3,"max_visited":50});
    let result = call(&db, &mut s, q, req.clone());
    assert_eq!(result["paths"].as_array().unwrap().len(), 2);
    assert_eq!(result["paths"][1]["nodes"], json!([1, 2, 4]));
    req["max_visited"] = json!(1);
    assert_eq!(call(&db, &mut s, q, req)["truncated"], true);
}

#[test]
fn source_revision_prevents_stale_semantic_or_lexical_hits() {
    let db = engine();
    let mut s = Session::default();
    exec(
        &db,
        &mut s,
        "TABLE source {id i64 PRIMARY KEY, version i64, visible bool};",
    );
    exec(
        &db,
        &mut s,
        "TABLE derived {id i64 PRIMARY KEY, src i64, rev i64, body str, v vec<f32,2>, INDEX by_src(src), VECTOR INDEX idx (v) USING HNSW METRIC cosine};",
    );
    exec(&db, &mut s, "PUT source {id: 1, version: 3, visible:true};");
    exec(
        &db,
        &mut s,
        "PUT derived {id: 2,src:1,rev:3,body:'Skur',v:[1.0,0.0]};",
    );
    let r = json!({"inputs":[{"id":"a","text":"skur","vector":[1,0]}],"column":"v","limit":1,"lexical":{"column":"body"},"dependencies":[{"table":"source","source_id":"src","source_version":"rev","version":"version","filter":{"visible":true}}]});
    let hits =
        |s: &mut Session| call(&db, s, "SEARCH derived $r;", r.clone())["eligible_keys"].clone();
    assert_eq!(hits(&mut s), 1);
    exec(&db, &mut s, "BEGIN;");
    exec(&db, &mut s, "UPDATE source WHERE id=1 SET version=4;");
    assert_eq!(hits(&mut s), 0);
    exec(&db, &mut s, "ROLLBACK;");
    assert_eq!(hits(&mut s), 1);
    exec(&db, &mut s, "UPDATE source WHERE id=1 SET visible=false;");
    assert_eq!(hits(&mut s), 0);
    exec(&db, &mut s, "DELETE source WHERE id=1;");
    assert_eq!(hits(&mut s), 0);
}

#[test]
fn required_reversal_outside_shortlists_precedes_context_and_respects_scope() {
    let db = engine();
    let mut s = Session::default();
    exec(
        &db,
        &mut s,
        "TABLE notes {id i64 PRIMARY KEY, owner_id i64, family i64, body str, cost i64, required bool, expires timestamp, v vec<f32,2>, INDEX scope(owner_id), VECTOR INDEX idx(v) USING HNSW METRIC cosine, TTL expires};",
    );
    exec(&db, &mut s, "PUT notes
        {id:1,owner_id:1,family:9,body:'workshop',cost:2,required:false,expires:4102444800000000,v:[1.0,0.0]},
        {id:2,owner_id:1,family:9,body:'cancelled',cost:4,required:true,expires:4102444800000000,v:[-1.0,0.0]},
        {id:3,owner_id:2,family:9,body:'workshop',cost:1,required:true,expires:4102444800000000,v:[1.0,0.0]},
        {id:4,owner_id:1,family:9,body:'workshop',cost:1,required:true,expires:1,v:[1.0,0.0]};");
    let mut req = json!({"inputs":[{"id":"a","text":"workshop","vector":[1,0]}],"column":"v","limit":1,"lexical":{"column":"body","depth":1},"group_by":"family","cost":{"column":"cost","profile":"tokens","budget":6,"required":"required"}});
    let q = "SEARCH notes $r;";
    assert!(try_call(&db, &mut s, q, req.clone()).is_err());
    req["filter"] = json!({"owner_id":1});
    let res = &call(&db, &mut s, q, req.clone())["results"][0];
    assert_eq!(res["hits"][0]["id"], 1);
    assert_eq!(res["corrections"][0]["id"], 2);
    assert_eq!(res["used_cost"], 6);
    assert_eq!(res["incomplete"], false);
    req["cost"]["budget"] = json!(3);
    let res = &call(&db, &mut s, q, req)["results"][0];
    assert_eq!(res["incomplete"], true);
    assert_eq!(res["omitted"], 1);
}

#[test]
fn logical_restore_requires_bootstrap_and_does_not_expose_before_images() {
    let db = engine();
    let mut s = Session::default();
    exec(
        &db,
        &mut s,
        "TABLE notes {id i64 PRIMARY KEY, version i64, body str};",
    );
    let track = json!({"retention":20,"version":"version","history":true});
    call(&db, &mut s, "TRACK notes $r;", track.clone());
    exec(&db, &mut s, "PUT notes {id:1,version:1,body:'first'};");
    assert!(
        db.execute_str(
            &mut s,
            "ALTER TABLE notes DROP COLUMN version;",
            &Params::new()
        )
        .is_err()
    );
    let saved = db.snapshot().unwrap();
    exec(
        &db,
        &mut s,
        "UPDATE notes WHERE id=1 SET version=2,body='later';",
    );
    let through = call(&db, &mut s, "CHANGES notes $r;", json!({}))["through"].clone();
    let restored = engine();
    restored.migrate_from_snapshot(&saved).unwrap();
    for tracked in [false, true] {
        if tracked {
            call(&restored, &mut s, "TRACK notes $r;", track.clone());
        }
        assert!(matches!(
            try_call(
                &restored,
                &mut s,
                "CHANGES notes $r;",
                json!({"since":through})
            ),
            Err(HpqlError::Resnapshot)
        ));
    }
}

#[test]
fn indexed_distance_counters_and_redaction() {
    let db = engine();
    let mut s = Session::default();
    exec(
        &db,
        &mut s,
        "TABLE points {id i64 PRIMARY KEY, kind str, v vec<f32,2>, INDEX by_kind(kind), VECTOR INDEX vecidx(v) USING HNSW METRIC cosine};",
    );
    exec(&db, &mut s, "BEGIN;");
    for id in 1..=240 {
        let kind = if id % 2 == 0 { "private" } else { "other" };
        exec(
            &db,
            &mut s,
            &format!("PUT points {{id:{id},kind:'{kind}',v:[1.0,0.0]}};"),
        );
    }
    exec(&db, &mut s, "COMMIT;");
    let q = hpql_lang::parse_statement(
        "EXPLAIN ANALYZE GET points WHERE kind='private' NEAR(v,[1.0,0.0],LIMIT 5) SELECT id,kind;",
    )
    .unwrap();
    let QueryResult::Explain(plan) = db
        .execute_limited(
            &mut s,
            &q,
            &Params::new(),
            &QueryLimits::new(1 << 24, 1 << 23, 10_000_000),
        )
        .unwrap()
    else {
        panic!()
    };
    assert!(!plan.contains("private"));
    let p: Json = serde_json::from_str(&plan).unwrap();
    assert_eq!(p["vector"]["vectors_scored"], 120);
    // The sixth row establishes whether another page exists.
    assert_eq!(p["vector"]["rows_fetched"], 6);
    assert_eq!(p["vector"]["whole_index_passes"], 0);
    assert!(p["bytes_returned"].as_u64().unwrap() > 0);
    assert!(p["work_charged"].as_u64().unwrap() < 10_000_000);
}

#[test]
fn skewed_equalities_probe_index_keys_before_fetching_rows() {
    let db = engine();
    let mut s = Session::default();
    exec(
        &db,
        &mut s,
        "TABLE docs {id i64 PRIMARY KEY,owner_id i64,status str,v vec<f32,2>,INDEX common(owner_id),INDEX rare(status),VECTOR INDEX idx(v) USING HNSW METRIC cosine};",
    );
    exec(&db, &mut s, "BEGIN;");
    for id in 0..200 {
        let status = if id < 3 { "saved" } else { "other" };
        exec(
            &db,
            &mut s,
            &format!("PUT docs {{id:{id},owner_id:1,status:'{status}',v:[1.0,0.0]}};"),
        );
    }
    exec(&db, &mut s, "COMMIT;");
    let q = "EXPLAIN ANALYZE GET docs WHERE owner_id=1 AND status='saved' NEAR(v,[1.0,0.0],LIMIT 5) SELECT id;";
    let QueryResult::Explain(plan) = db.execute_str(&mut s, q, &Params::new()).unwrap() else {
        panic!()
    };
    assert!(plan.contains("USING rare"));
    let req = json!({"column":"v","filter":{"owner_id":1,"status":"saved"},"inputs":[{"id":"a","vector":[1,0]}],"limit":5});
    let result = call(&db, &mut s, "SEARCH docs $r;", req);
    assert_eq!(result["rows_fetched"], 3);
    assert_eq!(result["vectors_scored"], 3);
}

#[test]
fn one_temporal_interval_for_lexical_and_vector_and_owner_fences_on_history() {
    let db = engine();
    let mut s = Session::default();
    exec(
        &db,
        &mut s,
        "TABLE docs {id i64 PRIMARY KEY,owner_id i64,code str,v vec<f32,2>,lo i64?,hi i64?,VECTOR INDEX idx(v) USING HNSW METRIC cosine};",
    );
    call(
        &db,
        &mut s,
        "TRACK docs $r;",
        json!({"retention":10,"history":true}),
    );
    exec(
        &db,
        &mut s,
        "PUT docs {id:1,owner_id:1,code:'v1.2',v:[1.0,0.0],hi:10},{id:2,owner_id:1,code:'v1.2',v:[0.0,1.0],lo:10};",
    );
    let at = call(&db, &mut s, "CHANGES docs $r;", json!({}))["through"].clone();
    let req = json!({"column":"v","lexical":{"column":"code"},"inputs":[{"id":"a","text":"v1.2","vector":[1,0]}],"limit":5,"filter":{"owner_id":1},"valid_at":10,"valid_from":"lo","valid_to":"hi"});
    let out = call(&db, &mut s, "SEARCH docs $r;", req);
    assert_eq!(out["vectors_scored"], 1);
    assert_eq!(out["results"][0]["hits"][0]["id"], 2);
    assert_eq!(out["results"][0]["hits"][0]["text_rank"], 1);
    exec(&db, &mut s, "UPDATE docs WHERE id=2 SET owner_id=2;");
    let past = call(
        &db,
        &mut s,
        "HISTORY docs $r;",
        json!({"id":2,"fields":["code"],"as_of":at}),
    );
    assert_eq!(past["row"], Json::Null);
}

#[test]
fn graph_can_reach_all_separated_clusters_from_one_entry() {
    let db = engine();
    let mut s = Session::default();
    exec(
        &db,
        &mut s,
        "TABLE points {id i64 PRIMARY KEY,v vec<f32,2>,VECTOR INDEX idx(v) USING HNSW METRIC l2};",
    );
    exec(&db, &mut s, "BEGIN;");
    for id in 0..96 {
        let x = id / 12 * 100;
        exec(
            &db,
            &mut s,
            &format!("PUT points {{id:{id}, v:[{x}.0,1.0]}};"),
        );
    }
    exec(&db, &mut s, "COMMIT;");
    let inputs: Vec<_> = (0..8)
        .map(|i| json!({"id":i.to_string(),"vector":[i*100,1]}))
        .collect();
    let mut req = json!({"column":"v","limit":10,"inputs":inputs,"effort":96,"degree":4});
    let exact = call(&db, &mut s, "SEARCH points $r;", req.clone());
    req["mode"] = json!("approximate");
    let graph = call(&db, &mut s, "SEARCH points $r;", req);
    assert_eq!(graph["results"], exact["results"]);
    assert_eq!(graph["indexed_vectors"], 96);
    assert!(graph["graph_bytes"].as_u64().unwrap() > 0);
}

fn seed_passages(db: &Engine, s: &mut Session) {
    exec(
        db,
        s,
        "TABLE originals {id i64 PRIMARY KEY, rev i64, owner_id i64, visible bool};",
    );
    exec(
        db,
        s,
        "TABLE passages {id i64 PRIMARY KEY, owner_id i64, profile_id i64, active bool, family i64, parent i64, rev i64, lo i64, hi i64?, body str, v vec<f32,2>, INDEX scope(owner_id,profile_id,active), VECTOR INDEX idx(v) USING HNSW METRIC dot};",
    );
    exec(db, s, "BEGIN;");
    exec(
        db,
        s,
        "PUT originals {id:1,rev:1,owner_id:1,visible:false},{id:2,rev:2,owner_id:1,visible:true},{id:3,rev:1,owner_id:2,visible:true},{id:4,rev:1,owner_id:1,visible:true},{id:5,rev:1,owner_id:1,visible:true};",
    );
    for id in 1..=384 {
        let parent = match id {
            1..=80 => 1,
            81..=100 => 2,
            101..=120 => 3,
            121..=129 => 4,
            _ => 5,
        };
        let hi = if id == 121 { "10" } else { "null" };
        let body = if id <= 129 { "part-23" } else { "other" };
        exec(
            db,
            s,
            &format!(
                "PUT passages {{id:{id},owner_id:1,profile_id:1,active:true,family:{},parent:{parent},rev:1,lo:10,hi:{hi},body:'{body}',v:[{}.0,1.0]}};",
                id / 2,
                400 - id
            ),
        );
    }
    exec(db, s, "COMMIT;");
}

#[test]
fn packed_search_continues_past_rejections_and_never_reuses_stale_postings() {
    let db = engine();
    let mut s = Session::default();
    let mut writer = Session::default();
    seed_passages(&db, &mut s);
    let q = "SEARCH passages $r;";
    let request = json!({
        "column":"v","limit":5,"group_by":"family","fields":["body"],"version":"rev",
        "inputs":[{"id":"now","profile":1,"vector":[1,0],"text":"part-23"}],
        "filter":{"owner_id":1,"profile_id":1,"active":true},
        "valid_at":10,"valid_from":"lo","valid_to":"hi",
        "dependencies":[{"table":"originals","source_id":"parent","source_version":"rev","version":"rev","filter":{"visible":true}}]
    });
    let mut estimate = request.clone();
    estimate["estimate_only"] = json!(true);
    let plan = call(&db, &mut s, q, estimate);
    assert_eq!(plan["vectors_scored"], 0);
    assert_eq!(plan["rows_fetched"], 0);
    assert_eq!(plan["estimate"]["rows"], 383);
    assert_eq!(plan["estimate"]["exact_scope"], false);
    assert_eq!(plan["estimate"]["work_per_input"], 766);
    let exact = call(&db, &mut s, q, request.clone());
    assert_eq!(exact["plan"], "PACKED_SCOPE EXACT");
    assert_eq!(exact["rows_fetched"], 5);
    assert_eq!(exact["eligibility_deferred"], true);
    assert_eq!(exact["dependency_rejections"], 120);
    assert_eq!(exact["results"][0]["hits"][0]["id"], 122);
    assert_eq!(exact["results"][0]["hits"][4]["id"], 130);
    let mut hybrid = request.clone();
    hybrid["lexical"] = json!({"column":"body","keep_punctuation":true,"depth":8});
    let cold = call(&db, &mut s, q, hybrid.clone());
    assert_eq!(cold["scope_cached"], false);
    assert_eq!(cold["dependency_checks"], 383);
    assert_eq!(cold["eligible_keys"], 263);
    assert_eq!(cold["results"][0]["hits"][0]["text_rank"], 1);
    exec(&db, &mut s, "BEGIN;");
    let warm = call(&db, &mut s, q, hybrid.clone());
    assert_eq!(warm["scope_cached"], true);
    assert_eq!(warm["dependency_checks"], 0);
    assert_eq!(warm["results"], cold["results"]);
    exec(&db, &mut writer, "UPDATE originals WHERE id=4 SET rev=2;");
    let pinned = call(&db, &mut s, q, hybrid.clone());
    assert_eq!(pinned["results"], cold["results"]);
    assert_eq!(pinned["boundary"], warm["boundary"]);
    exec(&db, &mut s, "ROLLBACK;");
    let current = call(&db, &mut s, q, hybrid.clone());
    assert_eq!(current["scope_cached"], false);
    assert_eq!(current["results"][0]["hits"][0]["id"], 130);
    assert!(current["results"][0]["hits"][0]["text_rank"].is_null());
    exec(&db, &mut s, "BEGIN;");
    exec(&db, &mut s, "UPDATE originals WHERE id=4 SET rev=1;");
    assert_eq!(
        call(&db, &mut s, q, request.clone())["results"],
        exact["results"]
    );
    assert_eq!(
        call(&db, &mut s, q, hybrid.clone())["results"],
        cold["results"]
    );
    exec(&db, &mut s, "ROLLBACK;");
    exec(&db, &mut s, "DELETE passages WHERE id=130;");
    exec(
        &db,
        &mut s,
        "UPDATE passages WHERE id=131 SET active=false;",
    );
    exec(
        &db,
        &mut s,
        "UPDATE passages WHERE id=132 SET body='part-23';",
    );
    let changed = call(&db, &mut s, q, hybrid);
    assert_eq!(changed["results"][0]["hits"][0]["id"], 132);
    assert_eq!(changed["results"][0]["hits"][0]["text_rank"], 1);
    let mut reverse = request;
    reverse["inputs"][0]["vector"] = json!([-1, 0]);
    assert_eq!(
        call(&db, &mut s, q, reverse)["results"][0]["hits"][0]["id"],
        384
    );
}

#[test]
fn hybrid_widens_only_within_the_requested_budget() {
    let db = engine();
    let mut s = Session::default();
    exec(
        &db,
        &mut s,
        "TABLE repeated {id i64 PRIMARY KEY, family i64, body str, v vec<f32,2>, VECTOR INDEX idx(v) USING HNSW METRIC cosine};",
    );
    exec(&db, &mut s, "BEGIN;");
    for id in 1..=104 {
        let body = if id <= 100 { "project kit-14" } else { "other" };
        exec(
            &db,
            &mut s,
            &format!(
                "PUT repeated {{id:{id},family:{},body:'{body}',v:[1.0,{}.0]}};",
                (id - 99).max(1),
                (id - 100).max(0)
            ),
        );
    }
    exec(&db, &mut s, "COMMIT;");
    let q = "SEARCH repeated $r;";
    let mut req = json!({"column":"v","group_by":"family","limit":5,
        "inputs":[{"id":"probe","text":"kit-14","vector":[1,0]}],
        "lexical":{"column":"body","keep_punctuation":true,"depth":80}});
    let fixed = call(&db, &mut s, q, req.clone());
    let first = &fixed["results"][0];
    assert_eq!(first["hits"].as_array().unwrap().len(), 1);
    assert_eq!(first["vector_truncated"], true);
    assert_eq!(first["text_truncated"], true);
    assert_eq!(first["incomplete"], false);
    assert_eq!(first["depth_used"], 80);
    req["lexical"]["max_depth"] = json!(100);
    let capped = call(&db, &mut s, q, req.clone());
    assert_eq!(capped["results"][0]["text_truncated"], false);
    assert_eq!(capped["results"][0]["vector_truncated"], true);
    assert_eq!(capped["results"][0]["depth_used"], 100);
    req["lexical"]["max_depth"] = json!(104);
    let full = call(&db, &mut s, q, req.clone());
    let result = &full["results"][0];
    assert_eq!(result["hits"].as_array().unwrap().len(), 5);
    assert_eq!(result["depth_used"], 104);
    assert_eq!(result["vector_truncated"], false);
    assert_eq!(result["text_truncated"], false);
    req["lexical"]["max_depth"] = json!(79);
    assert!(try_call(&db, &mut s, q, req).is_err());
}

#[test]
fn excluded_long_prose_never_changes_the_condition_plan_or_idf() {
    let db = engine();
    let mut s = Session::default();
    exec(
        &db,
        &mut s,
        "TABLE textrows {id i64 PRIMARY KEY, owner_id i64, kind str, body str, v vec<f32,2>, INDEX scope(owner_id,kind), VECTOR INDEX idx(v) USING HNSW METRIC dot};",
    );
    exec(&db, &mut s, "BEGIN;");
    for id in 1..=270 {
        let body = if id == 1 {
            "left"
        } else if id == 270 {
            "right"
        } else {
            "other"
        };
        exec(
            &db,
            &mut s,
            &format!(
                "PUT textrows {{id:{id},owner_id:1,kind:'condition',body:'{body}',v:[1.0,0.0]}};"
            ),
        );
    }
    exec(
        &db,
        &mut s,
        &format!(
            "PUT textrows {{id:271,owner_id:1,kind:'original',body:'{}',v:[10.0,0.0]}};",
            "x".repeat(256)
        ),
    );
    exec(&db, &mut s, "COMMIT;");
    let q = "SEARCH textrows $r;";
    let mut req = json!({"column":"v","filter":{"owner_id":1,"kind":"condition"},"group_by":"id",
        "inputs":[{"id":"now","text":"left right","vector":[1,0]}],"limit":5,"lexical":{"column":"body"}});
    let before = call(&db, &mut s, q, req.clone());
    assert_eq!(before["rows_fetched"], 5);
    assert_eq!(before["results"][0]["hits"][0]["id"], 1);
    exec(
        &db,
        &mut s,
        &format!(
            "UPDATE textrows WHERE id=271 SET body='left {}';",
            "x".repeat(252)
        ),
    );
    let after = call(&db, &mut s, q, req.clone());
    assert_eq!(after["plan"], "PACKED_SCOPE EXACT + BM25 + RRF");
    assert_eq!(after["rows_fetched"], before["rows_fetched"]);
    assert_eq!(after["text_rows_fetched"], 0);
    assert_eq!(after["results"], before["results"]);
    assert!(after["fallback_reason"].is_null());

    // A phrase beyond byte 256 and position 127, including a repeated term,
    // a Unicode character and an earlier non-matching occurrence.
    let prose = format!("blå feil {}blå blå dør", "ord ".repeat(160));
    exec(
        &db,
        &mut s,
        &format!("UPDATE textrows WHERE id=270 SET body='{prose}';"),
    );
    req["inputs"][0]["text"] = json!("BLÅ blå dør");
    req["lexical"]["phrase"] = json!(true);
    req["fields"] = json!(["body"]);
    let cold = call(&db, &mut s, q, req.clone());
    assert_eq!(cold["text_rows_fetched"], 1);
    assert_eq!(cold["rows_fetched"], 6);
    let winner = &cold["results"][0]["hits"][1];
    assert_eq!(winner["id"], 270);
    assert_eq!(winner["text_rank"], 1);
    assert_eq!(winner["fields"]["body"], prose);
    let warm = call(&db, &mut s, q, req.clone());
    assert_eq!(warm["text_rows_fetched"], 0);
    assert_eq!(warm["rows_fetched"], 5);
    assert_eq!(warm["results"], cold["results"]);
    exec(&db, &mut s, "BEGIN;");
    let pinned = call(&db, &mut s, q, req.clone());
    exec(
        &db,
        &mut Session::default(),
        "UPDATE textrows WHERE id=270 SET body='blå dør blå';",
    );
    assert_eq!(
        call(&db, &mut s, q, req.clone())["results"],
        pinned["results"]
    );
    exec(&db, &mut s, "ROLLBACK;");
    let changed = call(&db, &mut s, q, req);
    assert_eq!(changed["text_rows_fetched"], 0);
    assert!(
        changed["results"][0]["hits"]
            .as_array()
            .unwrap()
            .iter()
            .all(|h| h["text_rank"].is_null())
    );
}

fn family_fixture(db: &Engine, s: &mut Session) {
    exec(
        db,
        s,
        "TABLE parents {id i64 PRIMARY KEY, owner_id i64, rev i64, visible bool};",
    );
    exec(
        db,
        s,
        "TABLE packets {id i64 PRIMARY KEY, owner_id i64, family i64, parent i64, revision i64, lo i64, hi i64, units i64, reversal bool, body str, v vec<f32,2>, INDEX by_family(family), INDEX scope(owner_id), VECTOR INDEX idx(v) USING HNSW METRIC dot};",
    );
    exec(db, s, "BEGIN;");
    exec(
        db,
        s,
        "PUT parents {id:1,owner_id:1,rev:1,visible:true},{id:2,owner_id:1,rev:1,visible:false};",
    );
    for id in 0..300 {
        let group = id / 3;
        let score = if id % 3 == 0 { 100 - group } else { -100 };
        exec(
            db,
            s,
            &format!(
                "PUT packets {{id:{id},owner_id:1,family:{group},parent:1,revision:1,lo:1,hi:11,units:4,reversal:{},body:'row {id}',v:[{score}.0,1.0]}};",
                id % 3 == 1
            ),
        );
    }
    // Highly ranked but ineligible siblings of the first winner.
    for (id, owner, parent, rev, hi) in [
        (300, 2, 1, 1, 11),
        (301, 1, 2, 1, 11),
        (302, 1, 1, 2, 11),
        (303, 1, 1, 1, 10),
    ] {
        exec(
            db,
            s,
            &format!(
                "PUT packets {{id:{id},owner_id:{owner},family:0,parent:{parent},revision:{rev},lo:1,hi:{hi},units:100,reversal:true,body:'excluded',v:[999.0,0.0]}};"
            ),
        );
    }
    exec(db, s, "COMMIT;");
}

#[test]
fn indexed_family_expansion_shares_one_budget_and_one_boundary() {
    let db = engine();
    let mut s = Session::default();
    family_fixture(&db, &mut s);
    let q = "SEARCH packets $r;";
    let mut req = json!({"column":"v","filter":{"owner_id":1},"group_by":"family","version":"revision",
        "inputs":[{"id":"p","vector":[1,0]}],"limit":5,"fields":["body","reversal"],
        "valid_at":10,"valid_from":"lo","valid_to":"hi",
        "dependencies":[{"table":"parents","source_id":"parent","source_version":"revision","version":"rev","filter":{"visible":true}}],
        "cost":{"column":"units","profile":"fixture","budget":60,"required":"reversal"}});
    let standard = call(&db, &mut s, q, req.clone());
    assert_eq!(standard["plan"], "PACKED_SCOPE EXACT");
    assert_eq!(standard["family_plan"], "INDEX_SCAN USING by_family");
    assert_eq!(standard["rows_fetched"], 19);
    assert_eq!(standard["family_rows_fetched"], 19);
    assert_eq!(standard["results"][0]["used_cost"], 40);
    assert_eq!(standard["results"][0]["context"], json!([]));
    req["family_limit"] = json!(3);
    let expanded = call(&db, &mut s, q, req.clone());
    let result = &expanded["results"][0];
    assert_eq!(result["used_cost"], 60);
    assert_eq!(result["incomplete"], false);
    for (offset, part) in [(0, "hits"), (1, "corrections"), (2, "context")] {
        let rows = result[part].as_array().unwrap();
        assert_eq!(rows.len(), 5);
        for (i, row) in rows.iter().enumerate() {
            assert_eq!(row["id"], i * 3 + offset);
            assert_eq!(row["fields"]["reversal"], offset == 1);
        }
    }
    exec(&db, &mut s, "BEGIN;");
    exec(&db, &mut s, "UPDATE packets WHERE id=299 SET units=5;");
    let reference = call(&db, &mut s, q, req.clone());
    assert_eq!(reference["fallback_reason"], "transaction_writes");
    assert_eq!(reference["results"], expanded["results"]);
    exec(&db, &mut s, "ROLLBACK;");

    req["cost"]["budget"] = json!(39);
    let limited = call(&db, &mut s, q, req.clone());
    assert_eq!(limited["results"][0]["used_cost"], 36);
    assert_eq!(
        limited["results"][0]["corrections"]
            .as_array()
            .unwrap()
            .len(),
        5
    );
    assert_eq!(limited["results"][0]["hits"].as_array().unwrap().len(), 4);
    assert_eq!(limited["results"][0]["incomplete"], false);
    req["cost"]["budget"] = json!(19);
    assert_eq!(
        call(&db, &mut s, q, req.clone())["results"][0]["incomplete"],
        true
    );

    req["cost"]["budget"] = json!(60);
    exec(&db, &mut s, "BEGIN;");
    let before = call(&db, &mut s, q, req.clone());
    exec(
        &db,
        &mut Session::default(),
        "UPDATE packets WHERE id=1 SET reversal=false;",
    );
    let pinned = call(&db, &mut s, q, req.clone());
    assert_eq!(pinned["boundary"], before["boundary"]);
    assert_eq!(pinned["results"], before["results"]);
    exec(&db, &mut s, "ROLLBACK;");
    let current = call(&db, &mut s, q, req.clone());
    assert_eq!(
        current["results"][0]["corrections"]
            .as_array()
            .unwrap()
            .len(),
        4
    );
    assert_eq!(
        current["results"][0]["context"].as_array().unwrap().len(),
        6
    );
    req["cost"] = Json::Null;
    assert!(try_call(&db, &mut s, q, req).is_err());
}

#[test]
fn full_text_and_required_evidence_share_parent_checks_without_a_family_index() {
    let db = engine();
    let mut s = Session::default();
    exec(
        &db,
        &mut s,
        "TABLE revisions {id i64 PRIMARY KEY, rev i64};",
    );
    exec(&db, &mut s, "PUT revisions {id:1,rev:1},{id:2,rev:2};");
    exec(
        &db,
        &mut s,
        "TABLE snippets {id i64 PRIMARY KEY, family i64, parent i64, rev i64, units i64, required bool, body str, v vec<f32,2>, VECTOR INDEX idx(v) USING HNSW METRIC dot};",
    );
    let prose = format!("{}remember the garage", "note ".repeat(128));
    for (id, parent, required) in [(1, 1, false), (2, 1, true), (3, 1, true), (4, 2, true)] {
        exec(
            &db,
            &mut s,
            &format!(
                "PUT snippets {{id:{id},family:1,parent:{parent},rev:1,units:1,required:{required},body:'{prose}',v:[{}.0,0.0]}};",
                5 - id
            ),
        );
    }
    let req = json!({"column":"v","limit":1,"inputs":[{"id":"q","text":"remember the garage","vector":[1,0]}],
        "group_by":"family","family_limit":3,"lexical":{"column":"body","depth":1,"phrase":true},
        "dependencies":[{"table":"revisions","source_id":"parent","source_version":"rev","version":"rev"}],
        "cost":{"column":"units","required":"required","budget":3,"profile":"fixture"}});
    let q = "SEARCH snippets $r;";
    let cold = call(&db, &mut s, q, req.clone());
    assert_eq!(cold["eligible_keys"], 3);
    assert_eq!(cold["text_rows_fetched"], 3);
    assert_eq!(cold["family_rows_fetched"], 3);
    assert_eq!(cold["fallback_reason"], "missing_family_index");
    assert_eq!(cold["family_plan"], "PACKED_SCOPE SCAN");
    let packet = &cold["results"][0];
    assert_eq!(packet["hits"][0]["id"], 1);
    assert_eq!(packet["corrections"][0]["id"], 2);
    assert_eq!(packet["corrections"][1]["id"], 3);
    assert_eq!(packet["used_cost"], 3);
    assert_eq!(packet["incomplete"], false);
    assert_eq!(packet["text_truncated"], true);
    let warm = call(&db, &mut s, q, req.clone());
    assert_eq!(warm["text_rows_fetched"], 0);
    assert_eq!(cold["results"], warm["results"]);
    exec(&db, &mut s, "UPDATE revisions WHERE id=2 SET rev=1;");
    let fresh = call(&db, &mut s, q, req);
    assert_eq!(fresh["text_rows_fetched"], 1);
    assert_eq!(fresh["text_rows_reused"], 3);
    assert_eq!(fresh["text_rows_indexed"], 1);
    assert_eq!(fresh["results"][0]["incomplete"], false);
    assert!(fresh["results"][0]["hits"].as_array().unwrap().is_empty());
    assert_eq!(
        fresh["results"][0]["corrections"].as_array().unwrap().len(),
        3
    );
}

fn lexical_fixture(db: &Engine, s: &mut Session) -> Json {
    exec(
        db,
        s,
        "TABLE notes {id i64 PRIMARY KEY, selected bool, lo i64, hi i64, body str?, v vec<f32,2>, VECTOR INDEX idx(v) USING HNSW METRIC dot};",
    );
    let filler = "nå ".repeat(120);
    for (id, selected, hi, text) in [
        (1, true, 6, format!("{filler} aurora fjord")),
        (2, true, 12, format!("{filler} aurora aurora")),
        (3, false, 12, format!("fjord {filler}")),
        (4, false, 12, "fjord fjord".into()),
    ] {
        exec(
            db,
            s,
            &format!(
                "PUT notes {{id:{id},selected:{selected},lo:1,hi:{hi},body:'{text}',v:[1.0,0.0]}};"
            ),
        );
    }
    exec(
        db,
        s,
        "PUT notes {id:5,selected:true,lo:1,hi:12,body:null,v:[1.0,0.0]};",
    );
    json!({"column":"v","limit":5,"inputs":[{"id":"q","vector":[1,0],"text":"aurora fjord"}],
        "valid_at":2,"valid_from":"lo","valid_to":"hi","lexical":{"column":"body","phrase":true}})
}

#[test]
fn lexical_segments_follow_text_revisions_and_verified_time_ranges() {
    let db = engine();
    let mut s = Session::default();
    let mut req = lexical_fixture(&db, &mut s);
    let q = "SEARCH notes $r;";
    let full = call(&db, &mut s, q, req.clone());
    assert_eq!(full["text_rows_fetched"], 3);
    assert_eq!(full["text_rows_indexed"], 4);
    assert_eq!(full["scope_miss_reason"], "cold");
    assert_eq!(full["scope_admitted"], true);
    // The last token of 2 and the first token of 3 never form a phrase.
    let matched = |r: &Json| {
        r["results"][0]["hits"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|h| !h["text_rank"].is_null())
            .map(|h| h["id"].as_i64().unwrap())
            .collect::<Vec<_>>()
    };
    assert_eq!(matched(&full), [1]);
    req["filter"] = json!({"selected":true});
    for day in [3, 4, 6] {
        req["valid_at"] = json!(day);
        let narrower = call(&db, &mut Session::default(), q, req.clone());
        assert_eq!(narrower["text_rows_fetched"], 0);
        assert_eq!(narrower["text_rows_indexed"], 0);
        assert_eq!(narrower["text_rows_reused"], if day < 6 { 2 } else { 1 });
        assert_eq!(matched(&narrower).len(), usize::from(day < 6));
    }
    req["valid_at"] = json!(3);
    exec(&db, &mut s, "UPDATE notes WHERE id=3 SET body='unrelated';");
    exec(&db, &mut s, "UPDATE notes WHERE id=1 SET hi=7;");
    let edited = call(&db, &mut s, q, req.clone());
    assert_eq!(edited["text_rows_fetched"], 0);
    assert_eq!(edited["text_rows_reused"], 2);
    assert_eq!(matched(&edited), [1]);
    exec(&db, &mut s, "BEGIN;");
    exec(
        &db,
        &mut s,
        "UPDATE notes WHERE id=1 SET body='aurora cold fjord';",
    );
    let private = call(&db, &mut s, q, req.clone());
    assert_eq!(private["fallback_reason"], "transaction_writes");
    assert!(matched(&private).is_empty());
    exec(&db, &mut s, "ROLLBACK;");
    assert_eq!(
        call(&db, &mut s, q, req.clone())["results"],
        edited["results"]
    );
    exec(&db, &mut s, "BEGIN;");
    exec(
        &db,
        &mut s,
        &format!(
            "UPDATE notes WHERE id=1 SET body='{} aurora rain fjord';",
            "nå ".repeat(120)
        ),
    );
    exec(&db, &mut s, "UPDATE notes WHERE id=1 SET hi=8;");
    exec(&db, &mut s, "COMMIT;");
    let changed = call(&db, &mut s, q, req.clone());
    assert_eq!(changed["text_rows_fetched"], 1);
    assert_eq!(changed["text_rows_reused"], 1);
    assert!(matched(&changed).is_empty());
    exec(&db, &mut s, "DELETE notes WHERE id=1;");
    exec(
        &db,
        &mut s,
        "PUT notes {id:1,selected:true,lo:1,hi:12,body:'aurora fjord',v:[1.0,0.0]};",
    );
    let replaced = call(&db, &mut s, q, req);
    assert_eq!(replaced["text_rows_reused"], 1);
    assert_eq!(matched(&replaced), [1]);
}

#[test]
fn bm25_uses_global_eligible_statistics_across_segments() {
    let mut db = engine();
    let mut s = Session::default();
    let mut req = lexical_fixture(&db, &mut s);
    let q = "SEARCH notes $r;";
    req["lexical"]["phrase"] = json!(false);
    req["filter"] = json!({"selected":true});
    call(&db, &mut s, q, req.clone());
    req["filter"] = json!({});
    let combined = call(&db, &mut s, q, req.clone());
    assert_eq!(combined["text_rows_reused"], 2);
    assert_eq!(combined["text_rows_indexed"], 2);
    assert_eq!(combined["text_rows_fetched"], 1);
    // Scope 2 includes one expired row in a reused segment. Compare to a
    // fresh, single-segment build made only from the eligible documents.
    req["valid_at"] = json!(7);
    let partial = call(&db, &mut s, q, req.clone());
    assert_eq!(partial["text_rows_reused"], 3);
    assert_eq!(partial["text_rows_fetched"], 0);
    db.set_search_cache_bytes(0);
    let reference = call(&db, &mut s, q, req.clone());
    assert_eq!(reference["results"], partial["results"]);
    assert_eq!(reference["scope_miss_reason"], "disabled");
    req["valid_at"] = json!(2);
    assert_eq!(
        call(&db, &mut s, q, req.clone())["results"],
        combined["results"]
    );
    db.set_search_cache_bytes(64 << 20);
    call(&db, &mut s, q, req.clone());
    req["lexical"]["keep_punctuation"] = json!(true);
    let distinct = call(&db, &mut s, q, req);
    assert_eq!(distinct["text_rows_reused"], 0);
    assert_eq!(distinct["text_rows_fetched"], 3);
}

#[test]
fn lexical_preflight_counts_utf8_bytes_and_reports_admission() {
    let mut db = engine();
    let mut s = Session::default();
    let mut req = lexical_fixture(&db, &mut s);
    let q = "SEARCH notes $r;";
    let mut pre = req.clone();
    pre["estimate_only"] = json!(true);
    let bytes = 3 * "nå ".repeat(120).len() + " aurora fjord aurora aurorafjord fjord fjord".len();
    let cold = call(&db, &mut s, q, pre.clone());
    let estimate = &cold["estimate"];
    assert_eq!(estimate["eligible_text_bytes"], bytes);
    assert_eq!(estimate["cold_work_lower_bound"], bytes + 10);
    assert_eq!(estimate["lexical_work_lower_bound"], bytes);
    assert_eq!(estimate["lexical_preparation"], "cold");
    assert_eq!(estimate["cache_admission"], "unknown");
    assert_eq!(cold["rows_fetched"], 0);
    let p = Params::from([("r".into(), Value::Json(pre.to_string()))]);
    let statement = hpql_lang::parse_statement(q).unwrap();
    let limits = QueryLimits::new(1 << 24, 1 << 23, 1000);
    let QueryResult::Rows { rows, .. } =
        db.execute_limited(&mut s, &statement, &p, &limits).unwrap()
    else {
        panic!()
    };
    let Value::Json(payload) = &rows[0].values[0] else {
        panic!()
    };
    let warning: Json = serde_json::from_str(payload).unwrap();
    assert_eq!(warning["estimate"]["single_input_exceeds_work_limit"], true);
    assert_eq!(warning["estimate"]["suggested_inputs"], 0);
    let built = call(&db, &mut s, q, req.clone());
    assert_eq!(built["text_rows_fetched"], 3);
    let warm = call(&db, &mut s, q, pre.clone());
    assert_eq!(warm["estimate"]["cache_admission"], "hit");
    assert_eq!(warm["estimate"]["lexical_preparation"], "reusable");
    assert_eq!(warm["estimate"]["lexical_work_lower_bound"], 0);
    assert_eq!(warm["estimate"]["cold_work_lower_bound"], bytes + 10);
    exec(&db, &mut s, "UPDATE notes WHERE id=1 SET body='vår';");
    let changed = call(&db, &mut s, q, pre.clone());
    assert_eq!(changed["estimate"]["lexical_preparation"], "partial");
    assert_eq!(changed["estimate"]["lexical_work_lower_bound"], "vår".len());
    pre["column"] = json!("");
    pre["inputs"][0]["vector"] = json!([]);
    let fallback = call(&db, &mut s, q, pre);
    assert_eq!(fallback["estimate"]["lexical_preparation"], "excluded");
    assert!(fallback["estimate"]["cold_work_lower_bound"].is_null());
    db.set_search_cache_bytes(128);
    req["filter"] = json!({});
    for _ in 0..2 {
        let r = call(&db, &mut s, q, req.clone());
        assert_eq!(r["scope_cache_limit_bytes"], 128);
        assert!(r["scope_bytes"].as_u64().unwrap() > 128);
        assert_eq!(r["scope_miss_reason"], "oversized");
        assert_eq!(r["scope_admitted"], false);
        assert_eq!(r["scope_cached"], false);
    }
}

#[test]
fn parent_checks_require_unchanged_blocks_sources_and_rules() {
    let db = engine();
    let mut s = Session::default();
    seed_passages(&db, &mut s);
    let q = "SEARCH passages $r;";
    let mut req = json!({"column":"v","limit":3,"group_by":"family",
        "inputs":[{"id":"now","profile":1,"vector":[1,0],"text":"part-23"}],
        "filter":{"owner_id":1,"profile_id":1,"active":true},
        "valid_at":10,"valid_from":"lo","valid_to":"hi",
        "lexical":{"column":"body","keep_punctuation":true},
        "dependencies":[{"table":"originals","source_id":"parent","source_version":"rev","version":"rev","filter":{"visible":true}}]
    });
    let cold = call(&db, &mut s, q, req.clone());
    req["valid_at"] = json!(11);
    let tomorrow = call(&db, &mut s, q, req.clone());
    assert_eq!(cold["results"], tomorrow["results"]);
    assert_eq!(tomorrow["dependency_reused"], 263);
    assert_eq!(tomorrow["dependency_checks"], 120);
    exec(&db, &mut s, "UPDATE passages WHERE id=122 SET parent=3;");
    let edited = call(&db, &mut s, q, req.clone());
    assert_eq!(edited["eligible_keys"], 262);
    assert_eq!(edited["dependency_reused"], 256);
    assert_eq!(edited["dependency_checks"], 127);
    assert_eq!(edited["dependency_rejections"], 121);
    assert_eq!(edited["text_rows_reused"], 262);
    assert_ne!(edited["results"][0]["hits"][0]["id"], 122);
    req["dependencies"][0]["filter"]["visible"] = json!(false);
    let inverse = call(&db, &mut s, q, req.clone());
    assert_eq!(inverse["dependency_reused"], 0);
    assert_eq!(inverse["eligible_keys"], 80);
    exec(&db, &mut s, "BEGIN;");
    exec(
        &db,
        &mut Session::default(),
        "UPDATE originals WHERE id=1 SET visible=true;",
    );
    let pinned = call(&db, &mut s, q, req.clone());
    assert_eq!(pinned["dependency_reused"], 0);
    assert_eq!(pinned["scope_miss_reason"], "snapshot_changed");
    assert_eq!(pinned["results"], inverse["results"]);
    exec(&db, &mut s, "ROLLBACK;");
    let fresh = call(&db, &mut s, q, req);
    assert_eq!(fresh["dependency_reused"], 0);
    assert_eq!(fresh["eligible_keys"], 0);
}

#[test]
fn parent_writes_recheck_only_attached_passages_and_preserve_pinned_evidence() {
    let mut db = engine();
    let mut reader = Session::default();
    let mut writer = Session::default();
    family_fixture(&db, &mut reader);
    // Keep an eligible family on each side of a block boundary, all sharing
    // a source. Other families and the previously rejected rows stay put.
    exec(
        &db,
        &mut writer,
        "PUT parents {id:3,owner_id:1,rev:1,visible:true};",
    );
    exec(
        &db,
        &mut writer,
        "UPDATE packets WHERE id IN (0,1,2,129,130,131,297,298,299) SET parent=3;",
    );
    let q = "SEARCH packets $r;";
    let req = json!({"column":"v","filter":{"owner_id":1},"group_by":"family","version":"revision",
        "inputs":[{"id":"p","vector":[1,0],"text":"row"}],"limit":5,"fields":["body","reversal"],
        "valid_at":10,"valid_from":"lo","valid_to":"hi","lexical":{"column":"body"},
        "dependencies":[{"table":"parents","source_id":"parent","source_version":"revision","version":"rev","filter":{"visible":true}}],
        "family_limit":3,"cost":{"column":"units","profile":"fixture","budget":60,"required":"reversal"}});
    let cold = call(&db, &mut reader, q, req.clone());
    assert_eq!(cold["eligible_keys"], 300);
    assert_eq!(
        cold["results"][0]["corrections"].as_array().unwrap().len(),
        5
    );
    exec(
        &db,
        &mut writer,
        "PUT parents {id:4,owner_id:2,rev:1,visible:true};",
    );
    let after = call(&db, &mut reader, q, req.clone());
    assert_eq!(after["results"], cold["results"]);
    assert_eq!(after["dependency_checks"], 0);
    assert_eq!(after["scope_cached"], true);

    for change in ["rev=2", "owner_id=2", "visible=false"] {
        exec(&db, &mut reader, "BEGIN;");
        let before = call(&db, &mut reader, q, req.clone());
        exec(
            &db,
            &mut writer,
            &format!("UPDATE parents WHERE id=3 SET {change};"),
        );
        let fresh = call(&db, &mut writer, q, req.clone());
        assert_eq!(fresh["eligible_keys"], 291);
        assert_eq!(fresh["dependency_reused"], 291);
        // Nine affected passages plus the two previously rejected siblings.
        assert_eq!(fresh["dependency_checks"], 11);
        assert_ne!(fresh["results"], cold["results"]);
        let pinned = call(&db, &mut reader, q, req.clone());
        assert_eq!(pinned["boundary"], before["boundary"]);
        assert_eq!(pinned["results"], cold["results"]);
        exec(&db, &mut reader, "ROLLBACK;");
        db.set_search_cache_bytes(0);
        let reference = call(&db, &mut reader, q, req.clone());
        assert_eq!(fresh["results"], reference["results"]);
        assert_eq!(reference["dependency_checks"], 302);
        db.set_search_cache_bytes(64 << 20);
        call(&db, &mut reader, q, req.clone());
        exec(
            &db,
            &mut writer,
            "UPDATE parents WHERE id=3 SET rev=1,owner_id=1,visible=true;",
        );
        let restored = call(&db, &mut reader, q, req.clone());
        assert_eq!(restored["results"], cold["results"]);
        assert_eq!(restored["dependency_checks"], 11);
    }
}

#[test]
fn parent_keys_cover_repeated_sources_missing_rows_and_moved_slots() {
    let db = engine();
    let mut s = Session::default();
    exec(&db, &mut s, "TABLE sources {id str PRIMARY KEY, rev i64};");
    exec(&db, &mut s, "TABLE rules {id str PRIMARY KEY, rev i64};");
    exec(
        &db,
        &mut s,
        "TABLE memos {id i64 PRIMARY KEY, a str, b str, gate str, rev i64, body str, v vec<f32,2>, VECTOR INDEX idx(v) USING HNSW METRIC dot};",
    );
    exec(
        &db,
        &mut s,
        "PUT sources {id:'a',rev:1},{id:'β',rev:1},{id:'c',rev:1};",
    );
    exec(&db, &mut s, "PUT rules {id:'a',rev:1};");
    exec(
        &db,
        &mut s,
        "PUT memos
        {id:1,a:'a',b:'β',gate:'a',rev:1,body:'one',v:[3.0,0.0]},
        {id:2,a:'a',b:'c',gate:'a',rev:1,body:'two',v:[2.0,0.0]},
        {id:3,a:'c',b:'c',gate:'new',rev:1,body:'three',v:[1.0,0.0]};",
    );
    let q = "SEARCH memos $r;";
    let req = json!({"column":"v","limit":3,"lexical":{"column":"body"},
    "inputs":[{"id":"q","text":"three","vector":[1,0]}],
    "dependencies":[
        {"table":"sources","source_id":"a","source_version":"rev","version":"rev"},
        {"table":"sources","source_id":"b","source_version":"rev","version":"rev"},
        {"table":"rules","source_id":"gate","source_version":"rev","version":"rev"}
    ]});
    let read = |s: &mut Session| call(&db, s, q, req.clone());
    assert_eq!(read(&mut s)["eligible_keys"], 2);
    // Same encoded key as a dependency in a different table.
    exec(&db, &mut s, "PUT rules {id:'β',rev:1};");
    assert_eq!(read(&mut s)["scope_cached"], true);
    exec(&db, &mut s, "PUT rules {id:'new',rev:1};");
    let added = read(&mut s);
    assert_eq!(added["eligible_keys"], 3);
    assert_eq!(added["dependency_checks"], 1);
    exec(&db, &mut s, "BEGIN;");
    exec(&db, &mut s, "DELETE sources WHERE id='β';");
    exec(&db, &mut s, "UPDATE rules WHERE id='new' SET rev=2;");
    exec(&db, &mut s, "COMMIT;");
    let edited = read(&mut s);
    assert_eq!(edited["eligible_keys"], 1);
    assert_eq!(edited["dependency_checks"], 2);
    assert_eq!(edited["results"][0]["hits"][0]["id"], 2);
    // Rebuild the changed projection after swap-removal and a reassignment.
    exec(&db, &mut s, "DELETE memos WHERE id=1;");
    exec(&db, &mut s, "UPDATE memos WHERE id=3 SET gate='β';");
    assert_eq!(read(&mut s)["eligible_keys"], 2);
    exec(&db, &mut s, "DELETE rules WHERE id='β';");
    let moved = read(&mut s);
    assert_eq!(moved["dependency_checks"], 1);
    assert_eq!(moved["results"], edited["results"]);
    exec(&db, &mut s, "UPDATE sources WHERE id='a' SET rev=2;");
    exec(&db, &mut s, "PUT rules {id:'β',rev:1};");
    let changed = read(&mut s);
    assert_eq!(changed["eligible_keys"], 1);
    assert_eq!(changed["results"][0]["hits"][0]["id"], 3);
}

#[test]
fn a_scope_cannot_borrow_a_different_parent_mapping_or_an_evicted_one() {
    let mut db = engine();
    let mut s = Session::default();
    seed_passages(&db, &mut s);
    let q = "SEARCH passages $r;";
    let primary = json!({"column":"v","limit":3,"group_by":"family",
        "inputs":[{"id":"q","profile":1,"vector":[1,0],"text":"part-23"}],
        "filter":{"owner_id":1,"profile_id":1,"active":true},
        "lexical":{"column":"body","keep_punctuation":true},
        "dependencies":[{"table":"originals","source_id":"parent","source_version":"rev","version":"rev","filter":{"visible":true}}]
    });
    let mut other = primary.clone();
    other["dependencies"][0]["source_id"] = json!("owner_id");
    let cold = call(&db, &mut s, q, primary.clone());
    assert_eq!(cold["eligible_keys"], 264);
    assert_eq!(call(&db, &mut s, q, other.clone())["eligible_keys"], 0);
    // The latest mapping references only owner_id 1. Its absence of key 4
    // proves nothing about the previous mapping for the same two tables.
    exec(
        &db,
        &mut s,
        "UPDATE originals WHERE id=4 SET visible=false;",
    );
    assert_eq!(call(&db, &mut s, q, other)["scope_cached"], true);
    let changed = call(&db, &mut s, q, primary.clone());
    assert_eq!(changed["eligible_keys"], 255);
    assert_eq!(changed["scope_cached"], false);

    // Allow the scope but leave too little room for a reverse directory.
    db.set_search_cache_bytes(
        usize::try_from(changed["scope_bytes"].as_u64().unwrap()).unwrap() + 1024,
    );
    let small = call(&db, &mut s, q, primary.clone());
    assert_eq!(small["scope_admitted"], true);
    assert_eq!(small["results"], changed["results"]);
    exec(&db, &mut s, "UPDATE originals WHERE id=4 SET visible=true;");
    let restored = call(&db, &mut s, q, primary);
    assert_eq!(restored["results"], cold["results"]);
    assert_eq!(restored["dependency_checks"], 384);
    assert_eq!(restored["dependency_reused"], 0);
}
