//! Forge capability probes, protected PR assignment lookups, and B2 exact-C
//! atomic publishers (`docs/SPEC.md` §6, R49-R51).
//!
//! Parity with `internal/forge/{types,atomic_push,github,forgejo}.go`.

pub mod atomic_push;
pub mod forgejo;
pub mod github;
pub mod types;

pub use atomic_push::{AtomicPushPublisher, AtomicPushRequest};
pub use forgejo::ForgejoClient;
pub use github::{GitHubClient, TransitionAssignmentOptions};
pub use types::{
    MergeResult, RepoCapabilityReport, UpdateRefsRequest, UpdateRefsResult,
    DEFAULT_GITHUB_API_URL, DEFAULT_LEDGER_REF_NAME, MAX_API_RESPONSE_BYTES,
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::forge::types::{reject_duplicate_json_and_decode, validate_protected_ref_name};
    use chrono::{TimeZone, Utc};
    use oath_core::{AssignmentState, DeploymentMode, SignerIdentity};
    use serde_json::json;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::path::Path;
    use std::process::Command;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread;
    use tempfile::TempDir;

    const OID_BASE: &str = "1111111111111111111111111111111111111111";
    const OID_CAND: &str = "2222222222222222222222222222222222222222";
    const OID_LEDGER_OLD: &str = "3333333333333333333333333333333333333333";
    const OID_LEDGER_NEW: &str = "4444444444444444444444444444444444444444";

    struct MockRequest {
        method: String,
        target: String, // path + optional ?query
        path: String,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    }

    impl MockRequest {
        fn header(&self, name: &str) -> Option<&str> {
            self.headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.as_str())
        }
    }

    struct MockResponse {
        status: u16,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    }

    impl MockResponse {
        fn json(status: u16, val: serde_json::Value) -> Self {
            Self {
                status,
                headers: vec![("Content-Type".to_string(), "application/json".to_string())],
                body: serde_json::to_vec(&val).unwrap(),
            }
        }

        fn empty(status: u16) -> Self {
            Self {
                status,
                headers: Vec::new(),
                body: Vec::new(),
            }
        }

        fn with_header(mut self, k: impl Into<String>, v: impl Into<String>) -> Self {
            self.headers.push((k.into(), v.into()));
            self
        }
    }

    struct MockServer {
        url: String,
        stop: Arc<AtomicBool>,
        handle: Option<thread::JoinHandle<()>>,
    }

    impl MockServer {
        fn start<F>(handler: F) -> Self
        where
            F: Fn(&MockRequest, &str) -> MockResponse + Send + Sync + 'static,
        {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            let addr = listener.local_addr().unwrap();
            let url = format!("http://{addr}");
            let stop = Arc::new(AtomicBool::new(false));
            let stop_cl = stop.clone();
            let url_cl = url.clone();
            let handler = Arc::new(handler);

            let handle = thread::spawn(move || {
                while !stop_cl.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            let _ = stream.set_nonblocking(false);
                            if let Some(req) = read_http_request(&mut stream) {
                                let resp = handler(&req, &url_cl);
                                write_http_response(&mut stream, &resp);
                            }
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(std::time::Duration::from_millis(5));
                        }
                        Err(_) => break,
                    }
                }
            });

            Self {
                url,
                stop,
                handle: Some(handle),
            }
        }
    }

    impl Drop for MockServer {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
            if let Some(h) = self.handle.take() {
                let _ = h.join();
            }
        }
    }

    fn read_http_request(stream: &mut TcpStream) -> Option<MockRequest> {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        let header_end = loop {
            let n = stream.read(&mut chunk).ok()?;
            if n == 0 {
                return None;
            }
            buf.extend_from_slice(&chunk[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos;
            }
        };
        let header_str = String::from_utf8_lossy(&buf[..header_end]).into_owned();
        let mut lines = header_str.split("\r\n");
        let req_line = lines.next()?;
        let mut parts = req_line.split_whitespace();
        let method = parts.next()?.to_string();
        let target = parts.next()?.to_string();
        let path = target.split('?').next().unwrap_or(&target).to_string();

        let mut headers = Vec::new();
        let mut content_len = 0usize;
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                let k = k.trim().to_string();
                let v = v.trim().to_string();
                if k.eq_ignore_ascii_case("content-length") {
                    content_len = v.parse().unwrap_or(0);
                }
                headers.push((k, v));
            }
        }

        let mut body = buf[header_end + 4..].to_vec();
        while body.len() < content_len {
            let n = stream.read(&mut chunk).ok()?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&chunk[..n]);
        }
        body.truncate(content_len);

        Some(MockRequest {
            method,
            target,
            path,
            headers,
            body,
        })
    }

    fn write_http_response(stream: &mut TcpStream, resp: &MockResponse) {
        let reason = match resp.status {
            200 => "OK",
            204 => "No Content",
            302 => "Found",
            404 => "Not Found",
            405 => "Method Not Allowed",
            409 => "Conflict",
            500 => "Internal Server Error",
            _ => "Status",
        };
        let mut head = format!("HTTP/1.1 {} {reason}\r\n", resp.status);
        for (k, v) in &resp.headers {
            head.push_str(&format!("{k}: {v}\r\n"));
        }
        head.push_str(&format!(
            "Content-Length: {}\r\nConnection: close\r\n\r\n",
            resp.body.len()
        ));
        let _ = stream.write_all(head.as_bytes());
        let _ = stream.write_all(&resp.body);
        let _ = stream.flush();
    }

    fn run_git_cmd(dir: &Path, args: &[&str]) -> String {
        let out = Command::new("git")
            .current_dir(dir)
            .args(args)
            .env("GIT_AUTHOR_NAME", "Forge Test")
            .env("GIT_AUTHOR_EMAIL", "test@oath.dev")
            .env("GIT_COMMITTER_NAME", "Forge Test")
            .env("GIT_COMMITTER_EMAIL", "test@oath.dev")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed:\nstdout: {}\nstderr: {}",
            args,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    #[test]
    fn github_probe_user_vs_org() {
        let user_srv = MockServer::start(|req, _| match req.path.as_str() {
            "/repos/alice/solo" => MockResponse::json(
                200,
                json!({
                    "node_id": "R_user1",
                    "owner": {"login": "alice", "type": "User"},
                    "allow_merge_commit": true,
                    "allow_squash_merge": true
                }),
            ),
            "/repos/alice/solo/branches/main/protection" => MockResponse::empty(404),
            "/repos/alice/solo/rules/branches/main" => {
                MockResponse::json(200, json!([{"type": "merge_queue"}]))
            }
            _ => MockResponse::empty(404),
        });

        let user_client = GitHubClient::new("alice", "solo").with_base_url(&user_srv.url);
        let rep = user_client
            .probe_repo_capabilities("refs/heads/main")
            .unwrap();
        assert_eq!(rep.owner_type, "User");
        assert!(!rep.has_merge_queue);
        assert_eq!(rep.recommended_mode, DeploymentMode::Observe);

        let org_srv = MockServer::start(|req, _| match req.path.as_str() {
            "/repos/acme/core" => MockResponse::json(
                200,
                json!({
                    "node_id": "R_org1",
                    "owner": {"login": "acme", "type": "Organization"},
                    "allow_merge_commit": false,
                    "allow_squash_merge": false,
                    "allow_rebase_merge": false
                }),
            ),
            "/repos/acme/core/branches/main/protection" => MockResponse::json(
                200,
                json!({
                    "enforce_admins": {"enabled": true},
                    "allow_force_pushes": {"enabled": false},
                    "allow_deletions": {"enabled": false},
                    "required_pull_request_reviews": {"required_approving_review_count": 1},
                    "restrictions": {
                        "users": [{"login": "oath-publisher"}],
                        "teams": [],
                        "apps": []
                    }
                }),
            ),
            "/repos/acme/core/rules/branches/main" => MockResponse::json(
                200,
                json!([
                    {"type": "merge_queue"},
                    {"type": "non_fast_forward"},
                    {"type": "deletion"}
                ]),
            ),
            _ => MockResponse::empty(404),
        });

        let org_client = GitHubClient::new("acme", "core")
            .with_base_url(&org_srv.url)
            .with_publisher_actor("oath-publisher");
        let org_rep = org_client
            .probe_repo_capabilities("refs/heads/main")
            .unwrap();
        assert!(org_rep.has_merge_queue);
        assert_eq!(org_rep.recommended_mode, DeploymentMode::Enforced);
        assert!(org_rep.competing_write_paths.is_empty());
    }

    #[test]
    fn github_fetch_pr_assignments_and_fail_closed() {
        let now = Utc.with_ymd_and_hms(2027, 1, 1, 10, 0, 0).unwrap();
        let now_plus_1 = now + chrono::Duration::minutes(1);

        let srv = MockServer::start(move |req, _| match req.path.as_str() {
            "/repos/acme/core/pulls/42" => MockResponse::json(
                200,
                json!({
                    "number": 42,
                    "state": "open",
                    "user": {"login": "bob"},
                    "head": {"sha": OID_CAND, "ref": "feat"},
                    "base": {"sha": OID_BASE, "ref": "main"},
                    "updated_at": now.to_rfc3339()
                }),
            ),
            "/repos/acme/core/pulls/42/reviews" => MockResponse::json(
                200,
                json!([
                    {
                        "id": 10,
                        "state": "APPROVED",
                        "commit_id": OID_CAND,
                        "submitted_at": now.to_rfc3339(),
                        "user": {"login": "bob"}
                    },
                    {
                        "id": 11,
                        "state": "APPROVED",
                        "commit_id": OID_CAND,
                        "submitted_at": now_plus_1.to_rfc3339(),
                        "user": {"login": "alice"}
                    }
                ]),
            ),
            _ => MockResponse::empty(500),
        });

        let client = GitHubClient::new("acme", "core")
            .with_base_url(&srv.url)
            .with_now(now);
        let signers = vec![
            SignerIdentity {
                principal: "alice".to_string(),
                role: "maintainer".to_string(),
                ..Default::default()
            },
            SignerIdentity {
                principal: "bob".to_string(),
                role: "maintainer".to_string(),
                ..Default::default()
            },
        ];

        let (snap, err) = client.fetch_pull_request_assignments(42, "refs/heads/main", &signers);
        assert!(err.is_none());
        assert!(snap.authoritative_lookup);
        assert!(!snap.authoritative_absent);
        let assigns = snap.assignments.unwrap();
        assert_eq!(assigns.len(), 2);
        let alice = assigns.iter().find(|a| a.actor == "alice").unwrap();
        let bob = assigns.iter().find(|a| a.actor == "bob").unwrap();
        assert_eq!(alice.state, AssignmentState::Approved);
        assert_ne!(bob.state, AssignmentState::Approved);

        let (err_snap, err2) =
            client.fetch_pull_request_assignments(999, "refs/heads/main", &signers);
        assert!(err2.is_some());
        assert!(!err_snap.authoritative_lookup);
    }

    #[test]
    fn github_publish_update_refs() {
        let return_mismatch = Arc::new(AtomicBool::new(false));
        let return_gql_err = Arc::new(AtomicBool::new(false));
        let rm = return_mismatch.clone();
        let rg = return_gql_err.clone();

        let srv = MockServer::start(move |req, _| {
            if req.path == "/repos/acme/core" {
                return MockResponse::json(200, json!({"node_id": "R_123"}));
            }
            if req.path != "/graphql" {
                return MockResponse::empty(404);
            }
            if rg.load(Ordering::SeqCst) {
                return MockResponse::json(
                    200,
                    json!({"errors": [{"message": "Ref expectedOid mismatch"}]}),
                );
            }
            let cand_out = if rm.load(Ordering::SeqCst) {
                "9999999999999999999999999999999999999999"
            } else {
                OID_CAND
            };
            MockResponse::json(
                200,
                json!({
                    "data": {
                        "updateRefs": {
                            "clientMutationId": "mut-1",
                            "refUpdates": [
                                {"name": "refs/heads/main", "target": {"oid": cand_out}},
                                {"name": "refs/heads/_oath/ledger", "target": {"oid": OID_LEDGER_NEW}}
                            ]
                        }
                    }
                }),
            )
        });

        let client = GitHubClient::new("acme", "core")
            .with_base_url(&srv.url)
            .with_token("tok");

        let res = client
            .publish_update_refs(&UpdateRefsRequest {
                target_ref: "refs/heads/main".to_string(),
                base_oid: OID_BASE.to_string(),
                cand_oid: OID_CAND.to_string(),
                ledger_ref: "refs/heads/_oath/ledger".to_string(),
                ledger_prev_oid: OID_LEDGER_OLD.to_string(),
                ledger_next_oid: OID_LEDGER_NEW.to_string(),
                ..Default::default()
            })
            .unwrap();
        assert!(res.verified_exact);
        assert_eq!(res.landed_oid, OID_CAND);
        assert_eq!(res.ledger_landed_oid, OID_LEDGER_NEW);

        // Reject ledger outside refs/heads/.
        assert!(client
            .publish_update_refs(&UpdateRefsRequest {
                target_ref: "refs/heads/main".to_string(),
                base_oid: OID_BASE.to_string(),
                cand_oid: OID_CAND.to_string(),
                ledger_ref: "refs/oath/unprotected".to_string(),
                ledger_prev_oid: OID_LEDGER_OLD.to_string(),
                ledger_next_oid: OID_LEDGER_NEW.to_string(),
                ..Default::default()
            })
            .is_err());

        // Fail closed on GraphQL error.
        return_gql_err.store(true, Ordering::SeqCst);
        let err = client
            .publish_update_refs(&UpdateRefsRequest {
                repository_node_id: "R_123".to_string(),
                target_ref: "refs/heads/main".to_string(),
                base_oid: OID_BASE.to_string(),
                cand_oid: OID_CAND.to_string(),
                ..Default::default()
            })
            .unwrap_err();
        assert_eq!(
            err.gate_details(
                oath_core::GateStatus::Inconclusive,
                oath_core::REASON_INFRA_FAULT
            )
            .0,
            oath_core::GateStatus::Stale
        );
        return_gql_err.store(false, Ordering::SeqCst);

        // Fail closed on returned OID mismatch.
        return_mismatch.store(true, Ordering::SeqCst);
        assert!(client
            .publish_update_refs(&UpdateRefsRequest {
                repository_node_id: "R_123".to_string(),
                target_ref: "refs/heads/main".to_string(),
                base_oid: OID_BASE.to_string(),
                cand_oid: OID_CAND.to_string(),
                ..Default::default()
            })
            .is_err());
    }

    #[test]
    fn forgejo_probe_and_ff_only_merge() {
        let merge_commit_sha = Arc::new(Mutex::new(OID_CAND.to_string()));
        let unrestricted_push = Arc::new(AtomicBool::new(false));
        let merge_called = Arc::new(AtomicBool::new(false));

        let mcs = merge_commit_sha.clone();
        let up = unrestricted_push.clone();
        let mc = merge_called.clone();

        let srv = MockServer::start(move |req, _| match (req.method.as_str(), req.path.as_str()) {
            ("GET", "/api/v1/repos/acme/app/branch_protections/main") => MockResponse::json(
                200,
                json!({
                    "branch_name": "main",
                    "block_on_outdated_branch": true,
                    "block_on_rejected_reviews": true,
                    "dismiss_stale_approvals": true,
                    "enable_merge_whitelist": true,
                    "merge_whitelist_usernames": ["oath-bot"],
                    "enable_push": up.load(Ordering::SeqCst),
                    "enable_push_whitelist": false,
                    "enable_force_push": false
                }),
            ),
            ("POST", "/api/v1/repos/acme/app/pulls/7/merge") => {
                let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                if body["Do"] != "fast-forward-only" || body["head_commit_id"] != OID_CAND {
                    return MockResponse::empty(400);
                }
                mc.store(true, Ordering::SeqCst);
                MockResponse::empty(200)
            }
            ("GET", "/api/v1/repos/acme/app/pulls/7/commits") => MockResponse::json(
                200,
                json!([{"sha": OID_CAND, "parents": [{"sha": OID_BASE}]}]),
            ),
            ("GET", "/api/v1/repos/acme/app/pulls/7") => {
                if mc.load(Ordering::SeqCst) {
                    MockResponse::json(
                        200,
                        json!({
                            "number": 7,
                            "state": "closed",
                            "merged": true,
                            "merge_commit_sha": *mcs.lock().unwrap(),
                            "base": {"ref": "main", "sha": OID_BASE},
                            "head": {"ref": "feat", "sha": OID_CAND}
                        }),
                    )
                } else {
                    MockResponse::json(
                        200,
                        json!({
                            "number": 7,
                            "state": "open",
                            "merged": false,
                            "base": {"ref": "main", "sha": OID_BASE},
                            "head": {"ref": "feat", "sha": OID_CAND}
                        }),
                    )
                }
            }
            ("GET", "/api/v1/repos/acme/app/branches/main") => MockResponse::json(
                200,
                json!({"name": "main", "commit": {"id": *mcs.lock().unwrap()}}),
            ),
            _ => MockResponse::empty(404),
        });

        let client = ForgejoClient::new(&srv.url, "acme", "app")
            .with_token("ftok")
            .with_publisher_username("oath-bot");

        let rep = client.probe_capabilities("refs/heads/main").unwrap();
        assert_eq!(rep.recommended_mode, DeploymentMode::Enforced);
        assert!(rep.competing_write_paths.is_empty());

        unrestricted_push.store(true, Ordering::SeqCst);
        let rep_warn = client.probe_capabilities("refs/heads/main").unwrap();
        assert_eq!(rep_warn.recommended_mode, DeploymentMode::Observe);
        assert!(!rep_warn.competing_write_paths.is_empty());

        merge_called.store(false, Ordering::SeqCst);
        let mres = client
            .merge_fast_forward_only(7, OID_BASE, OID_CAND)
            .unwrap();
        assert!(mres.verified_exact);
        assert_eq!(mres.merge_commit_sha, OID_CAND);

        // Detect SHA rewrite fail-closed.
        merge_called.store(false, Ordering::SeqCst);
        *merge_commit_sha.lock().unwrap() = "5".repeat(40);
        assert!(client
            .merge_fast_forward_only(7, OID_BASE, OID_CAND)
            .is_err());
    }

    #[test]
    fn atomic_push_publisher_against_bare_repo() {
        let root = TempDir::new().unwrap();
        let bare = root.path().join("remote.git");
        let work = root.path().join("work");
        let rival = root.path().join("rival");

        run_git_cmd(
            root.path(),
            &["init", "--bare", "-b", "main", bare.to_str().unwrap()],
        );
        run_git_cmd(root.path(), &["init", "-b", "main", work.to_str().unwrap()]);
        run_git_cmd(&work, &["remote", "add", "origin", bare.to_str().unwrap()]);

        std::fs::write(work.join("app.go"), "package main\n// B\n").unwrap();
        run_git_cmd(&work, &["add", "app.go"]);
        run_git_cmd(&work, &["commit", "-m", "B"]);
        let base_oid = run_git_cmd(&work, &["rev-parse", "HEAD"]);
        let tree_b = run_git_cmd(&work, &["rev-parse", &format!("{base_oid}^{{tree}}")]);
        let l0_oid = run_git_cmd(&work, &["commit-tree", &tree_b, "-m", "L0"]);
        run_git_cmd(
            &work,
            &[
                "push",
                "origin",
                &format!("{base_oid}:refs/heads/main"),
                &format!("{l0_oid}:refs/heads/_oath/ledger"),
            ],
        );

        std::fs::write(work.join("app.go"), "package main\n// C\n").unwrap();
        run_git_cmd(&work, &["add", "app.go"]);
        run_git_cmd(&work, &["commit", "-m", "C"]);
        let cand_oid = run_git_cmd(&work, &["rev-parse", "HEAD"]);
        let tree_c = run_git_cmd(&work, &["rev-parse", &format!("{cand_oid}^{{tree}}")]);
        let l1_oid = run_git_cmd(&work, &["commit-tree", &tree_c, "-p", &l0_oid, "-m", "L1"]);

        let pub_ = AtomicPushPublisher::new(&work, true);
        let bare_str = bare.to_str().unwrap();

        // (1) Stale ledger lease MUST abort BOTH refs atomically.
        assert!(pub_
            .push_atomic(&AtomicPushRequest {
                remote: bare_str.to_string(),
                target_ref: "refs/heads/main".to_string(),
                base_oid: base_oid.clone(),
                cand_oid: cand_oid.clone(),
                ledger_ref: "refs/heads/_oath/ledger".to_string(),
                ledger_prev_oid: "a".repeat(40),
                ledger_next_oid: l1_oid.clone(),
            })
            .is_err());
        assert_eq!(run_git_cmd(&bare, &["rev-parse", "refs/heads/main"]), base_oid);
        assert_eq!(
            run_git_cmd(&bare, &["rev-parse", "refs/heads/_oath/ledger"]),
            l0_oid
        );

        // (2) Valid atomic B -> C and L0 -> L1 succeeds.
        pub_.push_atomic(&AtomicPushRequest {
            remote: bare_str.to_string(),
            target_ref: "refs/heads/main".to_string(),
            base_oid: base_oid.clone(),
            cand_oid: cand_oid.clone(),
            ledger_ref: "refs/heads/_oath/ledger".to_string(),
            ledger_prev_oid: l0_oid.clone(),
            ledger_next_oid: l1_oid.clone(),
        })
        .unwrap();
        assert_eq!(run_git_cmd(&bare, &["rev-parse", "refs/heads/main"]), cand_oid);
        assert_eq!(
            run_git_cmd(&bare, &["rev-parse", "refs/heads/_oath/ledger"]),
            l1_oid
        );

        // (3) Competing push advances main; stale lease aborts without partial ledger update.
        run_git_cmd(
            root.path(),
            &["clone", bare.to_str().unwrap(), rival.to_str().unwrap()],
        );
        std::fs::write(rival.join("app.go"), "package main\n// RIVAL\n").unwrap();
        run_git_cmd(&rival, &["add", "app.go"]);
        run_git_cmd(&rival, &["commit", "-m", "RIVAL"]);
        let rival_oid = run_git_cmd(&rival, &["rev-parse", "HEAD"]);
        run_git_cmd(&rival, &["push", "origin", "HEAD:refs/heads/main"]);

        std::fs::write(work.join("app.go"), "package main\n// D\n").unwrap();
        run_git_cmd(&work, &["add", "app.go"]);
        run_git_cmd(&work, &["commit", "-m", "D"]);
        let d_oid = run_git_cmd(&work, &["rev-parse", "HEAD"]);
        let l2_oid = run_git_cmd(&work, &["commit-tree", &tree_c, "-p", &l1_oid, "-m", "L2"]);

        assert!(pub_
            .push_atomic(&AtomicPushRequest {
                remote: bare_str.to_string(),
                target_ref: "refs/heads/main".to_string(),
                base_oid: cand_oid,
                cand_oid: d_oid,
                ledger_ref: "refs/heads/_oath/ledger".to_string(),
                ledger_prev_oid: l1_oid.clone(),
                ledger_next_oid: l2_oid,
            })
            .is_err());
        assert_eq!(
            run_git_cmd(&bare, &["rev-parse", "refs/heads/main"]),
            rival_oid
        );
        assert_eq!(
            run_git_cmd(&bare, &["rev-parse", "refs/heads/_oath/ledger"]),
            l1_oid
        );
    }

    #[test]
    fn forge_p0_p1_regressions() {
        let zero_oid = "0".repeat(40);

        // P0-04: Case-colliding duplicate JSON keys fail closed.
        assert!(
            reject_duplicate_json_and_decode::<serde_json::Value>(
                br#"{"owner":{"type":"User","TYPE":"Organization"}}"#
            )
            .is_err()
        );
        assert!(
            reject_duplicate_json_and_decode::<forgejo::ForgejoPRResp>(
                format!(r#"{{"merged":false,"MERGED":true,"merge_commit_sha":"{OID_CAND}"}}"#)
                    .as_bytes()
            )
            .is_err()
        );

        // P0-05 & P0-06: GitHub PublishUpdateRefs rejects zero/equal OIDs and bad ledger refs.
        let gh = GitHubClient::new("acme", "core").with_base_url("http://127.0.0.1:1");
        for req in [
            UpdateRefsRequest {
                repository_node_id: "R".to_string(),
                target_ref: "refs/heads/main".to_string(),
                base_oid: OID_BASE.to_string(),
                cand_oid: zero_oid.clone(),
                ..Default::default()
            },
            UpdateRefsRequest {
                repository_node_id: "R".to_string(),
                target_ref: "refs/heads/main".to_string(),
                base_oid: OID_BASE.to_string(),
                cand_oid: OID_BASE.to_string(),
                ..Default::default()
            },
            UpdateRefsRequest {
                repository_node_id: "R".to_string(),
                target_ref: "refs/heads/main".to_string(),
                base_oid: OID_BASE.to_string(),
                cand_oid: OID_CAND.to_string(),
                ledger_ref: "refs/heads/a:refs/heads/b".to_string(),
                ledger_prev_oid: OID_LEDGER_OLD.to_string(),
                ledger_next_oid: OID_LEDGER_NEW.to_string(),
                ..Default::default()
            },
            UpdateRefsRequest {
                repository_node_id: "R".to_string(),
                target_ref: "refs/heads/main".to_string(),
                base_oid: OID_BASE.to_string(),
                cand_oid: OID_CAND.to_string(),
                ledger_ref: "refs/heads/main.lock".to_string(),
                ledger_prev_oid: OID_LEDGER_OLD.to_string(),
                ledger_next_oid: OID_LEDGER_NEW.to_string(),
                ..Default::default()
            },
        ] {
            assert!(gh.publish_update_refs(&req).is_err());
        }

        // P1-04: Owner/repo traversal and invalid ref names.
        for (o, r) in [("", "r"), ("o", ""), ("..", "r"), ("o", "."), ("a/b", "r")] {
            let c = GitHubClient::new(o, r).with_base_url("http://127.0.0.1:1");
            assert!(c.probe_repo_capabilities("refs/heads/main").is_err());
            let fj = ForgejoClient::new("http://127.0.0.1:1", o, r);
            assert!(fj.probe_capabilities("refs/heads/main").is_err());
        }
        for bad_ref in [
            "refs/heads/foo.lock",
            "refs/heads//main",
            "refs/heads/main/",
            "refs/heads/.hidden",
            "refs/heads/bad\x01name",
            "refs/heads/a:b",
        ] {
            assert!(validate_protected_ref_name(bad_ref).is_err());
        }

        // P0-09: Paginated Link: rel="next", stale commit approval, expired signer, branch mismatch, closed PR.
        let now = Utc.with_ymd_and_hms(2027, 1, 1, 12, 0, 0).unwrap();
        let now_p1 = now + chrono::Duration::minutes(1);
        let pr_base_ref = Arc::new(Mutex::new("main".to_string()));
        let pr_state = Arc::new(Mutex::new("open".to_string()));
        let pbr = pr_base_ref.clone();
        let pst = pr_state.clone();
        let pr_srv = MockServer::start(move |req, srv_url| match req.path.as_str() {
            "/repos/acme/core/pulls/9" => MockResponse::json(
                200,
                json!({
                    "number": 9,
                    "state": *pst.lock().unwrap(),
                    "user": {"login": "author"},
                    "head": {"sha": OID_CAND, "ref": "feat"},
                    "base": {"sha": OID_BASE, "ref": *pbr.lock().unwrap()}
                }),
            ),
            "/repos/acme/core/pulls/9/reviews" => {
                if req.target.contains("page=2") {
                    MockResponse::json(
                        200,
                        json!([{
                            "id": 2,
                            "state": "DISMISSED",
                            "commit_id": OID_CAND,
                            "submitted_at": now_p1.to_rfc3339(),
                            "user": {"login": "alice"}
                        }]),
                    )
                } else {
                    MockResponse::json(
                        200,
                        json!([
                            {"id": 1, "state": "APPROVED", "commit_id": OID_CAND, "submitted_at": now.to_rfc3339(), "user": {"login": "alice"}},
                            {"id": 3, "state": "APPROVED", "commit_id": OID_BASE, "submitted_at": now.to_rfc3339(), "user": {"login": "carol"}},
                            {"id": 4, "state": "APPROVED", "commit_id": OID_CAND, "submitted_at": now.to_rfc3339(), "user": {"login": "dave"}}
                        ]),
                    )
                    .with_header(
                        "Link",
                        format!("<{srv_url}/repos/acme/core/pulls/9/reviews?per_page=100&page=2>; rel=\"next\""),
                    )
                }
            }
            _ => MockResponse::empty(404),
        });
        let pr_client = GitHubClient::new("acme", "core")
            .with_base_url(&pr_srv.url)
            .with_now(now);
        let expired_at = now - chrono::Duration::hours(1);
        let signers = vec![
            SignerIdentity {
                principal: "alice".to_string(),
                role: "maintainer".to_string(),
                ..Default::default()
            },
            SignerIdentity {
                principal: "carol".to_string(),
                role: "maintainer".to_string(),
                ..Default::default()
            },
            SignerIdentity {
                principal: "dave".to_string(),
                role: "maintainer".to_string(),
                valid_before: Some(expired_at),
                ..Default::default()
            },
        ];
        let (snap, err) = pr_client.fetch_pull_request_assignments(9, "refs/heads/main", &signers);
        assert!(err.is_none());
        for a in snap.assignments.unwrap_or_default() {
            assert_ne!(a.state, AssignmentState::Approved, "actor {} approved", a.actor);
        }
        *pr_base_ref.lock().unwrap() = "dev".to_string();
        let (s_br, e_br) = pr_client.fetch_pull_request_assignments(9, "refs/heads/main", &signers);
        assert!(e_br.is_some() && !s_br.authoritative_lookup);
        *pr_base_ref.lock().unwrap() = "main".to_string();
        *pr_state.lock().unwrap() = "closed".to_string();
        let (s_cl, e_cl) = pr_client.fetch_pull_request_assignments(9, "refs/heads/main", &signers);
        assert!(e_cl.is_some() && !s_cl.authoritative_lookup);

        // P0-08: HTTP 500 and weak ruleset fail closed to ModeObserve.
        let err_org_srv = MockServer::start(|req, _| match req.path.as_str() {
            "/repos/acme/core" => MockResponse::json(
                200,
                json!({"owner": {"login": "acme", "type": "Organization"}}),
            ),
            "/repos/acme/core/branches/main/protection" => MockResponse::empty(500),
            "/repos/acme/core/rules/branches/main" => MockResponse::json(
                200,
                json!([{"type": "merge_queue"}, {"type": "pull_request"}]),
            ),
            _ => MockResponse::empty(404),
        });
        let rep500 = GitHubClient::new("acme", "core")
            .with_base_url(&err_org_srv.url)
            .probe_repo_capabilities("refs/heads/main")
            .unwrap();
        assert_eq!(rep500.recommended_mode, DeploymentMode::Observe);
        assert!(!rep500.blockers.is_empty());

        // P0-10: Forgejo rejects non-publisher push whitelist user & multi-commit PR.
        let fj_srv = MockServer::start(|req, _| match req.path.as_str() {
            "/api/v1/repos/acme/app/branch_protections/main" => MockResponse::json(
                200,
                json!({
                    "branch_name": "main",
                    "block_on_outdated_branch": true,
                    "block_on_rejected_reviews": true,
                    "dismiss_stale_approvals": true,
                    "enable_merge_whitelist": true,
                    "merge_whitelist_usernames": ["oath-bot"],
                    "enable_push": true,
                    "enable_push_whitelist": true,
                    "push_whitelist_usernames": ["oath-bot", "rogue-dev"]
                }),
            ),
            "/api/v1/repos/acme/app/pulls/12" => MockResponse::json(
                200,
                json!({
                    "number": 12,
                    "state": "open",
                    "merged": false,
                    "base": {"ref": "main", "sha": OID_BASE},
                    "head": {"ref": "feat", "sha": OID_CAND}
                }),
            ),
            "/api/v1/repos/acme/app/pulls/12/commits" => MockResponse::json(
                200,
                json!([
                    {"sha": "a".repeat(40), "parents": [{"sha": OID_BASE}]},
                    {"sha": OID_CAND, "parents": [{"sha": "a".repeat(40)}]}
                ]),
            ),
            _ => MockResponse::empty(404),
        });
        let fj = ForgejoClient::new(&fj_srv.url, "acme", "app")
            .with_publisher_username("oath-bot");
        let fj_rep = fj.probe_capabilities("refs/heads/main").unwrap();
        assert_eq!(fj_rep.recommended_mode, DeploymentMode::Observe);
        assert!(fj.merge_fast_forward_only(12, OID_BASE, OID_CAND).is_err());

        // Cross-host redirect strips Authorization header.
        let saw_auth_on_target = Arc::new(AtomicBool::new(false));
        let sa = saw_auth_on_target.clone();
        let target_srv = MockServer::start(move |req, _| {
            if req.header("authorization").is_some() {
                sa.store(true, Ordering::SeqCst);
            }
            MockResponse::json(200, json!({"ok": true}))
        });
        let t_url = target_srv.url.clone();
        let redir_srv = MockServer::start(move |_, _| {
            MockResponse::empty(302).with_header("Location", format!("{t_url}/final"))
        });
        let agent = types::build_agent(None);
        let resp = types::do_json_request(
            &agent,
            "GET",
            &format!("{}/start", redir_srv.url),
            &[],
            Some("Bearer super-secret"),
            None,
        )
        .unwrap();
        assert_eq!(resp.status, 200);
        assert!(!saw_auth_on_target.load(Ordering::SeqCst));
    }

    #[test]
    fn github_transition_assignments_ignore_driveby_and_reject_multi_spec_block() {
        let now = Utc.with_ymd_and_hms(2027, 1, 1, 12, 0, 0).unwrap();
        let multi_block = Arc::new(AtomicBool::new(false));
        let mb = multi_block.clone();
        let srv = MockServer::start(move |req, _| match req.path.as_str() {
            "/repos/acme/core/pulls/5" => MockResponse::json(
                200,
                json!({
                    "number": 5,
                    "state": "open",
                    "user": {"login": "author"},
                    "head": {"sha": OID_CAND, "ref": "feat"},
                    "base": {"sha": OID_BASE, "ref": "main"}
                }),
            ),
            "/repos/acme/core/pulls/5/reviews" => {
                if mb.load(Ordering::SeqCst) {
                    MockResponse::json(
                        200,
                        json!([{
                            "id": 100,
                            "state": "APPROVED",
                            "commit_id": OID_CAND,
                            "body": "<!-- oath-spec-assignment {} -->\n<!-- oath-spec-assignment {} -->",
                            "submitted_at": now.to_rfc3339(),
                            "user": {"login": "alice"}
                        }]),
                    )
                } else {
                    MockResponse::json(
                        200,
                        json!([
                            {
                                "id": 1,
                                "state": "CHANGES_REQUESTED",
                                "commit_id": OID_CAND,
                                "body": "drive-by spam",
                                "submitted_at": now.to_rfc3339(),
                                "user": {"login": "stranger"}
                            },
                            {
                                "id": 2,
                                "state": "APPROVED",
                                "commit_id": OID_CAND,
                                "body": "LGTM",
                                "submitted_at": now.to_rfc3339(),
                                "user": {"login": "alice"}
                            }
                        ]),
                    )
                }
            }
            _ => MockResponse::empty(404),
        });
        let client = GitHubClient::new("acme", "core")
            .with_base_url(&srv.url)
            .with_now(now);
        let signers = vec![SignerIdentity {
            principal: "Alice".to_string(),
            role: "maintainer".to_string(),
            ..Default::default()
        }];
        let opts = TransitionAssignmentOptions {
            project_id: "proj/core".to_string(),
            parent_spec_digest: "p".repeat(64),
        };
        let (snap, err) = client.fetch_pull_request_assignments_for_transition(
            5,
            "refs/heads/main",
            OID_BASE,
            OID_CAND,
            &signers,
            &opts,
        );
        assert!(err.is_none());
        assert!(snap.authoritative_lookup);
        assert!(snap.authoritative_absent);
        assert!(snap.snapshot_id.starts_with("gh-pr-"));

        multi_block.store(true, Ordering::SeqCst);
        let (bad_snap, bad_err) = client.fetch_pull_request_assignments_for_transition(
            5,
            "refs/heads/main",
            OID_BASE,
            OID_CAND,
            &signers,
            &opts,
        );
        assert!(bad_err.is_some());
        assert!(!bad_snap.authoritative_lookup);
    }
}
