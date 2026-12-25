use super::*;
use ed25519_dalek::{Signer, SigningKey};
use serde_json::json;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    mpsc,
};

// Arbitrary test seeds, unrelated to installed release keys. All tests stay offline.
const REPO: &str = "example/os-apps";
const OS: u64 = 1275;
const START: &str =
    "https://github.com/example/os-apps/releases/latest/download/elysium-chat.elyapp";
const TAG: &str = "https://github.com/example/os-apps/releases/download/apps-8/elysium-chat.elyapp";
const ASSET: &str = "https://release-assets.githubusercontent.com/github-production-release-asset/123/abcdef?sp=r&response-content-disposition=attachment%3B%20filename%3Delysium-chat.elyapp";
const BODY: &[u8] = b"\x00\xff\n302\n100\ncontent";

fn not_cancelled() -> AtomicBool {
    AtomicBool::new(false)
}

fn fixture() -> Release {
    Release {
        app: "chat".into(),
        repository: REPO.into(),
        min_os: OS,
        api: APP_API,
        counter: 8,
        version: "1.0.1".into(),
        bytes: BODY.len() as u64,
        sha256: hex_sha256(BODY),
    }
}

fn signed(signer: &SigningKey, json: &[u8]) -> Vec<u8> {
    let msg = [MAGIC.as_slice(), json].concat();
    [
        MAGIC.as_slice(),
        signer.sign(&msg).to_bytes().as_slice(),
        json,
    ]
    .concat()
}

#[test]
fn only_the_two_known_v1_probes_map_to_the_builtin_floor() {
    let signer = SigningKey::from_bytes(&[24; 32]);
    let key = signer.verifying_key();
    let legacy = |value: &serde_json::Value| {
        let raw = serde_json::to_vec(value).unwrap();
        let msg = [LEGACY_MAGIC.as_slice(), &raw].concat();
        [LEGACY_MAGIC.as_slice(), &signer.sign(&msg).to_bytes(), &raw].concat()
    };
    for (app, bytes, sha256) in [
        (
            "chat",
            593920,
            "e9e45d8b4d309c9b0b3afabf5d6900c5f77e72f2da7cd62394cc8089249c5603",
        ),
        (
            "world",
            20083704,
            "a3c49de65066d0f23bbcbb20aa7d9473ca927027873bb4e9d8bedf4780ce1dc6",
        ),
    ] {
        let repo = format!("echoe-starely/elysium-{app}");
        let manifest = json!({
            "app":app,"repository":repo,"os":1276,"counter":1,
            "version":"1.0.0-r1276.1","bytes":bytes,"sha256":sha256
        });
        let descriptor = legacy(&manifest);
        for host in [1276, 1279, 1300] {
            let probe = verify(&descriptor, &key, app, &repo, host).unwrap();
            assert_eq!(probe.version, "1.0.0");
            assert_eq!(
                super::super::app_update::selectable(&None, &probe, None),
                Ok(false)
            );
        }
        assert_eq!(verify(&descriptor, &key, app, REPO, 1300), Err(INVALID));
        for (field, value) in [
            ("sha256", json!("0".repeat(64))),
            ("counter", json!(2)),
            ("os", json!(1277)),
            ("version", json!("1.0.0-r1276.2")),
        ] {
            let mut altered = manifest.clone();
            altered[field] = value;
            assert_eq!(
                verify(&legacy(&altered), &key, app, &repo, 1300),
                Err("incompatible_os")
            );
        }
        let mut broken = descriptor;
        broken[10] ^= 1;
        assert_eq!(verify(&broken, &key, app, &repo, 1300), Err(SIGNATURE));
    }
}

#[test]
fn canonical_repository_is_a_slug_only() {
    for input in [
        "Example/os-Apps",
        "https://github.com/EXAMPLE/os-apps.git/",
        "https://github.com/Example/os-apps/",
        "https://github.com/example/os-apps.git",
    ] {
        assert_eq!(repository(input).as_deref(), Some(REPO));
    }
    assert_eq!(
        repository(&format!("{}/{}", "a".repeat(39), "b".repeat(100)))
            .unwrap()
            .len(),
        140
    );
    for input in [
        "",
        "/",
        "example",
        "a/..",
        "a/.",
        "a/.git",
        "a/repo.git.git",
        "a/b/issues",
        "x//y",
        "x/..%2Frepo",
        "-owner/name",
        "owner-/name",
        "owner.name/repo",
        "x/na me",
        "x/repo\n",
        "http://github.com/example/os-apps",
        "https://github.com.evil.test/example/os-apps",
        "https://foo@github.com/example/os-apps",
        "https://github.com:443/example/os-apps",
        "https://github.com/example/os-apps#tag",
        "https://github.com/example/os-apps?q=1",
        "https://github.com/example/os-apps//",
        "用户/仓库",
    ] {
        assert_eq!(repository(input), None, "{input:?}");
    }
    assert!(repository(&format!("{}/b", "a".repeat(40))).is_none());
    assert!(repository(&format!("a/{}", "b".repeat(101))).is_none());
}

#[test]
fn authenticates_exact_raw_object_before_matching_device_and_app() {
    let signer = SigningKey::from_bytes(&[21; 32]);
    let key = signer.verifying_key();
    let expected = fixture();
    let json = serde_json::to_vec_pretty(&expected).unwrap();
    let data = signed(&signer, &json);
    assert_eq!(verify(&data, &key, "chat", REPO, OS), Ok(expected));
    assert_eq!(verify(&data, &key, "world", REPO, OS), Err(INVALID));
    assert_eq!(verify(&data, &key, "chat", "other/repo", OS), Err(INVALID));
    assert_eq!(
        verify(&data, &key, "chat", REPO, OS - 1),
        Err("incompatible_os")
    );
    for os in [1279, 1300] {
        assert_eq!(verify(&data, &key, "chat", REPO, os), Ok(fixture()));
    }
    let incompatible = Release {
        api: 2,
        ..fixture()
    };
    let signed_other = signed(&signer, &serde_json::to_vec(&incompatible).unwrap());
    assert_eq!(
        verify(&signed_other, &key, "chat", REPO, 1300),
        Err("incompatible_os")
    );
    let mut changed = data.clone();
    changed[..8].copy_from_slice(LEGACY_MAGIC);
    assert_eq!(verify(&changed, &key, "chat", REPO, OS), Err(SIGNATURE));
    let other = SigningKey::from_bytes(&[22; 32]).verifying_key();
    assert_eq!(verify(&data, &other, "chat", REPO, OS), Err(SIGNATURE));
    let mut changed = data.clone();
    changed.push(b' ');
    assert_eq!(verify(&changed, &key, "chat", REPO, OS), Err(SIGNATURE));
    let mut changed = data.clone();
    changed[MAGIC.len()] ^= 1;
    assert_eq!(verify(&changed, &key, "chat", REPO, OS), Err(SIGNATURE));
    let mut no_domain = data.clone();
    no_domain[MAGIC.len()..HEADER].copy_from_slice(&signer.sign(&json).to_bytes());
    assert_eq!(verify(&no_domain, &key, "chat", REPO, OS), Err(SIGNATURE));
    assert_eq!(
        verify(&data[..HEADER], &key, "chat", REPO, OS),
        Err(INVALID)
    );
    let mut malformed = data;
    malformed[0] = 0;
    assert_eq!(verify(&malformed, &key, "chat", REPO, OS), Err(INVALID));
    assert_eq!(
        verify(
            &signed(&signer, &vec![b' '; MAX_DESCRIPTOR]),
            &key,
            "chat",
            REPO,
            OS
        ),
        Err(INVALID)
    );
}

#[test]
fn rejects_signed_extra_fields_duplicates_positional_arrays_and_invalid_values() {
    let signer = SigningKey::from_bytes(&[23; 32]);
    let key = signer.verifying_key();
    let raw = serde_json::to_string(&fixture()).unwrap();
    for input in [
        raw.replacen('{', r#"{"url":"https://github.com/other/payload","#, 1),
        raw.replacen('{', r#"{"app":"chat","#, 1),
        json!(["chat", REPO, OS, 8, "1.0", BODY.len(), hex_sha256(BODY)]).to_string(),
        raw.replace("minOs", "os"),
        raw.replace("1.0.1", "1.0.1-r1276.1"),
        raw.replace("1.0.1", "1.01.1"),
        raw.replace("1.0.1", "1.1"),
        raw.replace("1.0.1", "1.0.4294967296"),
        raw.replace(REPO, "Example/os-apps"),
        raw.replace("\"counter\":8", "\"counter\":8.5"),
        raw.replace("\"counter\":8", "\"counter\":0"),
        raw.replace("\"counter\":8", "\"counter\":9007199254740992"),
        raw.replace("1.0.1", "../bad"),
        raw.replace("1.0.1", &"x".repeat(65)),
        raw.replace(&hex_sha256(BODY), &"A".repeat(64)),
        raw.replace(&hex_sha256(BODY), &"a".repeat(63)),
    ] {
        assert_eq!(
            verify(&signed(&signer, input.as_bytes()), &key, "chat", REPO, OS),
            Err(INVALID)
        );
    }
    for (app, cap) in [("chat", 16 * 1024 * 1024), ("world", 64 * 1024 * 1024)] {
        let mut release = Release {
            app: app.to_owned(),
            bytes: cap,
            counter: MAX_COUNTER,
            ..fixture()
        };
        let encoded = signed(&signer, &serde_json::to_vec(&release).unwrap());
        assert_eq!(verify(&encoded, &key, app, REPO, OS).as_ref(), Ok(&release));
        for invalid in [0, cap + 1] {
            release.bytes = invalid;
            assert_eq!(release.validate(), Err(INVALID));
        }
    }
    assert_eq!(max_bytes("unknown"), Err(INVALID));
}

// Exact binary stdout shape from one curl transfer, including a body with newlines.
fn wire(code: u16, location: &str, body: &[u8]) -> Vec<u8> {
    let mut bytes = body.to_vec();
    write!(&mut bytes, "\n{location}\n{code}\n{}", body.len()).unwrap();
    bytes
}

#[test]
fn live_progress_counts_only_body_bytes_and_retains_the_range_offset() {
    let body = [b"x".repeat(48000), BODY.to_vec()].concat();
    for (offset, code) in [(0, 200), (3000, 206)] {
        let range = if offset == 0 {
            String::new()
        } else {
            format!("bytes {offset}-{}/{}", body.len() - 1, body.len())
        };
        let expected = wire(code, &range, &body[offset..]);
        let headers = format!(
            "HTTP/1.1 103 Early Hints\r\nLink: example\r\n\r\nHTTP/1.1 {code} OK\r\nX-Test: v\r\n\r\n"
        );
        let mut counts = Vec::new();
        let output = read_output(
            headers
                .as_bytes()
                .chain(&expected[..TRAILER + 512])
                .chain(&expected[TRAILER + 512..]),
            body.len() - offset,
            offset,
            Some(&mut |n| counts.push(n as usize)),
            &not_cancelled(),
        )
        .unwrap();
        assert_eq!(output, expected);
        assert_eq!(counts[0], offset + 512);
        assert!(counts.iter().all(|n| *n > offset && *n < body.len()));
    }
}

#[test]
fn live_progress_excludes_redirects_and_errors_and_bounds_headers_and_body() {
    let redirect = wire(302, ASSET, &vec![b'x'; 16000]);
    let input = b"HTTP/1.1 302 Found\r\n\r\n"
        .as_slice()
        .chain(&redirect[..]);
    let mut unexpected = |_| panic!("non-payload progress");
    assert_eq!(
        read_output(input, 16000, 0, Some(&mut unexpected), &not_cancelled()),
        Ok(redirect)
    );
    let timeout = b"\n\n000\n0";
    assert_eq!(
        read_output(
            &timeout[..],
            16000,
            0,
            Some(&mut unexpected),
            &not_cancelled()
        ),
        Ok(timeout.to_vec())
    );
    for invalid in [
        b"HTTP/1.1 200 OK\r\n".to_vec(),
        b"HTTP/1.1 200 OK\r\n"
            .iter()
            .copied()
            .chain(vec![b'X'; 128 * 1024])
            .collect(),
        vec![0; 42 + TRAILER + 1],
    ] {
        assert_eq!(
            read_output(&invalid[..], 42, 0, Some(&mut unexpected), &not_cancelled()),
            Err(UNAVAILABLE)
        );
    }
}

#[test]
fn follows_release_tag_and_asset_hops_manually_and_binds_download_to_the_checked_digest() {
    let mut replies = [
        (START, wire(302, TAG, b"Found")),
        (TAG, wire(302, ASSET, b"")),
        (ASSET, wire(200, "", BODY)),
    ]
    .into_iter();
    let body = fetch(
        START.into(),
        BODY.len(),
        Duration::from_secs(60),
        &not_cancelled(),
        |url, limit, _| {
            let (expected, response) = replies.next().unwrap();
            assert_eq!(url, expected);
            assert_eq!(limit, BODY.len());
            Ok(response)
        },
    )
    .unwrap();
    assert!(replies.next().is_none());
    assert_eq!(checked_payload(&fixture(), body).unwrap(), BODY);
    assert_eq!(
        checked_payload(&fixture(), BODY[1..].to_vec()),
        Err(DOWNLOAD)
    );
    let mut wrong = BODY.to_vec();
    wrong[0] ^= 1;
    assert_eq!(checked_payload(&fixture(), wrong), Err(DOWNLOAD));
    for code in [301, 302, 303, 307, 308] {
        assert!(
            matches!(decode(wire(code,ASSET,b""),128),Ok(Reply::Redirect(target)) if target==ASSET)
        );
    }
}

#[test]
fn forbids_a_host_change_outside_the_asset_allowlist_before_any_second_request() {
    for url in [
        "",
        "http://github.com/a",
        "file:///local",
        "https://localhost/path",
        "https://127.0.0.1/x",
        "https://[::1]/x",
        "https://github.com:443/x",
        "https://user@github.com/file",
        "https://github.com@elsewhere.invalid/file",
        "https://github.com.evil.test/a",
        "https://github.com./x",
        "https://github.com%2eevil.test/x",
        "https://evil.githubusercontent.com/x",
        "https://github.com\\@host/x",
        "https://github.com/x#y",
        "https://github.com/x\noutput = y",
        "https://github.com/\"test\"",
        "https://github.com/\r\n",
        "//evil.test/file",
    ] {
        let mut calls = 0;
        let result = fetch(
            START.into(),
            64,
            Duration::from_secs(1),
            &not_cancelled(),
            |_, _, _| {
                calls += 1;
                Ok(wire(302, url, b""))
            },
        );
        assert!(result.is_err(), "{url:?}");
        assert_eq!(calls, 1);
    }
    assert!(!allowed_url(&format!("{ASSET}{}", "a".repeat(MAX_URL))));
    let mut requests = 0;
    assert!(
        fetch(
            START.into(),
            64,
            Duration::from_secs(1),
            &not_cancelled(),
            |_, _, _| {
                requests += 1;
                Ok(wire(302, TAG, b""))
            },
        )
        .is_err()
    );
    assert_eq!(requests, MAX_REDIRECTS + 1);
}

#[test]
fn distinguishes_an_unpublished_github_release_from_a_broken_asset_redirect() {
    let missing = |_: &str, _: usize, _: Duration| Ok(wire(404, "", b""));
    let descriptor = START.replace(".elyapp", ".elyrel");
    assert_eq!(
        fetch(
            descriptor,
            MAX_DESCRIPTOR,
            Duration::from_secs(5),
            &not_cancelled(),
            missing,
        ),
        Err("no_release")
    );
    assert_eq!(
        fetch(
            ASSET.into(),
            MAX_DESCRIPTOR,
            Duration::from_secs(5),
            &not_cancelled(),
            missing
        ),
        Err(UNAVAILABLE)
    );
    assert_eq!(
        fetch(
            START.into(),
            MAX_DESCRIPTOR,
            Duration::from_secs(5),
            &not_cancelled(),
            |_, _, _| Ok(wire(403, "", b"Forbidden"))
        ),
        Err("source_denied")
    );
}

#[test]
fn separates_curl_failures_from_http_errors_and_rejects_partial_output() {
    for (code, reason) in [
        (6, "source_dns"),
        (7, "world_proxy_unavailable"),
        (97, "world_proxy_unavailable"),
        (28, "source_timeout"),
        (35, "source_tls"),
        (60, "source_tls"),
        (56, "source_connect"),
        (63, UNAVAILABLE),
        (22, UNAVAILABLE),
    ] {
        assert_eq!(curl_result(Some(code), wire(200, "", BODY)), Err(reason));
    }
    for (status, reason) in [
        (403, "source_denied"),
        (429, "source_limited"),
        (503, "source_server"),
        (408, "source_timeout"),
    ] {
        for code in [22, 63] {
            let data = curl_result(Some(code), wire(status, "", b"")).unwrap();
            assert_eq!(decode(data, 1024).err(), Some(reason));
        }
    }
    let missing = curl_result(Some(22), wire(404, "", b"")).unwrap();
    assert!(matches!(decode(missing, 1024), Ok(Reply::Missing)));
    for code in [22, 63] {
        assert!(curl_result(Some(code), wire(302, TAG, b"")).is_err());
        assert!(curl_result(Some(code), wire(200, "", b"")).is_err());
        assert!(curl_result(Some(code), wire(503, "", BODY)).is_err());
    }
}

#[test]
fn transient_descriptor_failure_retries_the_same_hop_within_the_original_budget() {
    let descriptor = START.replace(".elyapp", ".elyrel");
    let budget = Duration::from_secs(25);
    let mut calls = 0;
    let mut previous = budget;
    let result = fetch(
        descriptor.clone(),
        MAX_DESCRIPTOR,
        budget,
        &not_cancelled(),
        |url, _, left| {
            calls += 1;
            assert!(left <= previous);
            previous = left;
            if calls == 1 {
                assert_eq!(url, descriptor);
                return Ok(wire(302, ASSET, b""));
            }
            assert_eq!(url, ASSET);
            match calls {
                2 => Err("source_connect"),
                3 => Ok(wire(200, "", BODY)),
                _ => panic!("unexpected request"),
            }
        },
    );
    assert_eq!(result.unwrap(), BODY);
    assert_eq!(calls, 3);
}

#[test]
fn descriptor_retry_is_shared_across_hops_and_never_retries_an_install() {
    let descriptor = START.replace(".elyapp", ".elyrel");
    let mut calls = 0;
    let budget = Duration::from_secs(25);
    let result = fetch(
        descriptor.clone(),
        MAX_DESCRIPTOR,
        budget,
        &not_cancelled(),
        |_, _, _| {
            calls += 1;
            match calls {
                1 => curl_result(Some(22), wire(503, "", b"")),
                2 => Ok(wire(302, ASSET, b"")),
                3 => Err("source_timeout"),
                _ => panic!("more than one retry"),
            }
        },
    );
    assert_eq!(result, Err("source_timeout"));
    assert_eq!(calls, 3);
    for (url, timeout, code, reason) in [
        (START, budget, 503, "source_server"),
        (
            &descriptor,
            Duration::from_millis(500),
            503,
            "source_server",
        ),
        (&descriptor, budget, 403, "source_denied"),
        (&descriptor, budget, 429, "source_limited"),
        (&descriptor, budget, 404, "no_release"),
    ] {
        let mut calls = 0;
        let result = fetch(
            url.into(),
            MAX_DESCRIPTOR,
            timeout,
            &not_cancelled(),
            |_, _, _| {
                calls += 1;
                curl_result(Some(22), wire(code, "", b""))
            },
        );
        assert_eq!(result, Err(reason));
        assert_eq!(calls, 1);
    }
    for reason in ["source_tls", UNAVAILABLE] {
        let mut calls = 0;
        assert_eq!(
            fetch(
                descriptor.clone(),
                MAX_DESCRIPTOR,
                budget,
                &not_cancelled(),
                |_, _, _| {
                    calls += 1;
                    Err(reason)
                },
            ),
            Err(reason)
        );
        assert_eq!(calls, 1);
    }
}

#[test]
fn rejects_partial_empty_oversized_and_malformed_transfers() {
    for response in [
        vec![],
        wire(206, "", BODY),
        wire(403, "", BODY),
        wire(200, "", b""),
        b"test\n\n200\n3".to_vec(),
        b"\n200\n99999999999999999999".to_vec(),
        b"test\n200\n4".to_vec(),
    ] {
        assert!(decode(response, 1024).is_err());
    }
    assert!(decode(wire(200, "", BODY), BODY.len() - 1).is_err());
    assert!(
        fetch(
            START.into(),
            4096,
            Duration::ZERO,
            &not_cancelled(),
            |_, _, _| panic!("deadline elapsed")
        )
        .is_err()
    );
}

fn listing(size: usize) -> Listing {
    serde_json::from_value(json!({
        "tag_name":"v1.0.1","draft":false,"prerelease":false,
        "assets":[
          {"id":12,"name":"elysium-chat.elyrel","size":size,"state":"uploaded"},
          {"id":13,"name":"elysium-chat.elyapp","size":BODY.len(),"state":"uploaded",
           "url":"https://ignored.invalid/file"}]
    }))
    .unwrap()
}

#[test]
fn same_asset_avoids_second_download_but_rechecks_trust_and_current_release() {
    let cache = DescriptorCache::default();
    let signer = SigningKey::from_bytes(&[35; 32]);
    let key = signer.verifying_key();
    let data = signed(&signer, &serde_json::to_vec(&fixture()).unwrap());
    let mut index = listing(data.len());
    let result = cache.resolve(&index, &key, "chat", REPO, OS, |id| {
        assert_eq!(id, 12);
        Ok(data.clone())
    });
    assert_eq!(result, Ok((fixture(), 13)));
    assert_eq!(
        asset_url(REPO, 13),
        "https://api.github.com/repos/example/os-apps/releases/assets/13"
    );
    let cached = |_: u64| panic!("should reverify cached signed bytes");
    assert_eq!(
        cache.resolve(&index, &key, "chat", REPO, OS, cached),
        result
    );
    let other = SigningKey::from_bytes(&[36; 32]).verifying_key();
    assert_eq!(
        cache.resolve(&index, &other, "chat", REPO, OS, cached),
        Err(SIGNATURE)
    );
    assert_eq!(
        cache.resolve(&index, &key, "chat", REPO, OS - 1, cached),
        Err("incompatible_os")
    );
    index.tag_name = "v1.0.2".into();
    assert_eq!(
        cache.resolve(&index, &key, "chat", REPO, OS, cached),
        Err("release_changed")
    );
    index.tag_name = "v1.0.1".into();
    index.assets[0].id += 10;
    assert_eq!(
        cache.resolve(&index, &key, "chat", REPO, OS, |_| Err("source_timeout")),
        Err("source_timeout")
    );
    index.assets[0].id -= 10;
    cache.0.lock().unwrap().as_mut().unwrap().received -= Duration::from_secs(301);
    assert_eq!(
        cache.resolve(&index, &key, "chat", REPO, OS, |_| Err("source_dns")),
        Err("source_dns")
    );
}

#[test]
fn api_rejects_ambiguous_incomplete_and_oversized_assets() {
    let cache = DescriptorCache::default();
    let key = SigningKey::from_bytes(&[37; 32]).verifying_key();
    for case in 0..8 {
        let mut row = listing(400);
        match case {
            0 => row.prerelease = true,
            1 => row.draft = true,
            2 => row.assets[0].size = MAX_DESCRIPTOR as u64 + 1,
            3 => row.assets[0].id = 13,
            4 => row.assets[1].id = 0,
            5 => row.assets[1].state = "new".into(),
            6 => row.assets[1].size = max_bytes("chat").unwrap() + 1,
            _ => row.assets.push(listing(400).assets.remove(0)),
        }
        assert_eq!(
            cache.resolve(&row, &key, "chat", REPO, OS, |_| panic!("invalid index")),
            Err(INVALID)
        );
    }
    assert!(!allowed_url(
        "https://api.github.com/repos/other/app/releases/assets/42"
    ));
}

#[test]
fn resume_retains_only_a_contiguous_prefix_and_verifies_the_assembled_body() {
    let size = BODY.len();
    let mut n = 0;
    let mut left = Duration::from_secs(10);
    let output = package_hop(size, left, &not_cancelled(), |offset, budget| {
        assert!(budget <= left);
        left = budget;
        n += 1;
        match n {
            1 => {
                assert_eq!(offset, 0);
                Ok((Some(28), wire(200, "", &BODY[..4])))
            }
            2 => {
                assert_eq!(offset, 4);
                Ok((Some(28), b"\n\n000\n0".to_vec()))
            }
            3 => {
                assert_eq!(offset, 4);
                Ok((
                    Some(0),
                    wire(206, &format!("bytes 4-{}/{size}", size - 1), &BODY[4..]),
                ))
            }
            _ => panic!("unexpected retry"),
        }
    })
    .unwrap();
    let Ok(Reply::Body(body)) = decode(output, size) else {
        panic!("missing payload")
    };
    assert_eq!(checked_payload(&fixture(), body).unwrap(), BODY);
}

#[test]
fn refuse_misaligned_partial_responses_and_do_not_retry_tls_failures() {
    for (status, range) in [
        (200, ""),
        (206, "bytes 1-4/5"),
        (206, "bytes 2-4/6"),
        (206, ""),
    ] {
        let outcome =
            package_hop(
                5,
                Duration::from_secs(4),
                &not_cancelled(),
                |offset, _| match offset {
                    0 => Ok((Some(18), wire(200, "", b"ab"))),
                    2 => Ok((Some(0), wire(status, range, b"cde"))),
                    _ => panic!("unexpected request"),
                },
            );
        assert_eq!(outcome, Err(DOWNLOAD));
    }
    let mut calls = 0;
    assert_eq!(
        package_hop(5, Duration::from_secs(5), &not_cancelled(), |_, _| {
            calls += 1;
            Ok((Some(60), vec![]))
        },),
        Err("source_tls")
    );
    assert_eq!(calls, 1);
    assert_eq!(package_budget(593920).as_secs(), 180);
    assert!(package_budget(20083704).as_secs() >= 1200);
    assert_eq!(package_budget(64 * 1024 * 1024).as_secs(), 1800);
}

#[test]
fn every_github_hop_uses_the_fixed_world_socks5_proxy() {
    for offset in [0, 4096] {
        let command = curl_command(START, 4096, Duration::from_secs(8), offset, true);
        let args = command
            .get_args()
            .map(|arg| arg.to_str().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(
            args.windows(2)
                .filter(|pair| *pair == ["--proxy", WORLD_PROXY])
                .count(),
            1
        );
        assert_eq!(
            args.windows(2)
                .filter(|pair| *pair == ["--noproxy", ""])
                .count(),
            1
        );
        assert!(args.contains(&"--http1.1"));
        assert!(!args.contains(&"*"));
        if offset == 0 {
            assert!(!args.contains(&"--range"));
        } else {
            assert_eq!(
                args.windows(2)
                    .find(|pair| pair[0] == "--range")
                    .map(|pair| pair[1]),
                Some("4096-")
            );
        }
    }
}

#[test]
fn cancellation_interrupts_retry_waits_and_is_not_a_network_failure() {
    let descriptor = START.replace(".elyapp", ".elyrel");
    let cancel = AtomicBool::new(false);
    let mut calls = 0;
    let result = fetch(
        descriptor,
        MAX_DESCRIPTOR,
        Duration::from_secs(20),
        &cancel,
        |_, _, _| {
            calls += 1;
            cancel.store(true, Ordering::Release);
            Err("source_connect")
        },
    );
    assert_eq!(result, Err(CANCELLED));
    assert_eq!(calls, 1);

    let cancel = AtomicBool::new(true);
    let mut calls = 0;
    assert_eq!(
        fetch(
            START.into(),
            64,
            Duration::from_secs(1),
            &cancel,
            |_, _, _| {
                calls += 1;
                Ok(wire(200, "", BODY))
            },
        ),
        Err(CANCELLED)
    );
    assert_eq!(calls, 0);
    assert_eq!(read_output(&b""[..], 1, 0, None, &cancel), Err(CANCELLED));

    let cancel = AtomicBool::new(false);
    let result = package_hop(4, Duration::from_secs(4), &cancel, |offset, _| {
        assert_eq!(offset, 0);
        cancel.store(true, Ordering::Release);
        Ok((Some(18), wire(200, "", b"ab")))
    });
    assert_eq!(result, Err(CANCELLED));
}

#[test]
fn cancelling_an_inflight_child_stops_it_promptly() {
    let cancel = Arc::new(AtomicBool::new(false));
    let worker_cancel = Arc::clone(&cancel);
    let started = Instant::now();
    let transfer = thread::spawn(move || {
        let mut command = Command::new("/bin/sh");
        command.args(["-c", "while :; do :; done"]);
        run_command(
            command,
            "https://github.com/example/os-apps",
            1024,
            0,
            None,
            &worker_cancel,
        )
    });
    thread::sleep(Duration::from_millis(100));
    cancel.store(true, Ordering::Release);
    assert_eq!(transfer.join().unwrap(), Err(CANCELLED));
    assert!(started.elapsed() < Duration::from_secs(2));
}

#[test]
fn config_stdin_is_closed_before_waiting_for_child_output() {
    let (done, result) = mpsc::channel();
    let worker = thread::spawn(move || {
        let command = Command::new("/bin/cat");
        let outcome = run_command(command, "test", 1024, 0, None, &not_cancelled());
        done.send(outcome).unwrap();
    });
    let (code, output) = result
        .recv_timeout(Duration::from_secs(2))
        .expect("child waited for an open config pipe")
        .unwrap();
    assert_eq!(code, Some(0));
    assert_eq!(output, b"url = \"test\"\n");
    worker.join().unwrap();
}
