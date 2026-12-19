// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! Fix (tests, blocknil/bitcoin-wallet#562): every `#[tokio::test]` whose node can sync over
//! Electrum uses the no-wait test runtime (tests/common/no_wait_runtime.rs, #309 option C).
//!
//! **Why.** A test that can pick Electrum and runs on the plain `#[tokio::test]` runtime hangs
//! forever on drop when electrum-client's lost wake-up (#309) leaves a blocking thread parked, and
//! the hang hides the test's own failure. integration_tests_coop_close_rescue.rs was written after
//! #309 option C and never opted in: 8 of its tests use `random_chain_source` without it, and one
//! of them hung the fork gate (#562). Nothing told its author to opt in; this test does.
//!
//! **What.** It reads every `tests/*.rs` file as text and fails, naming each one, for every
//! `#[tokio::test]` (or `#[::tokio::test]`) whose function body calls `random_chain_source(` or
//! `set_chain_source_electrum(`, or names `TestChainSource::Electrum`, but whose attribute lacks
//! `crate = "crate::common::no_wait_runtime"`. The body is found by matching braces, with comments,
//! string and char literals blanked first, so a brace or a name in a comment or string neither
//! ends a body early nor counts. The attribute is read with its comments blanked and its strings
//! kept, so a commented-out `crate = ..` doesn't count as opted in. It doesn't build anything and
//! needs no node, so it runs in every build of the tests (no feature, no cfg). It lives outside
//! common/ so it runs once, not once per test binary.
//!
//! **Its limits.** It reads the test's own body only, so it doesn't see:
//! - a test that reaches Electrum only through a helper function (directly or through further
//!   helpers), such as the `sync_wallets_sees_the_chain_after_a_sync_it_waited_out` callers in
//!   integration_tests_on_the_fly.rs;
//! - a plain `#[test]` that builds its own runtime, such as `reorg_test` (it uses the no-wait
//!   builder itself), or any test whose attribute isn't `tokio::test`;
//! - a node pointed at Electrum through a builder or config helper with another name.

use std::path::{Path, PathBuf};

/// The attribute argument that picks the no-wait runtime, whitespace removed.
const NO_WAIT_CRATE: &str = "crate=\"crate::common::no_wait_runtime\"";

/// `src` with every comment, string literal and char literal replaced by spaces (newlines kept),
/// so offsets and line numbers stay those of `src`.
fn blank_comments_and_literals(src: &str) -> Vec<u8> {
	blank(src, true)
}

/// `src` with every comment replaced by spaces, string and char literals kept (they are still
/// skipped as units, so a `//` inside a string isn't taken for a comment).
fn blank_comments(src: &str) -> Vec<u8> {
	blank(src, false)
}

fn blank(src: &str, literals_too: bool) -> Vec<u8> {
	let b = src.as_bytes();
	let mut out = b.to_vec();
	let blank = |out: &mut Vec<u8>, from: usize, to: usize| {
		for c in &mut out[from..to] {
			if *c != b'\n' {
				*c = b' ';
			}
		}
	};
	let is_ident = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
	let mut i = 0;
	while i < b.len() {
		let start = i;
		if b[i] == b'/' && b.get(i + 1) == Some(&b'/') {
			while i < b.len() && b[i] != b'\n' {
				i += 1;
			}
			blank(&mut out, start, i);
		} else if b[i] == b'/' && b.get(i + 1) == Some(&b'*') {
			// Block comments nest in Rust.
			let mut depth = 0;
			while i < b.len() {
				if b[i] == b'/' && b.get(i + 1) == Some(&b'*') {
					depth += 1;
					i += 2;
				} else if b[i] == b'*' && b.get(i + 1) == Some(&b'/') {
					depth -= 1;
					i += 2;
					if depth == 0 {
						break;
					}
				} else {
					i += 1;
				}
			}
			blank(&mut out, start, i);
		} else if (b[i] == b'r' || (b[i] == b'b' && b.get(i + 1) == Some(&b'r')))
			&& (i == 0 || !is_ident(b[i - 1]))
			&& {
				let mut j = if b[i] == b'b' { i + 2 } else { i + 1 };
				while b.get(j) == Some(&b'#') {
					j += 1;
				}
				b.get(j) == Some(&b'"')
			} {
			// A raw string: r"..", r#".."#, br#".."#; it ends at `"` and as many `#`.
			let mut j = if b[i] == b'b' { i + 2 } else { i + 1 };
			let mut hashes = 0;
			while b[j] == b'#' {
				hashes += 1;
				j += 1;
			}
			j += 1;
			loop {
				if j >= b.len() {
					break;
				}
				if b[j] == b'"' && (1..=hashes).all(|k| b.get(j + k) == Some(&b'#')) {
					j += 1 + hashes;
					break;
				}
				j += 1;
			}
			i = j;
			if literals_too {
				blank(&mut out, start, i);
			}
		} else if b[i] == b'"' {
			i += 1;
			while i < b.len() && b[i] != b'"' {
				i += if b[i] == b'\\' { 2 } else { 1 };
			}
			i += 1;
			if literals_too {
				blank(&mut out, start, i.min(b.len()));
			}
		} else if b[i] == b'\'' {
			// A char literal ('{', '\'', '\u{7b}', 'é') or a lifetime ('a), which is left alone.
			if b.get(i + 1) == Some(&b'\\') {
				i += 2;
				while i < b.len() && b[i] != b'\'' {
					i += 1;
				}
				i += 1;
				if literals_too {
					blank(&mut out, start, i.min(b.len()));
				}
			} else if let Some(c) = src[i + 1..].chars().next() {
				let after = i + 1 + c.len_utf8();
				if b.get(after) == Some(&b'\'') {
					i = after + 1;
					if literals_too {
						blank(&mut out, start, i);
					}
				} else {
					i += 1;
				}
			} else {
				i += 1;
			}
		} else {
			i += 1;
		}
	}
	out
}

/// The offset just past the bracket that closes the one at `open` (`(`/`)`, `[`/`]` or `{`/`}`).
fn matching_close(code: &[u8], open: usize) -> usize {
	let (o, c) = match code[open] {
		b'(' => (b'(', b')'),
		b'[' => (b'[', b']'),
		b'{' => (b'{', b'}'),
		other => panic!("not an opening bracket: {}", other as char),
	};
	let mut depth = 0usize;
	for (i, &ch) in code.iter().enumerate().skip(open) {
		if ch == o {
			depth += 1;
		} else if ch == c {
			depth -= 1;
			if depth == 0 {
				return i + 1;
			}
		}
	}
	panic!("unbalanced bracket at offset {}", open);
}

/// Every offset of `word` in `code` with no identifier character on either side.
fn find_word(code: &[u8], word: &str) -> Vec<usize> {
	let w = word.as_bytes();
	let is_ident = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
	(0..code.len().saturating_sub(w.len() - 1))
		.filter(|&i| {
			&code[i..i + w.len()] == w
				&& (i == 0 || !is_ident(code[i - 1]))
				&& code.get(i + w.len()).map_or(true, |&c| !is_ident(c))
		})
		.collect()
}

/// Whether `body` (blanked) can choose Electrum: it calls `random_chain_source(` or
/// `set_chain_source_electrum(`, or names `TestChainSource::Electrum`.
fn can_use_electrum(body: &[u8]) -> bool {
	let calls = |name: &str| {
		find_word(body, name).into_iter().any(|i| {
			let rest = &body[i + name.len()..];
			rest.iter().find(|c| !c.is_ascii_whitespace()) == Some(&b'(')
		})
	};
	let squashed: Vec<u8> = body.iter().copied().filter(|c| !c.is_ascii_whitespace()).collect();
	calls("random_chain_source")
		|| calls("set_chain_source_electrum")
		|| !find_word(&squashed, "TestChainSource::Electrum").is_empty()
}

/// `(line, fn name)` of each `#[tokio::test]` in `src` whose body can use Electrum, with whether
/// its attribute picks the no-wait runtime.
fn electrum_tests(src: &str) -> Vec<(usize, String, bool)> {
	let code = blank_comments_and_literals(src);
	let uncommented = blank_comments(src);
	let line_of = |off: usize| src[..off].bytes().filter(|&c| c == b'\n').count() + 1;
	let mut found = Vec::new();
	for at in find_word(&code, "tokio") {
		// `#[tokio::test`, `#[tokio :: test` or `#[::tokio::test`, with the `#[` right before.
		let before: Vec<u8> =
			code[..at].iter().rev().copied().filter(|c| !c.is_ascii_whitespace()).take(4).collect();
		if !(before.starts_with(b"[#") || before == b"::[#") {
			continue;
		}
		let open = code[..at].iter().rposition(|&c| c == b'[').unwrap();
		let attr_end = matching_close(&code, open);
		// Read from the text with comments blanked and strings kept: the `crate = ".."` string
		// is what's checked, and a commented-out one must not count.
		let attr: String = String::from_utf8_lossy(&uncommented[open..attr_end])
			.chars()
			.filter(|c| !c.is_whitespace())
			.collect();
		let attr = attr.replacen("[::tokio::", "[tokio::", 1);
		if !(attr.starts_with("[tokio::test]") || attr.starts_with("[tokio::test(")) {
			continue;
		}
		let fn_at = *find_word(&code[attr_end..], "fn")
			.first()
			.unwrap_or_else(|| panic!("no fn after the attribute at line {}", line_of(open)))
			+ attr_end;
		let name: String = src[fn_at + 2..]
			.trim_start()
			.chars()
			.take_while(|c| c.is_alphanumeric() || *c == '_')
			.collect();
		let body_open = fn_at
			+ code[fn_at..]
				.iter()
				.position(|&c| c == b'{')
				.unwrap_or_else(|| panic!("no body for fn {}", name));
		let body_end = matching_close(&code, body_open);
		if can_use_electrum(&code[body_open..body_end]) {
			found.push((line_of(fn_at), name, attr.contains(NO_WAIT_CRATE)));
		}
	}
	found
}

fn test_files() -> Vec<PathBuf> {
	let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
	let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)
		.unwrap_or_else(|e| panic!("reading {}: {}", dir.display(), e))
		.map(|entry| entry.unwrap().path())
		.filter(|path| path.extension().map_or(false, |ext| ext == "rs"))
		.collect();
	files.sort();
	files
}

#[test]
fn every_test_that_can_sync_over_electrum_uses_the_no_wait_runtime() {
	let mut checked = 0;
	let mut missing = Vec::new();
	for path in test_files() {
		let src = std::fs::read_to_string(&path).unwrap();
		let file = path.file_name().unwrap().to_string_lossy().into_owned();
		for (line, name, no_wait) in electrum_tests(&src) {
			checked += 1;
			if !no_wait {
				missing.push(format!("tests/{}:{} {}", file, line, name));
			}
		}
	}
	// The scan itself must work: at 729d025d it finds 94 such tests (86 opted in before #562 and
	// the 8 coop-close rescue tests; the other tests that opted in reach Electrum through a helper,
	// which it can't see). A scan finding far fewer is broken, not proof that all is well.
	assert!(
		checked >= 50,
		"only {} tests that can use Electrum found: is the scan broken?",
		checked
	);
	assert!(
		missing.is_empty(),
		"{} #[tokio::test]s can sync over Electrum (random_chain_source, \
		 set_chain_source_electrum or TestChainSource::Electrum) without `crate = \"crate::common::no_wait_runtime\"` \
		 (bitcoin-wallet#309, #562); add it as in integration_tests_rust.rs:\n{}",
		missing.len(),
		missing.join("\n")
	);
}

/// The scanner's own cases: braces and names in comments, strings and chars don't count, the
/// body ends at its own closing brace, not at the next attribute, a commented-out opt-in doesn't
/// count, and `#[::tokio::test]` and `set_chain_source_electrum(` are seen.
#[test]
fn the_scan_reads_bodies_by_their_braces() {
	let src = r##"
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn plain_random() {
	let s = "}"; let c = '}'; let r = r#"}"#; // }
	/* } /* nested } */ */
	fn inner<'a>(x: &'a str) -> &'a str { x }
	let chain_source = random_chain_source(&bitcoind, &electrsd);
}

#[tokio::test(
	flavor = "multi_thread",
	worker_threads = 1,
	crate = "crate::common::no_wait_runtime"
)]
async fn opted_in_electrum() {
	let chain_source = TestChainSource :: Electrum(&electrsd);
}

#[tokio::test]
async fn named_only_in_comments_and_strings() {
	// random_chain_source(&bitcoind, &electrsd)
	let s = "TestChainSource::Electrum random_chain_source(";
	let other = not_random_chain_source(1);
}

#[tokio::test]
async fn esplora_only() {
	let chain_source = TestChainSource::Esplora(&electrsd);
}
fn helper() { random_chain_source(&bitcoind, &electrsd); }

#[tokio::test(
	flavor = "multi_thread",
	// crate = "crate::common::no_wait_runtime"
)]
async fn opt_in_commented_out() {
	let chain_source = random_chain_source(&bitcoind, &electrsd);
}

#[tokio::test(flavor = "multi_thread" /* , crate = "crate::common::no_wait_runtime" */)]
async fn opt_in_in_a_block_comment() {
	let chain_source = random_chain_source(&bitcoind, &electrsd);
}

#[::tokio::test(flavor = "multi_thread")]
async fn absolute_path_builder_electrum() {
	builder.set_chain_source_electrum(url, None);
}

#[::tokio::test(crate = "crate::common::no_wait_runtime")]
async fn absolute_path_opted_in() {
	builder.set_chain_source_electrum (url, None);
}
"##;
	let found: Vec<(String, bool)> =
		electrum_tests(src).into_iter().map(|(_, name, no_wait)| (name, no_wait)).collect();
	assert_eq!(
		found,
		vec![
			("plain_random".to_string(), false),
			("opted_in_electrum".to_string(), true),
			("opt_in_commented_out".to_string(), false),
			("opt_in_in_a_block_comment".to_string(), false),
			("absolute_path_builder_electrum".to_string(), false),
			("absolute_path_opted_in".to_string(), true),
		]
	);
}
