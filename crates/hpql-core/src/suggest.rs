#![forbid(unsafe_code)]

//! Lightweight Jaro-Winkler identifier suggestion helpers for binding and diagnostic errors.

/// Maximum character length considered during similarity scoring to guarantee bounded O(1) work.
const MAX_SCORED_CHARS: usize = 128;

/// Minimum Jaro-Winkler similarity threshold for suggesting a candidate identifier.
const MIN_SIMILARITY: f64 = 0.72;

/// Computes case-insensitive Jaro-Winkler similarity in `[0.0, 1.0]`.
#[must_use]
pub fn jaro_winkler(a: &str, b: &str) -> f64 {
    let a_chars: Vec<char> = a
        .chars()
        .take(MAX_SCORED_CHARS)
        .map(|c| c.to_ascii_lowercase())
        .collect();
    let b_chars: Vec<char> = b
        .chars()
        .take(MAX_SCORED_CHARS)
        .map(|c| c.to_ascii_lowercase())
        .collect();

    let len_a = a_chars.len();
    let len_b = b_chars.len();
    if len_a == 0 && len_b == 0 {
        return 1.0;
    }
    if len_a == 0 || len_b == 0 {
        return 0.0;
    }
    if a_chars == b_chars {
        return 1.0;
    }

    let match_distance = (len_a.max(len_b) / 2).saturating_sub(1);
    let mut a_matched = vec![false; len_a];
    let mut b_matched = vec![false; len_b];
    let mut matches = 0usize;

    for (i, &ac) in a_chars.iter().enumerate() {
        let start = i.saturating_sub(match_distance);
        let end = (i + match_distance + 1).min(len_b);
        for j in start..end {
            if !b_matched[j] && ac == b_chars[j] {
                a_matched[i] = true;
                b_matched[j] = true;
                matches += 1;
                break;
            }
        }
    }

    if matches == 0 {
        return 0.0;
    }

    let mut transpositions = 0usize;
    let mut b_idx = 0usize;
    for i in 0..len_a {
        if !a_matched[i] {
            continue;
        }
        while !b_matched[b_idx] {
            b_idx += 1;
        }
        if a_chars[i] != b_chars[b_idx] {
            transpositions += 1;
        }
        b_idx += 1;
    }

    let m = u32::try_from(matches).map_or(f64::from(u32::MAX), f64::from);
    let la = u32::try_from(len_a).map_or(f64::from(u32::MAX), f64::from);
    let lb = u32::try_from(len_b).map_or(f64::from(u32::MAX), f64::from);
    let t = u32::try_from(transpositions / 2).map_or(f64::from(u32::MAX), f64::from);

    let jaro = (m / la + m / lb + (m - t) / m) / 3.0;
    let prefix_len = a_chars
        .iter()
        .zip(b_chars.iter())
        .take(4)
        .take_while(|(ca, cb)| ca == cb)
        .count();
    let prefix = u32::try_from(prefix_len).map_or(4.0, f64::from);

    (jaro + prefix * 0.1 * (1.0 - jaro)).min(1.0)
}

/// Returns up to `max_results` close candidate identifiers ordered by descending similarity.
#[must_use]
pub fn suggest_candidates<'a>(
    query: &str,
    candidates: impl IntoIterator<Item = &'a str>,
    max_results: usize,
) -> Vec<&'a str> {
    if query.is_empty() || max_results == 0 {
        return Vec::new();
    }

    let mut scored: Vec<(f64, &'a str)> = Vec::new();
    for cand in candidates {
        if cand.is_empty() || cand.eq_ignore_ascii_case(query) {
            continue;
        }
        // Skip internal synthetic names (such as `__hpql_rowid`).
        if cand.starts_with("__hpql_") {
            continue;
        }
        if scored
            .iter()
            .any(|(_, prev)| prev.eq_ignore_ascii_case(cand))
        {
            continue;
        }
        let score = jaro_winkler(query, cand);
        if score >= MIN_SIMILARITY {
            scored.push((score, cand));
        }
    }

    scored.sort_by(|(sa, ca), (sb, cb)| sb.total_cmp(sa).then_with(|| ca.cmp(cb)));
    scored.truncate(max_results);
    scored.into_iter().map(|(_, c)| c).collect()
}

/// Formats an optional `" (did you mean ...?)"` suffix for unknown-identifier errors.
#[must_use]
pub fn format_did_you_mean<'a>(
    query: &str,
    candidates: impl IntoIterator<Item = &'a str>,
) -> String {
    let suggestions = suggest_candidates(query, candidates, 3);
    match suggestions.as_slice() {
        [only] => format!(" (did you mean `{only}`?)"),
        [a, b] => format!(" (did you mean `{a}` or `{b}`?)"),
        [a, b, c] => format!(" (did you mean `{a}`, `{b}`, or `{c}`?)"),
        _ => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jaro_winkler_orders_typos_above_unrelated_names() {
        assert!((jaro_winkler("users", "users") - 1.0).abs() < 1e-9);
        assert!(jaro_winkler("usres", "users") > 0.90);
        assert!(jaro_winkler("created_at", "creted_at") > 0.90);
        assert!(jaro_winkler("users", "invoices") < 0.55);
    }

    #[test]
    fn format_did_you_mean_filters_hidden_and_ranks_best_matches() {
        let hint = format_did_you_mean("emial", ["id", "email", "name", "__hpql_rowid", "emails"]);
        assert!(hint.contains("`email`"), "unexpected hint: {hint}");
        assert!(
            !hint.contains("__hpql_rowid"),
            "leaked internal column: {hint}"
        );

        let none = format_did_you_mean("zzzzzz", ["id", "email", "name"]);
        assert!(none.is_empty(), "expected no hint, got: {none}");
    }
}
