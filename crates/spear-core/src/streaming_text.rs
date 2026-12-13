//! Publishable-prefix policy for streaming assistant text.
//!
//! Pure and deterministic progressive emission helper shared by Telegram
//! live-edit and Workshop streaming preview paths.

use regex::Regex;
use std::collections::HashSet;
use std::sync::LazyLock;

static FENCE_LINE_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[ ]{0,3}```").unwrap());
static LIST_LINE_WITH_CONTENT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[ ]*([-*+]|\d+\.)\s+\S").unwrap());
static ORDERED_LIST_MARKER_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[ ]*\d+\.(\s|$)").unwrap());
static LIST_LINE_FORMING_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[ ]*(\d+\.?|[-*+])(\s|$)").unwrap());

const LONG_SPAN_MIN_CHARS: usize = 240;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum CutKind {
    Sentence = 1,
    Paragraph = 2,
    ListItem = 3,
    ClosedFence = 4,
    LongSpan = 5,
    Full = 6,
}

fn is_sentence_end_char(c: char) -> bool {
    matches!(c, '.' | '?' | '!')
}

fn is_close_punct_char(c: char) -> bool {
    matches!(c, '"' | '\'' | ')' | ']' | '`')
}

fn is_fence_line(line: &str) -> bool {
    FENCE_LINE_RE.is_match(line)
}

fn has_open_fenced_code(text: &str) -> bool {
    let fences = text.lines().filter(|line| is_fence_line(line)).count();
    fences % 2 == 1
}

fn segments_outside_fences(text: &str) -> String {
    let mut out = String::new();
    let mut in_fence = false;
    for line in text.split_inclusive('\n') {
        let trimmed = line
            .strip_suffix('\n')
            .unwrap_or(line)
            .strip_suffix('\r')
            .unwrap_or(line);
        if is_fence_line(trimmed) {
            in_fence = !in_fence;
            continue;
        }
        if !in_fence {
            out.push_str(line);
        }
    }
    out
}

fn has_unbalanced_inline_markdown(text: &str) -> bool {
    let outside = segments_outside_fences(text);
    let chars: Vec<char> = outside.chars().collect();
    let n = chars.len();

    let mut backticks = 0usize;
    let mut i = 0;
    while i < n {
        if chars[i] == '\\' && i + 1 < n {
            i += 2;
            continue;
        }
        if chars[i] == '`' {
            backticks += 1;
        }
        i += 1;
    }
    if backticks % 2 == 1 {
        return true;
    }

    let mut open_brackets = 0usize;
    let mut in_link_target = false;
    let mut paren_depth = 0usize;
    let mut i = 0;
    while i < n {
        if chars[i] == '\\' && i + 1 < n {
            i += 2;
            continue;
        }
        let c = chars[i];
        if !in_link_target {
            if c == '[' {
                open_brackets += 1;
            } else if c == ']' && open_brackets > 0 {
                open_brackets -= 1;
                if i + 1 < n && chars[i + 1] == '(' {
                    in_link_target = true;
                    paren_depth = 1;
                    i += 2;
                    continue;
                }
            }
        } else if c == '(' {
            paren_depth += 1;
        } else if c == ')' {
            paren_depth -= 1;
            if paren_depth == 0 {
                in_link_target = false;
            }
        }
        i += 1;
    }
    open_brackets > 0 || in_link_target
}

fn line_ends_inside_unmatched_inline(line: &str) -> bool {
    let chars: Vec<char> = line.chars().collect();
    let n = chars.len();
    let mut bt = 0usize;
    let mut open_brackets = 0usize;
    let mut i = 0;
    while i < n {
        if chars[i] == '\\' && i + 1 < n {
            i += 2;
            continue;
        }
        match chars[i] {
            '`' => bt += 1,
            '[' => open_brackets += 1,
            ']' if open_brackets > 0 => open_brackets -= 1,
            _ => {}
        }
        i += 1;
    }
    (bt % 2 == 1) || open_brackets > 0
}

fn has_dangling_final_line(candidate: &str, kind: CutKind) -> bool {
    let stripped = candidate.trim_end();
    if stripped.is_empty() {
        return false;
    }
    let final_line = stripped.lines().last().unwrap_or("");
    let final_stripped = final_line.trim();
    if final_stripped.is_empty() {
        return false;
    }

    let last_real = final_stripped.trim_end_matches(is_close_punct_char);
    let ends_in_sentence = last_real.chars().last().is_some_and(is_sentence_end_char);

    if kind == CutKind::Full && !ends_in_sentence {
        return true;
    }

    if is_fence_line(final_line) {
        return false;
    }
    line_ends_inside_unmatched_inline(final_line)
}

fn paragraph_cuts(working: &str) -> Vec<usize> {
    let mut cuts = Vec::new();
    let mut i = 0;
    while let Some(rel) = working[i..].find("\n\n") {
        let j = i + rel;
        if !working[j + 2..].trim().is_empty() {
            cuts.push(j);
        }
        i = j + 1;
    }
    cuts
}

fn sentence_cuts(working: &str) -> Vec<usize> {
    let mut cuts = Vec::new();
    let mut in_fence = false;
    let mut pos = 0usize;
    let n = working.len();

    while pos < n {
        let nl = working[pos..].find('\n').map(|o| pos + o);
        let line_end = nl.unwrap_or(n);
        let line = &working[pos..line_end];

        if is_fence_line(line) {
            in_fence = !in_fence;
        } else if !in_fence {
            let start_byte = ORDERED_LIST_MARKER_RE
                .find(line)
                .map(|m| m.end())
                .unwrap_or(0);
            let mut j = start_byte;
            let line_len = line.len();
            while j < line_len {
                let ch = line[j..].chars().next().unwrap();
                if is_sentence_end_char(ch) {
                    let mut k = j + ch.len_utf8();
                    while k < line_len {
                        let next_ch = line[k..].chars().next().unwrap();
                        if is_close_punct_char(next_ch) || is_sentence_end_char(next_ch) {
                            k += next_ch.len_utf8();
                        } else {
                            break;
                        }
                    }
                    if k == line_len || line[k..].chars().next().unwrap().is_whitespace() {
                        cuts.push(pos + k);
                    }
                    j = k;
                } else {
                    j += ch.len_utf8();
                }
            }
        }
        pos = if nl.is_some() { line_end + 1 } else { line_end };
    }
    cuts
}

fn closed_fence_cuts(working: &str) -> Vec<usize> {
    let mut cuts = Vec::new();
    let mut in_fence = false;
    let mut pos = 0usize;
    let n = working.len();
    while pos < n {
        let nl = working[pos..].find('\n').map(|o| pos + o);
        let line_end = nl.unwrap_or(n);
        let line = &working[pos..line_end];
        if is_fence_line(line) {
            in_fence = !in_fence;
            if !in_fence {
                cuts.push(line_end);
            }
        }
        pos = if nl.is_some() { line_end + 1 } else { line_end };
    }
    cuts
}

fn list_item_cuts(working: &str) -> Vec<usize> {
    let mut cuts = Vec::new();
    let lines: Vec<&str> = working.split('\n').collect();
    if lines.is_empty() {
        return cuts;
    }
    let mut starts = Vec::with_capacity(lines.len());
    let mut offset = 0usize;
    for line in &lines {
        starts.push(offset);
        offset += line.len() + 1;
    }
    for (i, line) in lines.iter().enumerate() {
        if !LIST_LINE_WITH_CONTENT_RE.is_match(line) {
            continue;
        }
        let Some(next_line) = lines.get(i + 1) else {
            continue;
        };
        if next_line.trim().is_empty() || LIST_LINE_FORMING_RE.is_match(next_line) {
            cuts.push(starts[i] + line.len());
        }
    }
    cuts
}

fn long_span_cut(working: &str) -> Option<usize> {
    if let Some(last_nl) = working.rfind('\n') {
        let prefix = working[..last_nl].trim_end();
        if prefix.chars().count() >= LONG_SPAN_MIN_CHARS {
            return Some(last_nl);
        }
        return None;
    }
    let char_count = working.chars().count();
    if char_count <= LONG_SPAN_MIN_CHARS {
        return None;
    }
    // Scan right-to-left over char indices where char index >= LONG_SPAN_MIN_CHARS
    let mut indices: Vec<(usize, char)> = working.char_indices().collect();
    for pos in (LONG_SPAN_MIN_CHARS..indices.len()).rev() {
        let (byte_idx, ch) = indices[pos];
        if ch.is_whitespace() {
            let prefix = working[..byte_idx].trim_end();
            if prefix.chars().count() >= LONG_SPAN_MIN_CHARS {
                return Some(byte_idx);
            }
        }
    }
    let _ = &mut indices;
    None
}

/// Return the longest stable prefix of `text` safe for a live transport update,
/// or `None` when no stable prefix exists yet.
pub fn stream_publishable_prefix(text: &str) -> Option<String> {
    if text.trim().is_empty() {
        return None;
    }
    let working = text.trim_end();
    if working.is_empty() {
        return None;
    }

    let mut candidates: Vec<(usize, CutKind)> = Vec::new();
    for p in paragraph_cuts(working) {
        candidates.push((p, CutKind::Paragraph));
    }
    for p in sentence_cuts(working) {
        candidates.push((p, CutKind::Sentence));
    }
    for p in closed_fence_cuts(working) {
        candidates.push((p, CutKind::ClosedFence));
    }
    for p in list_item_cuts(working) {
        candidates.push((p, CutKind::ListItem));
    }
    if let Some(ls) = long_span_cut(working) {
        candidates.push((ls, CutKind::LongSpan));
    }
    candidates.push((working.len(), CutKind::Full));

    // Longest first, then strongest priority (smaller CutKind ordinal)
    candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));

    let mut seen_positions = HashSet::new();
    for (cut, kind) in candidates {
        if !seen_positions.insert(cut) {
            continue;
        }
        let candidate = working[..cut].trim_end();
        if candidate.is_empty() {
            continue;
        }
        if has_open_fenced_code(candidate) {
            continue;
        }
        if has_unbalanced_inline_markdown(candidate) {
            continue;
        }
        if has_dangling_final_line(candidate, kind) {
            continue;
        }
        return Some(candidate.to_string());
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suppresses_open_fence_and_mid_token_periods() {
        assert_eq!(stream_publishable_prefix("Hello wor"), None);
        assert_eq!(stream_publishable_prefix("Use Python 3.13"), None);
        assert_eq!(
            stream_publishable_prefix("First sentence. Second frag"),
            Some("First sentence.".to_string())
        );
        assert_eq!(
            stream_publishable_prefix("Done.\n```rust\nlet x = 1;"),
            Some("Done.".to_string())
        );
        assert_eq!(
            stream_publishable_prefix("Done.\n```rust\nlet x = 1;\n```"),
            Some("Done.\n```rust\nlet x = 1;\n```".to_string())
        );
    }

    #[test]
    fn suppresses_unbalanced_inline_markdown() {
        assert_eq!(
            stream_publishable_prefix("Done. Look at `foo"),
            Some("Done.".to_string())
        );
        assert_eq!(
            stream_publishable_prefix("Done. See [link](https://example.com"),
            Some("Done.".to_string())
        );
    }

    #[test]
    fn long_span_fallback_cuts_on_whitespace() {
        let long = "word ".repeat(60) + "partialword";
        let prefix = stream_publishable_prefix(&long).unwrap();
        assert!(!prefix.ends_with("partialword"));
        assert!(prefix.len() >= 240);
    }
}
