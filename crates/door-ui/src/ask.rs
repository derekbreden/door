//! `/ask` and `POST /api/query`: read-only SQL with a row cap and a time limit.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::time::{Duration, Instant};

use rusqlite::Connection;
use rusqlite::types::ValueRef;
use serde::Serialize;
use serde_json::Value;

use crate::db::{self, DbError, s};
use crate::fmt::{esc, int, url};
use crate::html::{card, empty};

/// At most this many rows come back from one question.
pub const ROW_CAP: usize = 1_000;
/// A question that runs longer is stopped.
pub const TIME_LIMIT: Duration = Duration::from_secs(5);
const MAX_SQL: usize = 20_000;

pub const SCHEMA: &str = include_str!("../../door-analysis/schema.sql");

#[derive(Debug, Serialize)]
pub struct QueryResult {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<Value>>,
    /// True when more rows existed than the cap.
    pub truncated: bool,
    pub elapsed_ms: u64,
}

/// Skips whitespace and SQL comments at the start.
fn skip_trivia(mut s: &str) -> &str {
    loop {
        let t = s.trim_start();
        if let Some(rest) = t.strip_prefix("--") {
            s = rest.split_once('\n').map(|x| x.1).unwrap_or("");
        } else if let Some(rest) = t.strip_prefix("/*") {
            s = rest.split_once("*/").map(|x| x.1).unwrap_or("");
        } else {
            return t;
        }
    }
}

/// Words outside string literals and comments, uppercased.
fn words(sql: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut chars = sql.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\'' | '"' | '`' | '[' => {
                let close = if c == '[' { ']' } else { c };
                for d in chars.by_ref() {
                    if d == close {
                        break;
                    }
                }
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur).to_ascii_uppercase());
                }
            }
            '-' if chars.peek() == Some(&'-') => {
                for d in chars.by_ref() {
                    if d == '\n' {
                        break;
                    }
                }
            }
            '/' if chars.peek() == Some(&'*') => {
                chars.next();
                let mut prev = ' ';
                for d in chars.by_ref() {
                    if prev == '*' && d == '/' {
                        break;
                    }
                    prev = d;
                }
            }
            c if c.is_alphanumeric() || c == '_' => cur.push(c),
            _ => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur).to_ascii_uppercase());
                }
            }
        }
    }
    if !cur.is_empty() {
        out.push(cur.to_ascii_uppercase());
    }
    out
}

/// Checks a question before it reaches SQLite: one SELECT, WITH or EXPLAIN, no ATTACH,
/// DETACH or PRAGMA anywhere. The read-only connection and `Statement::readonly` back this up.
pub fn check(sql: &str) -> Result<&str, String> {
    let body = skip_trivia(sql).trim_end();
    let body = body.trim_end_matches(|c: char| c == ';' || c.is_whitespace());
    if body.is_empty() {
        return Err("Write a question first.".into());
    }
    if body.len() > MAX_SQL {
        return Err(format!(
            "That question is longer than {} characters.",
            int(MAX_SQL as i64)
        ));
    }
    let w = words(body);
    match w.first().map(String::as_str) {
        Some("SELECT" | "WITH" | "EXPLAIN" | "VALUES") => {}
        _ => {
            return Err(
                "Only questions that read are allowed: start with SELECT, WITH or EXPLAIN.".into(),
            );
        }
    }
    for word in &w {
        if matches!(
            word.as_str(),
            "ATTACH" | "DETACH" | "PRAGMA" | "VACUUM" | "LOAD_EXTENSION"
        ) || word.starts_with("PRAGMA_")
        {
            return Err(format!("{word} is not allowed here."));
        }
    }
    Ok(body)
}

fn cell(v: ValueRef<'_>) -> Value {
    match v {
        ValueRef::Null => Value::Null,
        ValueRef::Integer(i) => Value::from(i),
        ValueRef::Real(r) => serde_json::Number::from_f64(r)
            .map(Value::Number)
            .unwrap_or(Value::Null),
        ValueRef::Text(t) => Value::String(String::from_utf8_lossy(t).into_owned()),
        ValueRef::Blob(b) => {
            let mut s = String::from("x'");
            for byte in b.iter().take(512) {
                let _ = write!(s, "{byte:02x}");
            }
            s.push('\'');
            if b.len() > 512 {
                s.push('…');
            }
            Value::String(s)
        }
    }
}

/// Runs a checked question on an open read-only connection.
pub fn execute(conn: &Connection, sql: &str) -> Result<QueryResult, DbError> {
    let body = check(sql).map_err(DbError::Rejected)?;
    let started = Instant::now();
    let mut stmt = conn.prepare(body).map_err(|e| match e {
        rusqlite::Error::MultipleStatement => {
            DbError::Rejected("Only one statement at a time.".into())
        }
        other => DbError::Sqlite(other),
    })?;
    if !stmt.readonly() {
        return Err(DbError::Rejected(
            "Only questions that read are allowed.".into(),
        ));
    }
    let columns: Vec<String> = stmt.column_names().map(|c| c.to_string()).collect();
    let width = columns.len();
    let mut rows = Vec::new();
    let mut truncated = false;
    let mut q = stmt.query([])?;
    while let Some(r) = q.next()? {
        if rows.len() >= ROW_CAP {
            truncated = true;
            break;
        }
        let mut row = Vec::with_capacity(width);
        for i in 0..width {
            row.push(r.get_ref(i).map(cell).unwrap_or(Value::Null));
        }
        rows.push(row);
    }
    Ok(QueryResult {
        columns,
        rows,
        truncated,
        elapsed_ms: started.elapsed().as_millis() as u64,
    })
}

/// Column notes from schema.sql: `table.column` to its comment.
fn notes() -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let mut table = String::new();
    for line in SCHEMA.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("CREATE TABLE IF NOT EXISTS ") {
            table = rest.split_whitespace().next().unwrap_or("").to_string();
            continue;
        }
        if let Some((def, comment)) = t.split_once("--")
            && let Some(col) = def.split_whitespace().next()
            && !col.is_empty()
            && !table.is_empty()
        {
            out.insert(format!("{table}.{col}"), comment.trim().to_string());
        }
    }
    out
}

/// A table name and its (column, type) pairs.
pub type Layout = Vec<(String, Vec<(String, String)>)>;

/// Tables and columns as they are in the database.
pub fn layout(conn: &Connection) -> Result<Layout, DbError> {
    let tables = db::rows(
        conn,
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY \
         CASE name WHEN 'requests' THEN 0 WHEN 'visits' THEN 1 WHEN 'connections' THEN 2 ELSE 3 END, name",
        [],
        |r| Ok(s(r, 0).unwrap_or_default()),
    )?;
    let mut out = Vec::new();
    for t in tables {
        let cols = db::rows(
            conn,
            "SELECT name, type FROM pragma_table_info(?1)",
            [&t],
            |r| Ok((s(r, 0).unwrap_or_default(), s(r, 1).unwrap_or_default())),
        )?;
        out.push((t, cols));
    }
    Ok(out)
}

pub const EXAMPLES: [(&str, &str); 12] = [
    (
        "Pages people read today",
        "SELECT site, path, COUNT(*) AS reads\nFROM requests\nWHERE agent_class = 'human' AND kind = 'page'\n  AND ts > (unixepoch() - 86400) * 1000000\nGROUP BY site, path\nORDER BY reads DESC\nLIMIT 20",
    ),
    (
        "What AI assistants read for people",
        "SELECT agent_name, site, path, COUNT(*) AS times,\n  datetime(MAX(ts) / 1000000, 'unixepoch') AS last_utc\nFROM requests\nWHERE agent_class = 'ai_user'\nGROUP BY 1, 2, 3\nORDER BY times DESC\nLIMIT 50",
    ),
    (
        "Visits that came from a campaign",
        "SELECT datetime(started_ts / 1000000, 'unixepoch') AS started_utc,\n  site, utm_source, utm_campaign, pages, city, country\nFROM visits\nWHERE utm_source IS NOT NULL\nORDER BY started_ts DESC\nLIMIT 50",
    ),
    (
        "Systems that don't match their first packet",
        "SELECT os AS claims, os_guess AS packet_says, browser, COUNT(*) AS n\nFROM requests\nWHERE os IS NOT NULL AND os_guess IS NOT NULL\nGROUP BY 1, 2, 3\nORDER BY n DESC",
    ),
    (
        "Every header of the latest page view",
        "SELECT h.value ->> 0 AS header, h.value ->> 1 AS value\nFROM (SELECT raw FROM requests WHERE kind = 'page' ORDER BY ts DESC LIMIT 1) r,\n  json_each(r.raw, '$.req.headers') h",
    ),
    (
        "Networks sending probes",
        "SELECT as_org, country, COUNT(*) AS tries, COUNT(DISTINCT net) AS address_blocks\nFROM requests\nWHERE agent_class = 'probe'\nGROUP BY 1, 2\nORDER BY tries DESC\nLIMIT 25",
    ),
    (
        "Crawler names used from addresses their operators don't list",
        "SELECT agent_name, crawler_operator, COUNT(*) AS fetches,\n  COUNT(DISTINCT net) AS address_blocks, MAX(as_org) AS network\nFROM requests\nWHERE crawler_verdict = 'impostor'\nGROUP BY 1, 2\nORDER BY fetches DESC",
    ),
    (
        "People per day",
        "-- visitor changes every day, so this counts each day on its own\n-- a person is a browser in which a hand was seen; 'browser' is one where none was\nSELECT day,\n  COUNT(DISTINCT CASE WHEN agent_class = 'human' THEN visitor END) AS people,\n  COUNT(DISTINCT CASE WHEN agent_class = 'browser' THEN visitor END) AS browsers_no_hand\nFROM requests\nGROUP BY day\nORDER BY day DESC\nLIMIT 60",
    ),
    (
        "Recordings in which a hand was seen",
        "SELECT datetime(first_ts / 1000000, 'unixepoch') AS utc, site, path, note,\n  open_ms / 1000 AS seconds_open, depth AS percent_of_page_seen\nFROM hands\nWHERE verdict = 'hand'\nORDER BY first_ts DESC\nLIMIT 50",
    ),
    (
        "What pretends to be a browser",
        "SELECT why, COUNT(*) AS visits, SUM(requests) AS fetches\nFROM visits\nWHERE agent_class = 'pretender'\nGROUP BY why\nORDER BY visits DESC\nLIMIT 30",
    ),
    (
        "The latest recording, as the page sent it",
        "SELECT seq AS piece, json_extract(raw, '$.hand') AS sent\nFROM hand_pieces\nWHERE view = (SELECT view FROM hands ORDER BY first_ts DESC LIMIT 1)\nORDER BY seq",
    ),
    (
        "How long connections stay open, by kind of visitor",
        "SELECT r.agent_class, COUNT(*) AS connections,\n  ROUND(AVG(c.duration_us) / 1e6, 1) AS average_seconds,\n  ROUND(MAX(c.duration_us) / 1e6, 1) AS longest_seconds\nFROM closes c\nJOIN requests r ON r.conn_id = c.conn_id AND r.conn_seq = 1\nGROUP BY 1\nORDER BY 2 DESC",
    ),
];

fn render_result(r: &QueryResult) -> String {
    if r.columns.is_empty() {
        return empty("The question ran but returns no columns.");
    }
    let mut h = format!(
        "<p class=\"small muted\">{} {}{} in {} ms</p>",
        int(r.rows.len() as i64),
        if r.rows.len() == 1 { "row" } else { "rows" },
        if r.truncated {
            format!(
                " — stopped at {}; add a LIMIT or narrow the question",
                int(ROW_CAP as i64)
            )
        } else {
            String::new()
        },
        int(r.elapsed_ms as i64)
    );
    if r.rows.is_empty() {
        h.push_str(&empty("No rows match."));
        return h;
    }
    h.push_str("<div class=\"scroll\"><table class=\"t\"><tr>");
    for (i, c) in r.columns.iter().enumerate() {
        let numeric = r
            .rows
            .iter()
            .all(|row| matches!(row.get(i), Some(Value::Number(_) | Value::Null)));
        let _ = write!(
            h,
            "<th{}>{}</th>",
            if numeric { " class=\"n\"" } else { "" },
            esc(c)
        );
    }
    h.push_str("</tr>");
    for row in &r.rows {
        h.push_str("<tr>");
        for (i, v) in row.iter().enumerate() {
            let col = r.columns.get(i).map(String::as_str).unwrap_or("");
            match v {
                Value::Null => h.push_str("<td class=\"faint\">–</td>"),
                Value::Number(n) => {
                    let text = n
                        .as_i64()
                        .map(|i| i.to_string())
                        .unwrap_or_else(|| n.to_string());
                    let _ = write!(h, "<td class=\"n\">{}</td>", esc(&text));
                }
                Value::String(s) => {
                    let shown = crate::fmt::clip(s, 240);
                    let title = if shown.len() < s.len() {
                        format!(" title=\"{}\"", esc(&crate::fmt::clip(s, 4000)))
                    } else {
                        String::new()
                    };
                    let inner = match col {
                        "id" if s.len() >= 32 && s.len() <= 40 => {
                            format!(
                                "<a class=\"mono\" href=\"/records/{}\">{}</a>",
                                url(s),
                                esc(&shown)
                            )
                        }
                        "visit_id" => format!(
                            "<a class=\"mono\" href=\"/visits/{}\">{}</a>",
                            url(s),
                            esc(&shown)
                        ),
                        _ => esc(&shown),
                    };
                    let _ = write!(h, "<td{title}>{inner}</td>");
                }
                other => {
                    let _ = write!(h, "<td>{}</td>", esc(&other.to_string()));
                }
            }
        }
        h.push_str("</tr>");
    }
    h.push_str("</table></div>");
    h
}

/// The answer to a question, or why there is none, as HTML.
pub fn render_answer(answer: Result<QueryResult, DbError>) -> String {
    match answer {
        Ok(r) => render_result(&r),
        Err(DbError::Rejected(m)) => format!("<div class=\"err\">{}</div>", esc(&m)),
        Err(DbError::TimedOut(_)) => format!(
            "<div class=\"err\">That took longer than {} seconds, so it was stopped. Try narrowing it by time (<span class=\"mono\">ts &gt; …</span>) or adding a LIMIT.</div>",
            TIME_LIMIT.as_secs()
        ),
        Err(DbError::Sqlite(e)) => format!(
            "<div class=\"err\">SQLite says: {}</div>",
            esc(&e.to_string())
        ),
        Err(other) => format!("<div class=\"err\">{}</div>", esc(&other.to_string())),
    }
}

/// The ask page. `answer` is the result of running `sql`, done separately under the
/// question time limit.
pub fn page(
    conn: &Connection,
    sql: Option<&str>,
    answer: Option<Result<QueryResult, DbError>>,
) -> Result<(String, String), DbError> {
    let mut h = String::from(
        "<div class=\"head\"><div><h1>Ask</h1><p>Ask the database anything in SQL. It only reads; \
         answers stop at 1,000 rows and 5 seconds. Times are unix microseconds — \
         <span class=\"mono\">datetime(ts / 1000000, 'unixepoch')</span> makes them readable. \
         No full address is stored: <span class=\"mono\">net</span> is the address block, and \
         <span class=\"mono\">visitor</span> only ties together one day's requests.</p></div></div>",
    );
    let text = sql.unwrap_or("");
    let _ = write!(
        h,
        "<section class=\"card\"><form method=\"post\" action=\"/ask\"><textarea name=\"sql\" spellcheck=\"false\" \
         autocapitalize=\"off\" autocomplete=\"off\" placeholder=\"SELECT ...\">{}</textarea>\
         <p><button type=\"submit\">Ask</button> <span class=\"small faint\">⌘↩ also asks</span></p></form>",
        esc(text)
    );
    if let Some(answer) = answer {
        h.push_str(&render_answer(answer));
    }
    h.push_str("</section><div class=\"cols\">");

    let mut ex = String::from("<ul class=\"bl\">");
    for (label, q) in EXAMPLES {
        let _ = write!(
            ex,
            "<li><div class=\"r\"><a class=\"k\" href=\"/ask?sql={}\">{}</a></div></li>",
            url(q),
            esc(label)
        );
    }
    ex.push_str("</ul>");
    h.push_str(&card("Examples", "Tap one to run it.", &ex));

    let notes = notes();
    let mut lay = String::new();
    for (t, cols) in layout(conn)? {
        let _ = write!(
            lay,
            "<details class=\"fold\"><summary><span class=\"mono\">{}</span><span class=\"muted small\">{} columns</span></summary><ul class=\"bl\">",
            esc(&t),
            cols.len()
        );
        for (c, ty) in cols {
            let note = notes
                .get(&format!("{t}.{c}"))
                .map(|n| format!("<div class=\"x\">{}</div>", esc(n)))
                .unwrap_or_default();
            let _ = write!(
                lay,
                "<li><div class=\"r\"><span class=\"k mono\">{}</span><span class=\"faint small\">{}</span></div>{note}</li>",
                esc(&c),
                esc(&ty.to_ascii_lowercase())
            );
        }
        lay.push_str("</ul></details>");
    }
    if lay.is_empty() {
        lay = empty("The database has no tables yet.");
    }
    h.push_str(&card(
        "Tables",
        "As they are in the database right now.",
        &lay,
    ));
    h.push_str("</div>");
    Ok(("Ask".into(), h))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conn() -> Connection {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch(
            "CREATE TABLE t (a INTEGER, b TEXT); INSERT INTO t VALUES (1, 'x'), (2, NULL);",
        )
        .unwrap();
        c
    }

    #[test]
    fn guard_allows_reading() {
        assert!(check("SELECT 1").is_ok());
        assert!(check("  -- note\n/* x */ select * from t;  ").is_ok());
        assert!(check("WITH x AS (SELECT 1) SELECT * FROM x").is_ok());
        assert!(check("EXPLAIN QUERY PLAN SELECT * FROM t").is_ok());
        assert!(check("SELECT 'attach pragma' AS words").is_ok());
    }

    #[test]
    fn guard_rejects_writes_and_tricks() {
        for bad in [
            "",
            "   ;",
            "DELETE FROM t",
            "INSERT INTO t VALUES (3, 'y')",
            "UPDATE t SET a = 1",
            "DROP TABLE t",
            "CREATE TABLE u (x)",
            "ATTACH DATABASE '/tmp/x.db' AS x",
            "PRAGMA writable_schema = 1",
            "SELECT * FROM pragma_table_info('t')",
            "WITH x AS (SELECT 1) SELECT 1; ATTACH 'x' AS y",
            "VACUUM INTO '/tmp/copy.db'",
            "SELECT load_extension('x')",
        ] {
            assert!(check(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn rejects_more_than_one_statement() {
        let c = conn();
        let e = execute(&c, "SELECT 1; SELECT 2").unwrap_err();
        assert!(matches!(e, DbError::Rejected(_)), "{e}");
        let e = execute(&c, "SELECT 1; DELETE FROM t").unwrap_err();
        assert!(matches!(e, DbError::Rejected(_)), "{e}");
        // A trailing semicolon alone is fine.
        assert_eq!(execute(&c, "SELECT a FROM t;").unwrap().rows.len(), 2);
    }

    #[test]
    fn writes_hidden_in_a_with_are_refused() {
        let c = conn();
        let e = execute(&c, "WITH x AS (SELECT 1) DELETE FROM t").unwrap_err();
        assert!(matches!(e, DbError::Rejected(_)), "{e}");
        let n: i64 = c
            .query_row("SELECT COUNT(*) FROM t", [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 2);
    }

    #[test]
    fn caps_rows() {
        let c = conn();
        let r = execute(
            &c,
            "WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM n LIMIT 5000) SELECT x FROM n",
        )
        .unwrap();
        assert_eq!(r.rows.len(), ROW_CAP);
        assert!(r.truncated);
        assert_eq!(r.columns, vec!["x".to_string()]);
    }

    #[test]
    fn results_are_typed() {
        let c = conn();
        let r = execute(&c, "SELECT a, b, 1.5 AS f, x'0102' AS bl FROM t ORDER BY a").unwrap();
        assert_eq!(
            r.rows[0],
            vec![
                Value::from(1),
                Value::from("x"),
                Value::from(1.5),
                Value::from("x'0102'")
            ]
        );
        assert_eq!(r.rows[1][1], Value::Null);
        assert!(!r.truncated);
    }

    #[test]
    fn time_limit_stops_runaway_queries() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.sqlite3");
        Connection::open(&path)
            .unwrap()
            .execute_batch("CREATE TABLE t (a)")
            .unwrap();
        let started = Instant::now();
        let e = db::with_deadline(&path, Duration::from_millis(300), |c| {
            execute(c, "WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM n) SELECT COUNT(*) FROM n")
        })
        .unwrap_err();
        assert!(matches!(e, DbError::TimedOut(_)), "{e}");
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn connection_is_read_only_even_without_the_guard() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.sqlite3");
        Connection::open(&path)
            .unwrap()
            .execute_batch("CREATE TABLE t (a)")
            .unwrap();
        let r = db::with_deadline(&path, Duration::from_secs(2), |c| {
            c.execute_batch("INSERT INTO t VALUES (1)")
                .map_err(DbError::from)
        });
        assert!(r.is_err());
    }

    #[test]
    fn schema_notes_are_found() {
        let n = notes();
        assert!(
            n.get("requests.agent_class")
                .is_some_and(|v| v.contains("ai_user"))
        );
    }
}
