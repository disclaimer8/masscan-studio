use studio_table::{Change, Row, Table};

fn named(id: u64, port: u16, hostname: &str) -> Row {
    let mut row = Row::observation(id, "198.18.0.2".parse().unwrap(), port, true, true);
    row.cells[1] = hostname.into();
    row.refresh_search();
    row
}

fn ids(t: &Table) -> Vec<u64> {
    t.view.iter().map(|&i| t.rows[i].id).collect()
}

#[test]
fn mixed_batch_uses_final_values_for_filter_membership_and_keeps_hidden_selection() {
    let mut t = Table::new(0);
    t.append_rows(vec![
        named(0, 80, "other"),
        named(1, 443, "match.example"),
        named(2, 22, "other"),
    ]);
    t.select(1, false);
    t.filter("MATCH.EXAMPLE");
    t.apply(vec![
        Change::Update(named(1, 443, "other")),
        Change::Update(named(2, 22, "match.example")),
        Change::Append(named(3, 53, "match.example")),
        Change::Update(named(3, 53, "other")),
        Change::Update(named(0, 80, "match.example")),
    ]);
    assert_eq!(ids(&t), [0, 2]);
    assert_eq!(t.rows.len(), 4);
    assert_eq!(t.selected_ips(), "");
    assert_eq!(t.selected.iter().copied().collect::<Vec<_>>(), [1]);
    t.filter("");
    assert_eq!(ids(&t), [0, 1, 2, 3]);
    assert_eq!(t.selected_ips(), "198.18.0.2");
}

#[test]
fn sorted_batches_preserve_numeric_order_and_descending_id_ties() {
    let mut t = Table::new(0);
    t.append_rows(vec![
        named(0, 80, "a"),
        named(1, 443, "a"),
        named(2, 80, "a"),
        named(3, 22, "a"),
    ]);
    t.sort(2, true);
    assert_eq!(ids(&t), [1, 2, 0, 3]);
    t.apply(vec![
        Change::Append(named(4, 80, "a")),
        Change::Update(named(1, 1, "a")),
        Change::Update(named(0, 53, "a")),
    ]);
    assert_eq!(ids(&t), [4, 2, 0, 3, 1]);
    t.apply(vec![
        Change::Update(named(2, 443, "a")),
        Change::Update(named(2, 80, "a")),
    ]);
    assert_eq!(ids(&t), [4, 2, 0, 3, 1]);
    t.apply(Vec::new());
    assert_eq!(ids(&t), [4, 2, 0, 3, 1]);
}

#[test]
fn batches_match_full_rebuild_across_every_column_and_filter() {
    for column in 0..7 {
        for descending in [false, true] {
            for query in ["", "host-000", "updated", "https", "absent"] {
                let mut t = Table::new(128);
                t.filter(query);
                t.sort(column, descending);
                for batch in 0..12 {
                    let next = t.rows.len() as u64;
                    t.apply(vec![
                        Change::Append(Row::synthetic(next)),
                        Change::Update(Row::updated((batch * 11) % 128, batch)),
                        Change::Update(Row::updated((batch * 17) % 128, batch + 1)),
                        Change::Update(Row::synthetic((batch * 11) % 128)),
                    ]);
                    let incremental = ids(&t);
                    // The pre-existing full filter/sort path is the reference.
                    t.filter(query);
                    assert_eq!(
                        ids(&t),
                        incremental,
                        "column={column} descending={descending} query={query} batch={batch}"
                    );
                }
                // append_rows also accepts stable IDs that are not positions.
                t.append_rows(vec![Row::updated(1000, 2), Row::synthetic(999)]);
                let incremental = ids(&t);
                t.filter(query);
                assert_eq!(ids(&t), incremental);
            }
        }
    }
}
