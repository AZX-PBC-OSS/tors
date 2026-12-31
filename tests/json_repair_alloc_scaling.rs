#![cfg(feature = "json")]
//! Deterministic allocation pins for schema-guided JSON repair.

use tors::json_repair::{RepairConfig, Value, repair};

#[path = "support/counting_alloc.rs"]
mod counting_alloc;

use counting_alloc::{AllocStats, measure_allocations};

fn object(entries: Vec<(&str, Value)>) -> Value {
    Value::Object(
        entries
            .into_iter()
            .map(|(key, value)| (key.to_owned(), value))
            .collect(),
    )
}

fn date_rows_schema() -> Value {
    object(vec![(
        "properties",
        object(vec![(
            "rows",
            object(vec![(
                "items",
                object(vec![
                    ("type", Value::Str("string".into())),
                    ("format", Value::Str("date".into())),
                ]),
            )]),
        )]),
    )])
}

fn date_rows(count: usize) -> String {
    format!(
        "{{\"rows\":[{}]}}",
        std::iter::repeat_n("\"March 15, 2024\"", count)
            .collect::<Vec<_>>()
            .join(",")
    )
}

fn integer_rows_schema(union: bool) -> Value {
    let kind = if union {
        Value::Array(vec![
            Value::Str("integer".into()),
            Value::Str("string".into()),
        ])
    } else {
        Value::Str("integer".into())
    };
    object(vec![(
        "properties",
        object(vec![(
            "rows",
            object(vec![("items", object(vec![("type", kind)]))]),
        )]),
    )])
}

fn integer_rows(count: usize) -> String {
    format!(
        "{{\"rows\":[{}]}}",
        std::iter::repeat_n("1", count)
            .collect::<Vec<_>>()
            .join(",")
    )
}

fn unsupported_union_schema(count: usize) -> Value {
    let union = object(vec![
        (
            "type",
            Value::Array(
                (0..count)
                    .map(|index| Value::Str(format!("unsupported_{index}")))
                    .collect(),
            ),
        ),
        (
            "enum",
            Value::Array((0..count).map(|index| Value::Int(index as i64)).collect()),
        ),
    ]);
    object(vec![("properties", object(vec![("x", union)]))])
}

fn unsupported_union_allocations(count: usize) -> AllocStats {
    let config = RepairConfig {
        skip_json_loads: true,
        schema: Some(unsupported_union_schema(count)),
        ..RepairConfig::default()
    };
    let (result, stats) = measure_allocations(|| repair("{\"x\":1}", &config));
    let error = result.expect_err("an unsupported type union must fail");
    assert_eq!(
        error,
        format!("Unsupported schema type unsupported_{} at $.x.", count - 1)
    );
    stats
}

fn repair_allocations(raw: &str, schema: Option<Value>) -> AllocStats {
    let config = RepairConfig {
        skip_json_loads: true,
        schema,
        ..RepairConfig::default()
    };
    let (result, stats) = measure_allocations(|| repair(raw, &config));
    result.expect("schema-guided repair succeeds");
    stats
}

#[test]
fn repeated_array_items_reuse_their_root_subschema_validator() {
    let small = date_rows(64);
    let large = date_rows(256);
    let schema = date_rows_schema();

    // Warm one-shot validator internals before measuring the call itself.
    repair(&small, &RepairConfig::default()).unwrap();
    repair(
        &small,
        &RepairConfig {
            skip_json_loads: true,
            schema: Some(schema.clone()),
            ..RepairConfig::default()
        },
    )
    .unwrap();

    // Plain repair subtracts parsing and output storage. Repeated transient
    // lookups serialize the item schema again and exceed the remaining bound.
    let small_plain = repair_allocations(&small, None);
    let large_plain = repair_allocations(&large, None);
    let small_schema = repair_allocations(&small, Some(schema.clone()));
    let large_schema = repair_allocations(&large, Some(schema));

    let small_overhead = small_schema.bytes.saturating_sub(small_plain.bytes);
    let large_overhead = large_schema.bytes.saturating_sub(large_plain.bytes);
    assert!(
        large_overhead <= small_overhead + 90 * 1024,
        "192 additional item validations bypassed the shared validator: \
         small schema overhead={small_overhead}, large schema overhead={large_overhead}; \
         plain allocation calls {} -> {}, schema allocation calls {} -> {}",
        small_plain.calls,
        large_plain.calls,
        small_schema.calls,
        large_schema.calls,
    );
}

#[test]
fn unsupported_type_union_members_do_not_clone_schema_branches() {
    // Schema construction happens before measurement. A branch cloned for
    // every unsupported member would clone the growing enum payload per
    // member, turning 4x members into roughly 16x allocated bytes.
    unsupported_union_allocations(64);
    let small = unsupported_union_allocations(64);
    let large = unsupported_union_allocations(256);
    assert!(
        large.bytes <= small.bytes.saturating_mul(6).saturating_add(64 * 1024),
        "unsupported members cloned schema branches: small={small:?}, large={large:?}"
    );
}

#[test]
fn repeated_type_union_items_reuse_their_synthesized_branch() {
    let small = integer_rows(64);
    let large = integer_rows(256);
    let union = integer_rows_schema(true);
    let single = integer_rows_schema(false);

    repair_allocations(&small, Some(union.clone()));
    repair_allocations(&small, Some(single.clone()));
    // The single-type schema isolates synthesized branch construction from
    // the parsing and validation work both shapes share.
    let small_union = repair_allocations(&small, Some(union));
    let large_union = repair_allocations(&large, Some(integer_rows_schema(true)));
    let small_single = repair_allocations(&small, Some(single));
    let large_single = repair_allocations(&large, Some(integer_rows_schema(false)));

    let small_overhead = small_union.bytes.saturating_sub(small_single.bytes);
    let large_overhead = large_union.bytes.saturating_sub(large_single.bytes);
    assert!(
        large_overhead <= small_overhead + 64 * 1024,
        "192 additional union items rebuilt their synthesized branch: \
         small union overhead={small_overhead}, large union overhead={large_overhead}; \
         single-type allocation calls {} -> {}, union allocation calls {} -> {}",
        small_single.calls,
        large_single.calls,
        small_union.calls,
        large_union.calls,
    );
}
