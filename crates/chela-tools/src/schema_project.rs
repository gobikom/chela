//! Schema annotation projection (chela#578 PR-B).
//!
//! Strips `title` annotations from JSON Schema objects to reduce tool-array
//! token overhead. FastMCP generates verbose `title` fields on every property
//! (e.g. `"memory_id": {"title": "Memory Id", "type": "string"}`); removing
//! them saves ~3-4% of the tool array with zero functional impact.
//!
//! Supported dialect: JSON Schema draft-2020-12 + draft-07.
//! Does NOT descend into `enum`/`const`/`default` literal data or follow `$ref`.
//! Preserves `examples` arrays (C6: regression risk until measured).

use serde_json::Value;

/// Return a clone of `schema` with `title` stripped from every schema object.
pub(crate) fn project_schema(schema: &Value) -> Value {
    let mut projected = schema.clone();
    walk_and_strip(&mut projected);
    projected
}

fn walk_and_strip(value: &mut Value) {
    let obj = match value.as_object_mut() {
        Some(o) => o,
        None => return,
    };

    obj.remove("title");

    if let Some(props) = obj.get_mut("properties") {
        if let Some(props_obj) = props.as_object_mut() {
            for prop_value in props_obj.values_mut() {
                walk_and_strip(prop_value);
            }
        }
    }

    // items: object (single schema) or array (draft-07 tuple validation)
    if let Some(items) = obj.get_mut("items") {
        if items.is_array() {
            if let Some(arr) = items.as_array_mut() {
                for v in arr.iter_mut() {
                    walk_and_strip(v);
                }
            }
        } else {
            walk_and_strip(items);
        }
    }

    for combiner in &["anyOf", "oneOf", "allOf"] {
        if let Some(variants) = obj.get_mut(*combiner) {
            if let Some(arr) = variants.as_array_mut() {
                for v in arr.iter_mut() {
                    walk_and_strip(v);
                }
            }
        }
    }

    for defs_key in &["$defs", "definitions"] {
        if let Some(defs) = obj.get_mut(*defs_key) {
            if let Some(defs_obj) = defs.as_object_mut() {
                for def_value in defs_obj.values_mut() {
                    walk_and_strip(def_value);
                }
            }
        }
    }

    if let Some(ap) = obj.get_mut("additionalProperties") {
        if ap.is_object() {
            walk_and_strip(ap);
        }
    }

    if let Some(pp) = obj.get_mut("patternProperties") {
        if let Some(pp_obj) = pp.as_object_mut() {
            for pp_value in pp_obj.values_mut() {
                walk_and_strip(pp_value);
            }
        }
    }

    if let Some(pi) = obj.get_mut("prefixItems") {
        if let Some(arr) = pi.as_array_mut() {
            for v in arr.iter_mut() {
                walk_and_strip(v);
            }
        }
    }

    if let Some(not_val) = obj.get_mut("not") {
        walk_and_strip(not_val);
    }

    for kw in &[
        "if",
        "then",
        "else",
        "contains",
        "propertyNames",
        "unevaluatedProperties",
        "unevaluatedItems",
        "contentSchema",
        "additionalItems",
    ] {
        if let Some(v) = obj.get_mut(*kw) {
            if v.is_object() {
                walk_and_strip(v);
            }
        }
    }

    for key in ["dependentSchemas", "dependencies"] {
        if let Some(map) = obj.get_mut(key).and_then(Value::as_object_mut) {
            for schema in map.values_mut() {
                if schema.is_object() {
                    walk_and_strip(schema);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn strips_title_at_every_level() {
        let schema = json!({
            "title": "TopLevel",
            "type": "object",
            "properties": {
                "name": {
                    "title": "Name Field",
                    "type": "string"
                },
                "nested": {
                    "title": "Nested Object",
                    "type": "object",
                    "properties": {
                        "deep": {
                            "title": "Deep Field",
                            "type": "integer"
                        }
                    }
                }
            }
        });
        let projected = project_schema(&schema);
        assert!(projected.get("title").is_none());
        let props = projected["properties"].as_object().unwrap();
        assert!(props["name"].get("title").is_none());
        assert!(props["nested"].get("title").is_none());
        assert!(props["nested"]["properties"]["deep"].get("title").is_none());
        assert_eq!(props["name"]["type"], "string");
        assert_eq!(props["nested"]["properties"]["deep"]["type"], "integer");
    }

    #[test]
    fn preserves_property_keys() {
        let schema = json!({
            "type": "object",
            "properties": {
                "title": { "type": "string", "title": "Title Prop" }
            }
        });
        let projected = project_schema(&schema);
        let props = projected["properties"].as_object().unwrap();
        assert!(
            props.contains_key("title"),
            "property KEY named 'title' must survive"
        );
        assert!(
            props["title"].get("title").is_none(),
            "title ANNOTATION on the prop must be stripped"
        );
    }

    #[test]
    fn preserves_nullable_unions() {
        let schema = json!({
            "anyOf": [
                { "type": "string", "title": "Str" },
                { "type": "null" }
            ]
        });
        let projected = project_schema(&schema);
        let variants = projected["anyOf"].as_array().unwrap();
        assert_eq!(variants.len(), 2);
        assert!(variants[0].get("title").is_none());
        assert_eq!(variants[0]["type"], "string");
        assert_eq!(variants[1]["type"], "null");
    }

    #[test]
    fn preserves_required_default_description() {
        let schema = json!({
            "title": "Remove me",
            "description": "Keep me",
            "type": "object",
            "required": ["a"],
            "properties": {
                "a": { "type": "string", "default": "hello", "description": "A field" }
            }
        });
        let projected = project_schema(&schema);
        assert_eq!(projected["description"], "Keep me");
        assert_eq!(projected["required"], json!(["a"]));
        assert_eq!(projected["properties"]["a"]["default"], "hello");
        assert_eq!(projected["properties"]["a"]["description"], "A field");
    }

    #[test]
    fn preserves_examples() {
        let schema = json!({
            "title": "Strip",
            "type": "string",
            "examples": ["foo", "bar"]
        });
        let projected = project_schema(&schema);
        assert!(projected.get("title").is_none());
        assert_eq!(projected["examples"], json!(["foo", "bar"]));
    }

    #[test]
    fn preserves_examples_with_objects() {
        let schema = json!({
            "type": "object",
            "examples": [{"title": "keep this title in example data"}]
        });
        let projected = project_schema(&schema);
        assert_eq!(
            projected["examples"][0]["title"],
            "keep this title in example data"
        );
    }

    #[test]
    fn recurses_into_items_anyof_defs() {
        let schema = json!({
            "type": "array",
            "items": {
                "title": "Item",
                "type": "object",
                "properties": {
                    "id": { "title": "Id", "type": "integer" }
                }
            },
            "$defs": {
                "Addr": {
                    "title": "Address",
                    "type": "object",
                    "properties": {
                        "city": { "title": "City", "type": "string" }
                    }
                }
            }
        });
        let projected = project_schema(&schema);
        assert!(projected["items"].get("title").is_none());
        assert!(projected["items"]["properties"]["id"]
            .get("title")
            .is_none());
        assert!(projected["$defs"]["Addr"].get("title").is_none());
        assert!(projected["$defs"]["Addr"]["properties"]["city"]
            .get("title")
            .is_none());
    }

    #[test]
    fn handles_schema_valued_dependencies() {
        let schema = json!({
            "dependencies": {
                "bar": { "title": "BarDep", "required": ["baz"] },
                "qux": ["quux"]
            }
        });
        let projected = project_schema(&schema);
        assert!(projected["dependencies"]["bar"].get("title").is_none());
        assert_eq!(projected["dependencies"]["bar"]["required"], json!(["baz"]));
        assert_eq!(projected["dependencies"]["qux"], json!(["quux"]));
    }

    #[test]
    fn idempotent() {
        let schema = json!({
            "title": "Top",
            "type": "object",
            "properties": {
                "x": { "title": "X", "type": "number" }
            }
        });
        let once = project_schema(&schema);
        let twice = project_schema(&once);
        assert_eq!(once, twice);
    }

    #[test]
    fn original_unchanged() {
        let schema = json!({
            "title": "Original",
            "type": "object",
            "properties": {
                "a": { "title": "A", "type": "string" }
            }
        });
        let clone = schema.clone();
        let _projected = project_schema(&schema);
        assert_eq!(schema, clone, "project_schema must not mutate the input");
    }

    #[test]
    fn boolean_schema_passthrough() {
        assert_eq!(project_schema(&json!(true)), json!(true));
        assert_eq!(project_schema(&json!(false)), json!(false));
    }

    #[test]
    fn fixture_oracle_mcp_schema() {
        // Real FastMCP schema snippet from oracle-v3 (arra_search tool).
        // Provenance: oracle-v3 v3.3.1, tools/list response captured 2026-09-26.
        let fixture = json!({
            "title": "arra_searchArguments",
            "type": "object",
            "properties": {
                "query": {
                    "title": "Query",
                    "type": "string",
                    "description": "Search query string"
                },
                "category": {
                    "title": "Category",
                    "anyOf": [
                        { "type": "string" },
                        { "type": "null" }
                    ],
                    "default": null,
                    "description": "Filter by category"
                },
                "project": {
                    "title": "Project",
                    "anyOf": [
                        { "type": "string" },
                        { "type": "null" }
                    ],
                    "default": null
                },
                "limit": {
                    "title": "Limit",
                    "type": "integer",
                    "default": 10
                }
            },
            "required": ["query"]
        });
        let original_bytes = serde_json::to_string(&fixture).unwrap().len();
        let projected = project_schema(&fixture);
        let projected_bytes = serde_json::to_string(&projected).unwrap().len();

        assert!(projected.get("title").is_none());
        for (_, prop) in projected["properties"].as_object().unwrap() {
            assert!(prop.get("title").is_none());
        }

        assert_eq!(projected["required"], json!(["query"]));
        assert_eq!(
            projected["properties"]["query"]["description"],
            "Search query string"
        );
        assert_eq!(projected["properties"]["limit"]["default"], 10);
        let cat_any = projected["properties"]["category"]["anyOf"]
            .as_array()
            .unwrap();
        assert_eq!(cat_any.len(), 2);

        let saved = original_bytes - projected_bytes;
        eprintln!(
            "[fixture] oracle arra_search: {} → {} bytes ({} saved, {:.1}%)",
            original_bytes,
            projected_bytes,
            saved,
            saved as f64 / original_bytes as f64 * 100.0
        );
        assert!(saved > 0, "projection must save bytes on a titled schema");
    }
}
