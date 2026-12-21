use std::path::Path;

use anyhow::{Context, ensure};

fn read_fixture(path: &str) -> anyhow::Result<Vec<u8>> {
    let base = std::env::var("CARGO_MANIFEST_DIR")?;
    let p = Path::new(&base).join(path);
    std::fs::read(&p).context(format!("reading fixture file {}", p.display()))
}

pub fn run_checks_helper(
    unity_version: &str,
    os: &str,
    lib_name: &str,
) -> Result<(), anyhow::Error> {
    let global_p = format!(
        "tests/binaries/{}/{}/global-metadata.dat",
        unity_version, os
    );
    let lib_p = format!("tests/binaries/{}/{}/{}", unity_version, os, lib_name);

    run_checks(&global_p, &lib_p).context(format!("Unity {unity_version} {os}"))
}

pub fn run_checks(global_p: &str, lib_p: &str) -> Result<(), anyhow::Error> {
    let global = read_fixture(global_p).context("read global metadata fixture")?;
    let lib = read_fixture(lib_p).context("read library fixture")?;

    let md = brocolib::Metadata::parse(&global, &lib).context("metadata")?;

    ensure!(
        !md.global_metadata.type_definitions.as_vec().is_empty(),
        "no type definitions found"
    );
    ensure!(
        !md.global_metadata.images.as_vec().is_empty(),
        "no images found"
    );
    ensure!(
        !md.runtime_metadata.metadata_registration.types.is_empty(),
        "no runtime types found"
    );
    ensure!(
        !md.runtime_metadata
            .code_registration
            .code_gen_modules
            .is_empty(),
        "no codegen modules found"
    );

    for parent in md.global_metadata.type_definitions.as_vec() {
        for child_index in parent.nested_types(&md) {
            let child = md
                .global_metadata
                .type_definitions
                .as_vec()
                .get(child_index.index() as usize)
                .context("nested type index is out of bounds")?;
            ensure!(
                child.declaring_type_index == parent.byval_type_index,
                "nested type {} has the wrong declaring type (expected {})",
                child.name(&md),
                parent.name(&md),
            );
        }
    }

    let global = &md.global_metadata;
    let type_count = md.runtime_metadata.metadata_registration.types.len();
    for (table, indices) in [
        ("interfaces", global.interfaces.as_vec()),
        (
            "generic_parameter_constraints",
            global.generic_parameter_constraints.as_vec(),
        ),
        (
            "unresolved_indirect_call_parameter_types",
            global.unresolved_indirect_call_parameter_types.as_vec(),
        ),
    ] {
        ensure!(
            indices.iter().all(|ty| (ty.index() as usize) < type_count),
            "{table} has a type index that is out of bounds"
        );
    }

    let mut found_gameobject = false;
    let mut found_color = false;
    for td in md.global_metadata.type_definitions.as_vec().iter() {
        let full = td.full_name(&md, false);
        if full == "UnityEngine.GameObject" {
            found_gameobject = true;
        }
        if full == "UnityEngine.Color" {
            found_color = true;
        }
        if found_gameobject && found_color {
            break;
        }
    }

    ensure!(
        found_gameobject,
        "UnityEngine.GameObject not found in global metadata"
    );
    ensure!(
        found_color,
        "UnityEngine.Color not found in global metadata"
    );
    Ok(())
}
