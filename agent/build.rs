// SPDX-License-Identifier: MPL-2.0

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=../proto/meteor/c2/v1/agent.proto");
    tonic_prost_build::configure()
        .build_server(false)
        .build_client(true)
        .compile_protos(
            &["../proto/meteor/c2/v1/agent.proto"],
            &["../proto/meteor/c2/v1"],
        )?;
    Ok(())
}
