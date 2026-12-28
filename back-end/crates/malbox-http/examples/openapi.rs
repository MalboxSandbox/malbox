//! Prints the OpenAPI document of the HTTP API with the docs site's page
//! metadata, as committed in `docs/openapi.json`. From `back-end/`:
//!
//! ```sh
//! cargo run -q -p malbox-http --example openapi > ../docs/openapi.json
//! ```

use std::io::Write;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut json = malbox_http::http::docs_openapi().to_pretty_json()?;
    json.push('\n');
    std::io::stdout().lock().write_all(json.as_bytes())?;
    Ok(())
}
