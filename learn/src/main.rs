//! veil-learn listens on 127.0.0.1:8787 and forwards to the Anthropic API.
//!
//! ```sh
//! cargo run -p veil-learn
//! ANTHROPIC_BASE_URL=http://127.0.0.1:8787 wayne "explain this repo"
//! ```
//!
//! VEIL_LISTEN and VEIL_UPSTREAM change the two addresses.

use tokio::net::TcpListener;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Localhost only by default: requests carry the agent's API key.
    let listen = std::env::var("VEIL_LISTEN").unwrap_or_else(|_| "127.0.0.1:8787".into());
    let upstream =
        std::env::var("VEIL_UPSTREAM").unwrap_or_else(|_| "https://api.anthropic.com".into());
    let proxy = veil_learn::Proxy::new(&upstream)?;
    let listener = TcpListener::bind(&listen).await?;
    eprintln!("veil: listening on {listen}, forwarding to {upstream}");
    veil_learn::serve(listener, proxy).await?;
    Ok(())
}
