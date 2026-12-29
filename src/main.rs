#[tokio::main]
async fn main() -> warp_lite::error::Result<()> {
    warp_lite::run_cli_main().await
}
