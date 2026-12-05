use rustenium::browsers::{ChromeBrowser, ChromeConfig};

#[tokio::main]
async fn main() {
    let r = tokio::spawn(async {
        let _b = ChromeBrowser::new(ChromeConfig {
            enable_bidi: false,
            enable_cdp: true,
            chrome_executable_path: Some("/nonexistent/chrome".into()),
            ..Default::default()
        })
        .await;
    })
    .await;
    println!("join result: {:?}", r.map_err(|e| e.is_panic()));
}
