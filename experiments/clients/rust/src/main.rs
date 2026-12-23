//! Runs tough, unchanged, on every case. Started by ../../tuf_clients.py.
//! arguments: base URL, folder with the cases
use futures::StreamExt;
use std::{error::Error, fs, path::Path};
use tough::{RepositoryLoader, TargetName};
use url::Url;

async fn update(url: &str, root: &Path) -> Result<Vec<u8>, Box<dyn Error>> {
    let trusted = fs::read(root).expect("root file");
    let url = Url::parse(url)?;
    let repository = RepositoryLoader::new(&trusted, url.clone(), url).load().await?;
    let mut stream = repository.read_target(&TargetName::new("app")?).await?.ok_or("app is not listed")?;
    let mut data = Vec::new();
    while let Some(part) = stream.next().await {
        data.extend_from_slice(&part?);
    }
    Ok(data)
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    println!("tough {}", include_str!("../Cargo.toml").split("\"=").nth(1).unwrap().split('"').next().unwrap());
    let mut cases: Vec<_> = fs::read_dir(&args[2]).expect("cases").map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
    cases.sort();
    for case in cases {
        let root = Path::new(&args[2]).join(&case).join("1.root.json");
        let result = match update(&format!("{}/{case}/", args[1]), &root).await {
            Ok(data) if data == b"the real app" => "installed".to_string(),
            Ok(_) => "WRONG FILE".to_string(),
            Err(e) => format!("refused ({e})"),
        };
        println!("{case}\t{}", result.split_whitespace().collect::<Vec<_>>().join(" "));
    }
}
