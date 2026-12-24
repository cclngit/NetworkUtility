use std::time::Duration;

use anyhow::{Context, Result};
use reqwest::{
    Client, Method,
    header::{HeaderName, HeaderValue},
    redirect::Policy,
};

const MAX_BODY: usize = 1024 * 1024;

#[derive(Clone, Debug, Default)]
pub struct HttpRequest {
    pub method: String,
    pub url: String,
    /// Lignes `Nom: valeur`.
    pub headers: Vec<String>,
    pub body: Option<String>,
    /// Accepte les certificats auto-signés, courants sur les équipements réseau.
    pub insecure: bool,
}

impl HttpRequest {
    /// Vrai pour toute méthode susceptible de modifier l'équipement.
    pub fn is_write(&self) -> bool {
        !["GET", "HEAD", "OPTIONS"].contains(&self.method.to_ascii_uppercase().as_str())
    }
}

#[derive(Clone, Debug)]
pub struct HttpResponse {
    pub status: String,
    pub success: bool,
    pub location: Option<String>,
    pub body: String,
    pub truncated: bool,
}

pub async fn send(request: &HttpRequest) -> Result<HttpResponse> {
    let method: Method = request
        .method
        .to_ascii_uppercase()
        .parse()
        .context("méthode HTTP invalide")?;
    // Ni redirection ni proxy : la requête et ses jetons ne partent que vers l'équipement visé.
    let client = Client::builder()
        .timeout(Duration::from_secs(15))
        .redirect(Policy::none())
        .no_proxy()
        .danger_accept_invalid_certs(request.insecure)
        .build()?;
    let mut builder = client.request(method, &request.url);
    for line in &request.headers {
        let (name, value) = line
            .split_once(':')
            .with_context(|| "en-tête attendu sous la forme « Nom: valeur »")?;
        builder = builder.header(name.trim().parse::<HeaderName>()?, value.trim().parse::<HeaderValue>()?);
    }
    if let Some(body) = &request.body {
        builder = builder.body(body.clone());
    }
    let mut response = builder.send().await?;
    let status = response.status();
    let location = response
        .headers()
        .get("location")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let mut bytes = Vec::new();
    while bytes.len() <= MAX_BODY
        && let Some(chunk) = response.chunk().await?
    {
        bytes.extend_from_slice(&chunk);
    }
    let truncated = bytes.len() > MAX_BODY;
    bytes.truncate(MAX_BODY);
    let body = match serde_json::from_slice::<serde_json::Value>(&bytes) {
        Ok(json) => serde_json::to_string_pretty(&json)?,
        Err(_) => String::from_utf8_lossy(&bytes).into_owned(),
    };
    Ok(HttpResponse {
        status: status.to_string(),
        success: status.is_success(),
        location,
        body,
        truncated,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn sends_headers_and_formats_json() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/api", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = vec![0; 4096];
            let n = stream.read(&mut buf).await.unwrap();
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\n{\"on\":true}")
                .await
                .unwrap();
            String::from_utf8_lossy(&buf[..n]).to_lowercase()
        });
        let request = HttpRequest {
            method: "get".into(),
            url,
            headers: vec!["X-Test: 1".into()],
            ..Default::default()
        };
        assert!(!request.is_write());
        let response = send(&request).await.unwrap();
        assert!(response.success);
        assert_eq!(response.body, "{\n  \"on\": true\n}");
        assert!(server.await.unwrap().contains("x-test: 1"));
    }
}
