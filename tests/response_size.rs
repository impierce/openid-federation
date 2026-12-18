//! `ReqwestHttpClient` reads the body of a 2xx response up to a limit, 1 MiB unless set, and
//! refuses a longer one with `FederationError::ResponseTooLarge` before reading it in full:
//! discovery keeps every statement it fetched in each Trust Chain it returns.

use openid_federation::{EntityId, FederationClient, FederationError, ReqwestHttpClient};
use url::Url;
use wiremock::{
    matchers::{method, path},
    Mock, MockServer, ResponseTemplate,
};

const MIB: usize = 1024 * 1024;

/// A server whose fetch endpoint answers 200 with `body`.
async fn fetch_endpoint_serving(body: String) -> (MockServer, Url) {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/fetch"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(body, "application/entity-statement+jwt"))
        .mount(&server)
        .await;
    let url = Url::parse(&format!("{}/fetch", server.uri())).unwrap();
    (server, url)
}

async fn fetch(client: FederationClient, fetch_endpoint: &Url) -> Result<String, FederationError> {
    let subject = EntityId::parse("https://op.example.org").unwrap();
    client
        .allow_insecure_http()
        .fetch_subordinate_statement(fetch_endpoint, &subject)
        .await
}

fn assert_too_large(error: FederationError, fetch_endpoint: &Url, expected_limit: usize) {
    match error {
        FederationError::ResponseTooLarge { url, limit } => {
            // The fetch endpoint, asked about the subject.
            assert_eq!(url.origin(), fetch_endpoint.origin());
            assert_eq!(url.path(), fetch_endpoint.path());
            assert_eq!(url.query(), Some("sub=https%3A%2F%2Fop.example.org"));
            assert_eq!(limit, expected_limit);
        }
        other => panic!("expected FederationError::ResponseTooLarge, got {other:?}"),
    }
}

#[tokio::test]
async fn body_of_exactly_the_default_limit_is_read() {
    let (_server, fetch_endpoint) = fetch_endpoint_serving("a".repeat(MIB)).await;
    let body = fetch(FederationClient::new(), &fetch_endpoint).await.unwrap();
    assert_eq!(body.len(), MIB);
}

#[tokio::test]
async fn body_over_the_default_limit_is_refused() {
    let (_server, fetch_endpoint) = fetch_endpoint_serving("a".repeat(MIB + 1)).await;
    let error = fetch(FederationClient::new(), &fetch_endpoint).await.unwrap_err();
    assert!(error.to_string().contains("larger than 1048576 bytes"), "{error}");
    assert_too_large(error, &fetch_endpoint, MIB);
}

#[tokio::test]
async fn limit_can_be_set() {
    let client = || FederationClient::with_http_client(ReqwestHttpClient::new().with_max_body_size(1024));

    let (_server, fetch_endpoint) = fetch_endpoint_serving("a".repeat(1024)).await;
    assert_eq!(fetch(client(), &fetch_endpoint).await.unwrap().len(), 1024);

    let (_server, fetch_endpoint) = fetch_endpoint_serving("a".repeat(1025)).await;
    assert_too_large(
        fetch(client(), &fetch_endpoint).await.unwrap_err(),
        &fetch_endpoint,
        1024,
    );
}

/// A body that announces no length is refused once it passes the limit, not after the server has
/// sent all of it.
#[tokio::test]
async fn chunked_body_is_refused_once_it_passes_the_limit() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // A server that sends two chunks of 800 bytes, then keeps the response open.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut request = [0u8; 1024];
        let _ = socket.read(&mut request).await;
        let chunk = format!("320\r\n{}\r\n", "a".repeat(800));
        let head =
            "HTTP/1.1 200 OK\r\nContent-Type: application/entity-statement+jwt\r\nTransfer-Encoding: chunked\r\n\r\n";
        socket.write_all(head.as_bytes()).await.unwrap();
        socket.write_all(chunk.as_bytes()).await.unwrap();
        socket.flush().await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        socket.write_all(chunk.as_bytes()).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_secs(30)).await;
    });

    let fetch_endpoint = Url::parse(&format!("http://{address}/fetch")).unwrap();
    let client = FederationClient::with_http_client(ReqwestHttpClient::new().with_max_body_size(1024));
    let error = tokio::time::timeout(std::time::Duration::from_secs(10), fetch(client, &fetch_endpoint))
        .await
        .expect("the client stops reading once the body passes the limit")
        .unwrap_err();
    assert_too_large(error, &fetch_endpoint, 1024);
}

/// A body whose announced length passes the limit is refused before any of it is read.
#[tokio::test]
async fn announced_length_over_the_limit_is_refused_before_the_body() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // A server that announces 2000 bytes and sends none of them.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut request = [0u8; 1024];
        let _ = socket.read(&mut request).await;
        let head = "HTTP/1.1 200 OK\r\nContent-Type: application/entity-statement+jwt\r\nContent-Length: 2000\r\n\r\n";
        socket.write_all(head.as_bytes()).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_secs(30)).await;
    });

    let fetch_endpoint = Url::parse(&format!("http://{address}/fetch")).unwrap();
    let client = FederationClient::with_http_client(ReqwestHttpClient::new().with_max_body_size(1024));
    let error = tokio::time::timeout(std::time::Duration::from_secs(10), fetch(client, &fetch_endpoint))
        .await
        .expect("the client refuses the announced length without waiting for the body")
        .unwrap_err();
    assert_too_large(error, &fetch_endpoint, 1024);
}
