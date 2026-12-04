//! One JMAP coroutine, two levels of answer.
//!
//! [`mailbox_names`] asks for HTTP exchanges ([`HttpSend`]): the JMAP
//! session, then a `Mailbox/get` call. It does not know what answers
//! them, and runs unchanged under two vocabularies:
//!
//! - `Exchanges` yields each exchange to its host, which answers with
//!   its own HTTP stack (here the `curl` program, as an Android host
//!   would with OkHttp);
//! - under the [`http_over_net`] layer, each exchange is answered by
//!   [`http_send_over_net`], a coroutine speaking HTTP/1.1 over the
//!   network requests of `Bytes`, so the host only moves bytes, on as
//!   many streams as the exchanges open.
//!
//! Run with: `JMAP_URL=https://jmap.example.org/.well-known/jmap JMAP_TOKEN=... cargo run --example std_jmap_levels`

use std::{
    env,
    error::Error,
    future::Future,
    io::Write,
    pin::{Pin, pin},
    process::{Command, Stdio},
};

use io_smtp::client::NetHost;
use pimalaya_coroutine::{buffer::*, io::*, net::*, pump::*, vocab, vocab::*};
use serde_json::{Value, json};
use url::{Position, Url};

type BoxError = Box<dyn Error + Send + Sync>;

/// One HTTP exchange.
enum HttpSend {}

/// An HTTP request, owning all it sends.
struct HttpRequest {
    method: String,
    url: Url,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

/// An HTTP response.
struct HttpResponse {
    status: u16,
    body: Vec<u8>,
}

impl Request for HttpSend {
    type Ask = HttpRequest;
    type Reply<'a> = Result<HttpResponse, String>;
}

/// The business coroutine: the names of the mailboxes of the primary
/// mail account.
async fn mailbox_names<V: Yields<HttpSend>>(
    io: Io<V>,
    session_url: &Url,
    token: &str,
) -> Result<Vec<String>, BoxError> {
    let authorization = format!("Bearer {token}");
    let headers = [("Authorization", authorization.as_str())];
    let session = exchange(io, "GET", session_url, &headers, b"").await?;

    let api_url = session["apiUrl"].as_str().ok_or("session without apiUrl")?;
    let api_url = Url::parse(api_url)?;
    let account_id = session["primaryAccounts"]["urn:ietf:params:jmap:mail"]
        .as_str()
        .ok_or("session without a mail account")?;

    let call = json!({
        "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"],
        "methodCalls": [["Mailbox/get", { "accountId": account_id, "properties": ["name"] }, "0"]],
    });

    let body = serde_json::to_vec(&call)?;
    let headers = [
        ("Authorization", authorization.as_str()),
        ("Content-Type", "application/json"),
    ];

    let response = exchange(io, "POST", &api_url, &headers, &body).await?;
    let list = response["methodResponses"][0][1]["list"]
        .as_array()
        .ok_or("no Mailbox/get list")?;

    let names = list.iter().filter_map(|mailbox| mailbox["name"].as_str());
    Ok(names.map(String::from).collect())
}

/// Sends one exchange; a 200 reply carries JSON.
async fn exchange<V: Yields<HttpSend>>(
    io: Io<V>,
    method: &str,
    url: &Url,
    headers: &[(&str, &str)],
    body: &[u8],
) -> Result<Value, BoxError> {
    let headers = headers
        .iter()
        .map(|(name, value)| (name.to_string(), value.to_string()));
    let request = HttpRequest {
        method: method.to_owned(),
        url: url.clone(),
        headers: headers.collect(),
        body: body.to_vec(),
    };

    let response = io.ask::<HttpSend, _, _>(request, |reply| reply).await?;

    if response.status != 200 {
        return Err(format!("{method} {url}: HTTP {}", response.status).into());
    }

    Ok(serde_json::from_slice(&response.body)?)
}

/// HTTP/1.1 over the network requests: one connection per exchange,
/// closed by the server (`Connection: close`), the reply read to EOF in
/// the host's buffer.
async fn http_send_over_net<V>(io: Io<V>, request: HttpRequest) -> Result<HttpResponse, String>
where
    V: NetIo,
{
    let url = &request.url;
    let host = url.host_str().ok_or("URL without host")?;
    let port = url.port_or_known_default().ok_or("URL without port")?;

    let endpoint = match url.scheme() {
        "https" => NetEndpoint::Tls {
            host: host.to_owned(),
            port,
            alpn: vec![String::from("http/1.1")],
        },
        _ => NetEndpoint::Tcp {
            host: host.to_owned(),
            port,
        },
    };

    let net = |err: NetError| err.to_string();
    let handle = io.connect(endpoint).await.map_err(net)?;

    let mut head = format!(
        "{} {} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nContent-Length: {}\r\n",
        request.method,
        &url[Position::BeforePath..],
        request.body.len(),
    );

    for (name, value) in &request.headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }

    head.push_str("\r\n");
    let pieces = [head.as_bytes(), &request.body];
    io.write(handle, &pieces).await.map_err(net)?;

    let read = io.read_until(handle, |mut view| {
        if !view.eof() {
            return None;
        }

        let data = view.data();
        view.consume(data.len());
        Some(parse_response(data))
    });

    let response = read.await.map_err(net)?;
    io.close(handle).await.map_err(net)?;
    response
}

fn parse_response(data: &[u8]) -> Result<HttpResponse, String> {
    let split = data
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or("truncated HTTP response")?;

    let head = String::from_utf8_lossy(&data[..split]);
    let status = head
        .split(' ')
        .nth(1)
        .and_then(|status| status.parse().ok())
        .ok_or("bad HTTP status line")?;

    Ok(HttpResponse {
        status,
        body: data[split + 4..].to_vec(),
    })
}

vocab! {
    Exchanges, ExchangeYield, ExchangeReply {
        Http(HttpSend),
    }
}

vocab! {
    Bytes, BytesYield, BytesReply {
        Net(group pimalaya_coroutine::net_group),
    }
}

/// A layer answering the exchanges of `inner` with HTTP/1.1 over the
/// network requests of its own vocabulary: `inner` runs over
/// `Exchanges` in the layer's pump, unchanged. The caller pins `inner`:
/// taken by value, it would be stored twice in the layer's future.
async fn http_over_net<V: NetIo, F: Future>(io: Io<V>, inner: Pin<&mut F>) -> F::Output {
    let mut pump = Pump::<Exchanges, _, _>::new(inner, ReadBuffers::new(0, 0));

    while let Some((ask, answer)) = pump.resume() {
        match ask {
            ExchangeYield::Http(request) => {
                let response = http_send_over_net(io, request).await;
                answer.reply(ExchangeReply::Http(response));
            }
        }
    }

    pump.output()
}

/// The host of an application answering whole exchanges.
fn run_exchanges<F: Future>(coroutine: F) -> F::Output {
    let coroutine = pin!(coroutine);
    let mut pump = Pump::<Exchanges, _, _>::new(coroutine, ReadBuffers::new(0, 0));
    let mut exchanges = 0;

    while let Some((ask, answer)) = pump.resume() {
        match ask {
            ExchangeYield::Http(request) => {
                exchanges += 1;
                let response = curl(&request);
                answer.reply(ExchangeReply::Http(response));
            }
        }
    }

    println!("exchanges host answered {exchanges} HTTP exchanges");
    pump.output()
}

/// The host of an application moving bytes only: every network request
/// goes to the shared [`NetHost`], counted on the way.
fn run_bytes<F: Future>(coroutine: F) -> F::Output {
    let coroutine = pin!(coroutine);
    let mut pump =
        Pump::<Bytes, _, _>::new(coroutine, ReadBuffers::new(16 * 1024, 16 * 1024 * 1024));
    let mut net = NetHost::default();
    let mut counts = [0; 5];

    while let Some((ask, answer)) = pump.resume() {
        match ask {
            BytesYield::Net(ask) => {
                let (kind, ask) = net_kind(ask);
                counts[kind] += 1;
                net.answer(ask, answer);
            }
        }
    }

    let [connects, reads, writes, _, closes] = counts;
    println!(
        "bytes host answered {connects} connects, {reads} reads, {writes} writes, {closes} closes"
    );
    pump.output()
}

/// Tells the kind of a request, matched by value: the vocabulary's
/// hidden uninhabited variant only drops out of a match by value.
fn net_kind(ask: NetYield) -> (usize, NetYield) {
    match ask {
        ask @ NetYield::Connect(_) => (0, ask),
        ask @ NetYield::Read(_) => (1, ask),
        ask @ NetYield::Write(_) => (2, ask),
        ask @ NetYield::TlsUpgrade(_) => (3, ask),
        ask @ NetYield::Close(_) => (4, ask),
    }
}

/// One exchange through the `curl` program.
fn curl(request: &HttpRequest) -> Result<HttpResponse, String> {
    let mut command = Command::new("curl");
    command.args(["--silent", "--show-error", "--request", &request.method]);
    command.args(["--write-out", "\n%{http_code}"]);

    for (name, value) in &request.headers {
        command.arg("--header").arg(format!("{name}: {value}"));
    }

    if !request.body.is_empty() {
        command.args(["--data-binary", "@-"]);
    }

    command.arg(request.url.as_str());

    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| err.to_string())?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(&request.body)
            .map_err(|err| err.to_string())?;
    }

    let output = child.wait_with_output().map_err(|err| err.to_string())?;

    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).into_owned());
    }

    let stdout = output.stdout;
    let split = stdout
        .iter()
        .rposition(|b| *b == b'\n')
        .ok_or("no status")?;
    let status = String::from_utf8_lossy(&stdout[split + 1..]);
    let status = status.trim().parse().map_err(|_| "bad status")?;

    Ok(HttpResponse {
        status,
        body: stdout[..split].to_vec(),
    })
}

/// Both stay `Send`: the exchanges alone, and under the layer.
fn assert_send<T: Send>(_: &T) {}

fn main() -> Result<(), BoxError> {
    env_logger::init();

    let url = Url::parse(&env::var("JMAP_URL")?)?;
    let token = env::var("JMAP_TOKEN")?;

    let exchanges = mailbox_names(Io::<Exchanges>::new(), &url, &token);
    assert_send(&exchanges);
    let exchanges = run_exchanges(exchanges)?;
    println!("  {exchanges:?}");

    let exchanges_over_net = pin!(mailbox_names(Io::<Exchanges>::new(), &url, &token));
    let bytes = http_over_net(Io::<Bytes>::new(), exchanges_over_net);
    assert_send(&bytes);
    let bytes = run_bytes(bytes)?;
    println!("  {bytes:?}");

    assert_eq!(exchanges, bytes);
    Ok(())
}
