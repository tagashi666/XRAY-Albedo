//! DNS over HTTPS resolvers, as Xray-core v26.12.22's `DOHResolver`:
//! `worker` tasks POST DNS messages (`application/dns-message`) to the URL
//! over the Chromium HTTP/2 client, HTTP/1.1 when that is the ALPN pick, or
//! HTTP/3 for exact `alpn: ["h3"]`, honouring a 429 `Retry-After` cooldown.
use std::{
    net::{IpAddr, SocketAddr},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::{Duration, SystemTime},
};

use bytes::Bytes;
use http::Method;
use tokio::{
    sync::{mpsc, Mutex as AsyncMutex},
    task::JoinHandle,
};

use super::{resolver::Resolver, XdnsEnv, XdnsError};
use crate::xdrive::{
    parse_http_date,
    redirect::{follow, new_request_url, Followed},
    Http1Hosts, ServiceClient, ServiceDialer, ServiceUrl,
};
use crate::DnsQueryStrategy;

/// `net.ChromeH2KeepAlivePeriod`, the DoH h2 transport's read-idle probe.
const H2_KEEP_ALIVE: Duration = Duration::from_secs(45);
/// A DoH response is read up to this many bytes, as Go's `pool4K`.
const MAX_RESPONSE: usize = 4096;
const USER_AGENT: &str = "User-Agent";

struct DohShared {
    client: Arc<ServiceClient>,
    url: Option<xray_proxy::go_url::Url>,
    addr: Mutex<SocketAddr>,
    cooldown: Mutex<Option<SystemTime>>,
    send: mpsc::UnboundedSender<Vec<u8>>,
    closed: AtomicBool,
}

impl DohShared {
    fn cooling(&self) -> bool {
        let now = SystemTime::now();
        self.cooldown
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some_and(|until| now < until)
    }

    fn cooldown_at(&self, at: SystemTime) {
        let mut cooldown = self.cooldown.lock().unwrap_or_else(|e| e.into_inner());
        if cooldown.is_none_or(|until| at > until) {
            *cooldown = Some(at);
        }
    }

    fn note_429(&self, retry_after: Option<&str>) {
        let Some(raw) = retry_after else {
            return;
        };
        if let Ok(seconds) = raw.parse::<u32>() {
            if let Some(at) = SystemTime::now().checked_add(Duration::from_secs(u64::from(seconds)))
            {
                self.cooldown_at(at);
            }
        } else if let Some((seconds, nanos)) = parse_http_date(raw) {
            let at = u64::try_from(seconds).ok().and_then(|seconds| {
                SystemTime::UNIX_EPOCH.checked_add(Duration::new(seconds, nanos))
            });
            if let Some(at) = at {
                self.cooldown_at(at);
            }
        }
    }
}

pub(crate) struct DohResolver {
    shared: Arc<DohShared>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
}

impl DohResolver {
    pub(crate) async fn open(
        url: String,
        worker: i32,
        tls: Option<crate::TlsClientConfig>,
        h3: Option<&crate::stream::H3QuicConfig>,
        env: &XdnsEnv,
        responses: mpsc::Sender<Vec<u8>>,
    ) -> Result<Self, XdnsError> {
        let failed = |message: &'static str| XdnsError::Resolver(std::io::Error::other(message));
        if worker < 1 {
            return Err(failed("invalid worker"));
        }
        let Some(tls) = tls else {
            return Err(failed("empty tls config"));
        };
        let parsed = new_request_url(&url).ok();
        let service_url = parsed
            .as_ref()
            .and_then(|url| ServiceUrl::from_go(url).ok());

        let mut connector = env.tls.clone();
        if let Some(protector) = &env.protector {
            connector = connector.with_socket_protector(Arc::clone(protector));
        }
        let mut addr = SocketAddr::from(([0, 0, 0, 0], 0));
        if let Some(url) = &service_url {
            match url.hostname.parse::<IpAddr>() {
                Ok(ip) => addr = SocketAddr::new(ip, url.port),
                Err(_) => {
                    if let Ok(lookup) = env
                        .resolver
                        .resolve_all_with_strategy(&url.hostname, url.port, DnsQueryStrategy::UseIp)
                        .await
                    {
                        if let Some(first) = lookup.socket_addrs().first() {
                            addr = *first;
                        }
                    }
                }
            }
        }
        let dialer = ServiceDialer {
            dialer: crate::TransportDialer::with_tls_connector(connector),
            resolver: Arc::clone(&env.resolver),
            tls,
            fronting: None,
            keep_alive: Some(H2_KEEP_ALIVE),
            h3: h3.cloned(),
        };
        let client = Arc::new(ServiceClient::new(
            Arc::new(dialer),
            Http1Hosts::default(),
            usize::try_from(worker).unwrap_or(usize::MAX).max(1),
        ));
        let (send, receive) = mpsc::unbounded_channel::<Vec<u8>>();
        let shared = Arc::new(DohShared {
            client,
            url: parsed,
            addr: Mutex::new(addr),
            cooldown: Mutex::new(None),
            send,
            closed: AtomicBool::new(false),
        });
        let receive = Arc::new(AsyncMutex::new(receive));
        let mut tasks = Vec::new();
        for _ in 0..worker {
            tasks.push(spawn_worker(
                Arc::clone(&shared),
                Arc::clone(&receive),
                responses.clone(),
            ));
        }
        Ok(Self {
            shared,
            tasks: Mutex::new(tasks),
        })
    }
}

fn spawn_worker(
    shared: Arc<DohShared>,
    receive: Arc<AsyncMutex<mpsc::UnboundedReceiver<Vec<u8>>>>,
    responses: mpsc::Sender<Vec<u8>>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            let query = { receive.lock().await.recv().await };
            let Some(query) = query else {
                return;
            };
            if shared.closed.load(Ordering::Acquire) || shared.cooling() {
                continue;
            }
            if let Some(response) = doh_request(&shared, query).await {
                if responses.send(response).await.is_err() {
                    return;
                }
            }
        }
    })
}

async fn doh_request(shared: &DohShared, query: Vec<u8>) -> Option<Vec<u8>> {
    let url = shared.url.clone()?;
    let headers = vec![
        ("Accept".to_owned(), "application/dns-message".to_owned()),
        (
            "Content-Type".to_owned(),
            "application/dns-message".to_owned(),
        ),
        (USER_AGENT.to_owned(), String::new()),
    ];
    let initial = Followed {
        method: Method::POST,
        url,
        headers,
        body: Bytes::from(query),
        max_body: MAX_RESPONSE,
    };
    let client = Arc::clone(&shared.client);
    let response = match follow(initial, move |request| {
        let client = Arc::clone(&client);
        async move { client.send(&request).await }
    })
    .await
    {
        Ok(response) => response,
        Err(_) => return None,
    };
    match response.status {
        200 => {
            let mut body = response.body.to_vec();
            body.truncate(MAX_RESPONSE);
            if !body.is_empty() {
                Some(body)
            } else {
                None
            }
        }
        429 => {
            shared.note_429(response.retry_after.as_deref());
            None
        }
        _ => None,
    }
}

impl Resolver for DohResolver {
    #[cfg(test)]
    fn retry_after_deadline(&self) -> Option<SystemTime> {
        *self
            .shared
            .cooldown
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    fn send(&self, query: Vec<u8>) {
        if !self.shared.closed.load(Ordering::Acquire) {
            let _ = self.shared.send.send(query);
        }
    }

    fn addr(&self) -> SocketAddr {
        *self.shared.addr.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn close(&self) {
        if self.shared.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        for task in self.tasks.lock().unwrap_or_else(|e| e.into_inner()).iter() {
            task.abort();
        }
        self.shared.client.close();
    }
}

impl Drop for DohResolver {
    fn drop(&mut self) {
        self.close();
    }
}
