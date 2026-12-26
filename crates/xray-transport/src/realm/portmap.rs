//! UPnP IGD and NAT-PMP port mapping for the realm mask, as Xray-core's
//! `realm.PortMapper` builds it on `libp2p/go-nat`. A mapping asks the local
//! gateway to forward one UDP port for `lifetime`, renews every half
//! lifetime, and removes it when its owner closes.
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket as StdUdpSocket},
    sync::Mutex,
    time::Duration,
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    time::Instant,
};

pub const DEFAULT_PORT_MAP_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_PORT_MAP_LIFETIME: Duration = Duration::from_secs(10 * 60);
const PORT_MAP_DESCRIPTION: &str = "hysteria-realm";
const NAT_PMP_PORT: u16 = 5351;
const NAT_PMP_TRIES: usize = 9;
const NAT_PMP_INITIAL_MS: u64 = 250;
const SSDP_ADDRESS: &str = "239.255.255.250:1900";
const MAX_HTTP_HEAD: usize = 64 * 1024;
const MAX_HTTP_BODY: usize = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortMapConfig {
    pub timeout: Duration,
    pub lifetime: Duration,
}

impl PortMapConfig {
    pub fn with_defaults(self) -> Result<Self, String> {
        let mut config = self;
        if config.timeout.is_zero() {
            config.timeout = DEFAULT_PORT_MAP_TIMEOUT;
        }
        if config.lifetime.is_zero() {
            config.lifetime = DEFAULT_PORT_MAP_LIFETIME;
        }
        Ok(config)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum PortMapError {
    #[error("invalid port mapping config: {0}")]
    InvalidConfig(String),
    #[error("gateway discovery failed: {0}")]
    Discovery(String),
    #[error("add port mapping failed: {0}")]
    AddPortMapping(String),
    #[error("get external address failed: {0}")]
    ExternalAddress(String),
    #[error("gateway returned unusable external address: {0}")]
    UnusableExternalAddress(String),
}

enum Gateway {
    Upnp(Box<UpnpGateway>),
    NatPmp(NatPmpGateway),
}

impl Gateway {
    fn kind(&self) -> &'static str {
        match self {
            Self::Upnp(gateway) => gateway.kind,
            Self::NatPmp(_) => "NAT-PMP",
        }
    }

    fn device_address(&self) -> IpAddr {
        match self {
            Self::Upnp(gateway) => gateway.gateway_ip,
            Self::NatPmp(gateway) => IpAddr::V4(gateway.gateway),
        }
    }

    async fn add_port_mapping(
        &self,
        internal_port: u16,
        lifetime: Duration,
        deadline: Instant,
    ) -> Result<u16, String> {
        match self {
            Self::Upnp(gateway) => {
                gateway
                    .add_port_mapping(internal_port, lifetime, deadline)
                    .await
            }
            Self::NatPmp(gateway) => {
                gateway
                    .add_port_mapping(internal_port, lifetime, deadline)
                    .await
            }
        }
    }

    async fn external_address(&self, deadline: Instant) -> Result<IpAddr, String> {
        match self {
            Self::Upnp(gateway) => gateway.external_address(deadline).await,
            Self::NatPmp(gateway) => gateway.external_address(deadline).await,
        }
    }

    async fn delete_port_mapping(
        &self,
        internal_port: u16,
        deadline: Instant,
    ) -> Result<(), String> {
        match self {
            Self::Upnp(gateway) => gateway.delete_port_mapping(internal_port, deadline).await,
            Self::NatPmp(gateway) => gateway.delete_port_mapping(internal_port),
        }
    }
}

/// The mapping on the local gateway, as `realm.PortMapper` owns it.
pub struct PortMapper {
    gateway: Gateway,
    internal_port: u16,
    config: PortMapConfig,
    external: Mutex<Option<SocketAddr>>,
}

impl PortMapper {
    /// Discovers a gateway and requests `internal_port`'s UDP mapping. It
    /// blocks for up to twice `timeout` (discovery and mapping).
    pub async fn new(
        internal_port: u16,
        timeout: Duration,
        lifetime: Duration,
    ) -> Result<Self, PortMapError> {
        if internal_port == 0 {
            return Err(PortMapError::InvalidConfig(format!(
                "invalid internal port {internal_port}"
            )));
        }
        let config = PortMapConfig { timeout, lifetime }
            .with_defaults()
            .map_err(PortMapError::InvalidConfig)?;
        let gateway = tokio::time::timeout(config.timeout, discover_gateway(config.timeout))
            .await
            .map_err(|_| PortMapError::Discovery("no NAT found".to_owned()))?
            .ok_or_else(|| PortMapError::Discovery("no NAT found".to_owned()))?;
        let mapper = Self {
            gateway,
            internal_port,
            config,
            external: Mutex::new(None),
        };
        mapper.renew().await.map_err(|error| {
            if error.starts_with("add port mapping failed") {
                PortMapError::AddPortMapping(error)
            } else {
                PortMapError::ExternalAddress(error)
            }
        })?;
        Ok(mapper)
    }

    /// Renews the mapping and refreshes the external address. Returns
    /// whether the external address changed.
    pub async fn renew(&self) -> Result<bool, String> {
        let deadline = Instant::now() + self.config.timeout;
        let external_port = self
            .gateway
            .add_port_mapping(self.internal_port, self.config.lifetime, deadline)
            .await
            .map_err(|error| format!("add port mapping failed: {error}"))?;
        let deadline = Instant::now() + self.config.timeout;
        let external_ip = self
            .gateway
            .external_address(deadline)
            .await
            .map_err(|error| format!("get external address failed: {error}"))?;
        if external_ip.is_unspecified() || external_ip.is_loopback() {
            return Err(format!(
                "gateway returned unusable external address: {external_ip}"
            ));
        }
        let address = SocketAddr::new(external_ip.to_canonical(), external_port);
        let mut external = self.external.lock().unwrap_or_else(|e| e.into_inner());
        let changed = *external != Some(address);
        *external = Some(address);
        Ok(changed)
    }

    pub fn external_addr(&self) -> Option<SocketAddr> {
        *self.external.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn internal_port(&self) -> u16 {
        self.internal_port
    }

    pub fn lifetime(&self) -> Duration {
        self.config.lifetime
    }

    pub fn gateway_type(&self) -> &'static str {
        self.gateway.kind()
    }

    /// Removes the mapping from the gateway, best effort.
    pub async fn close(&self) -> Result<(), String> {
        let deadline = Instant::now() + self.config.timeout;
        self.gateway
            .delete_port_mapping(self.internal_port, deadline)
            .await
    }
}

struct GatewayRace {
    upnp: Option<UpnpGateway>,
    natpmp: Option<NatPmpGateway>,
}

async fn discover_gateway(timeout: Duration) -> Option<Gateway> {
    let gateway_ip = default_gateway_ipv4();
    let upnp = discover_upnp();
    let natpmp = async {
        let ip = gateway_ip?;
        let gateway = NatPmpGateway {
            gateway: ip,
            port: NAT_PMP_PORT,
            ports: Mutex::new(HashMap::new()),
        };
        let deadline = Instant::now() + timeout;
        gateway
            .external_address(deadline)
            .await
            .ok()
            .map(|_| gateway)
    };
    let (upnp, natpmp) = tokio::join!(upnp, natpmp);
    let results = GatewayRace { upnp, natpmp };
    let default = gateway_ip.map(IpAddr::V4);
    let mut gateways = Vec::new();
    if let Some(gateway) = results.upnp {
        gateways.push(Gateway::Upnp(Box::new(gateway)));
    }
    if let Some(gateway) = results.natpmp {
        gateways.push(Gateway::NatPmp(gateway));
    }
    if gateways.is_empty() {
        return None;
    }
    if let Some(default) = default {
        if let Some(index) = gateways
            .iter()
            .position(|gateway| gateway.device_address() == default)
        {
            return Some(gateways.swap_remove(index));
        }
    }
    gateways.pop()
}

/// The default IPv4 gateway, from Linux's route table.
fn default_gateway_ipv4() -> Option<Ipv4Addr> {
    let route = std::fs::read_to_string("/proc/net/route").ok()?;
    for line in route.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 4 || fields[1] != "00000000" {
            continue;
        }
        let flags = u32::from_str_radix(fields[3], 16).ok()?;
        if flags & 0x2 == 0 {
            continue;
        }
        let raw = u32::from_str_radix(fields[2], 16).ok()?;
        let ip = Ipv4Addr::from(raw.swap_bytes());
        if !ip.is_unspecified() {
            return Some(ip);
        }
    }
    None
}

// ---------------------------------------------------------------------
// NAT-PMP
// ---------------------------------------------------------------------

struct NatPmpGateway {
    gateway: Ipv4Addr,
    port: u16,
    ports: Mutex<HashMap<u16, u16>>,
}

impl NatPmpGateway {
    async fn rpc(
        &self,
        request: &[u8],
        result_size: usize,
        deadline: Instant,
    ) -> Result<Vec<u8>, String> {
        let socket = UdpSocket::bind("0.0.0.0:0")
            .await
            .map_err(|error| error.to_string())?;
        socket
            .connect(SocketAddr::new(IpAddr::V4(self.gateway), self.port))
            .await
            .map_err(|error| error.to_string())?;
        let mut tries = 0usize;
        let mut result = vec![0u8; 16];
        loop {
            if tries >= NAT_PMP_TRIES || Instant::now() >= deadline {
                return Err("Timed out trying to contact gateway".to_owned());
            }
            let wait = NAT_PMP_INITIAL_MS.saturating_mul(1u64 << tries.min(20));
            let wake = (Instant::now() + Duration::from_millis(wait)).min(deadline);
            if tokio::time::timeout_at(wake, socket.send(request))
                .await
                .map_err(|_| "Timed out trying to contact gateway".to_owned())?
                .map_err(|error| error.to_string())?
                != request.len()
            {
                return Err("short NAT-PMP write".to_owned());
            }
            match tokio::time::timeout_at(wake, socket.recv(&mut result)).await {
                Ok(Ok(length)) => {
                    let packet = result[..length].to_vec();
                    if packet.len() != result_size {
                        return Err(format!(
                            "unexpected result size {}, expected {result_size}",
                            packet.len()
                        ));
                    }
                    if packet[0] != 0 {
                        return Err(format!("unknown protocol version {}", packet[0]));
                    }
                    let expected_opcode = request[1] | 0x80;
                    if packet[1] != expected_opcode {
                        return Err(format!(
                            "Unexpected opcode {}. Expected {expected_opcode}",
                            packet[1]
                        ));
                    }
                    let code = u16::from_be_bytes([packet[2], packet[3]]);
                    if code != 0 {
                        return Err(format!("Non-zero result code {code}"));
                    }
                    return Ok(packet);
                }
                Ok(Err(error)) => return Err(error.to_string()),
                Err(_) => {
                    tries += 1;
                }
            }
        }
    }

    async fn external_address(&self, deadline: Instant) -> Result<IpAddr, String> {
        let response = self.rpc(&[0, 0], 12, deadline).await?;
        Ok(IpAddr::V4(Ipv4Addr::new(
            response[8],
            response[9],
            response[10],
            response[11],
        )))
    }

    async fn add_port_mapping(
        &self,
        internal_port: u16,
        lifetime: Duration,
        deadline: Instant,
    ) -> Result<u16, String> {
        let seconds = u32::try_from(lifetime.as_secs()).unwrap_or(u32::MAX);
        let previous = self
            .ports
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&internal_port)
            .copied();
        if let Some(external_port) = previous {
            if let Ok(port) = self
                .map_udp(external_port, internal_port, seconds, deadline)
                .await
            {
                return Ok(port);
            }
        }
        let mut last = "add port mapping failed".to_owned();
        for _ in 0..3 {
            let external_port = random_port();
            match self
                .map_udp(external_port, internal_port, seconds, deadline)
                .await
            {
                Ok(port) => {
                    self.ports
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .insert(internal_port, port);
                    return Ok(port);
                }
                Err(error) => last = error,
            }
        }
        Err(last)
    }

    async fn map_udp(
        &self,
        external_port: u16,
        internal_port: u16,
        lifetime_secs: u32,
        deadline: Instant,
    ) -> Result<u16, String> {
        let mut request = vec![0u8; 12];
        request[0] = 0;
        request[1] = 1; // UDP
        request[4..6].copy_from_slice(&internal_port.to_be_bytes());
        request[6..8].copy_from_slice(&external_port.to_be_bytes());
        request[8..12].copy_from_slice(&lifetime_secs.to_be_bytes());
        let response = self.rpc(&request, 16, deadline).await?;
        Ok(u16::from_be_bytes([response[10], response[11]]))
    }

    fn delete_port_mapping(&self, internal_port: u16) -> Result<(), String> {
        self.ports
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&internal_port);
        Ok(())
    }
}

fn random_port() -> u16 {
    use rand::Rng;
    rand::thread_rng().gen_range(10_000..=65_535)
}

// ---------------------------------------------------------------------
// UPnP IGD / SSDP / SOAP
// ---------------------------------------------------------------------

struct UpnpGateway {
    service_type: String,
    control_url: xray_proxy::go_url::Url,
    gateway_ip: IpAddr,
    kind: &'static str,
    ports: Mutex<HashMap<u16, u16>>,
}

impl UpnpGateway {
    async fn internal_address(&self) -> Result<IpAddr, String> {
        let socket = StdUdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).map_err(|e| e.to_string())?;
        socket
            .connect(SocketAddr::new(self.gateway_ip, 53))
            .map_err(|e| e.to_string())?;
        socket
            .local_addr()
            .map(|address| address.ip())
            .map_err(|e| e.to_string())
    }

    async fn soap(
        &self,
        action: &str,
        args: &[(&str, String)],
        deadline: Instant,
    ) -> Result<String, String> {
        let mut inner = String::new();
        for (name, value) in args {
            inner.push_str(&format!("<{name}>{}</{name}>", escape_xml(value)));
        }
        let body = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\r\n<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body><u:{action} xmlns:u=\"{}\">{inner}</u:{action}></s:Body></s:Envelope>",
            escape_xml(&self.service_type)
        );
        let headers = [
            ("SOAPACTION", format!("\"{}#{action}\"", self.service_type)),
            ("CONTENT-TYPE", "text/xml; charset=\"utf-8\"".to_owned()),
        ];
        let (status, response) = http_exchange(
            "POST",
            &self.control_url,
            &headers,
            body.as_bytes(),
            deadline,
        )
        .await?;
        if response.contains("<Fault>") || status != 200 {
            return Err(format!("UPnP SOAP request got HTTP {status}"));
        }
        Ok(response)
    }

    async fn external_address(&self, deadline: Instant) -> Result<IpAddr, String> {
        let response = self.soap("GetExternalIPAddress", &[], deadline).await?;
        let value = xml_tag(&response, "NewExternalIPAddress")
            .ok_or_else(|| "no external address".to_owned())?;
        value
            .trim()
            .parse::<IpAddr>()
            .map_err(|_| "no external address".to_owned())
    }

    async fn is_nat_enabled(&self, deadline: Instant) -> bool {
        let Ok(response) = self.soap("GetNATRSIPStatus", &[], deadline).await else {
            return false;
        };
        let parse = |tag: &str| {
            xml_tag(&response, tag).and_then(|value| match value.trim() {
                "0" | "false" | "no" => Some(false),
                "1" | "true" | "yes" => Some(true),
                _ => None,
            })
        };
        matches!(
            (parse("NewRSIPAvailable"), parse("NewNATEnabled")),
            (Some(_), Some(true))
        )
    }

    async fn add_port_mapping(
        &self,
        internal_port: u16,
        lifetime: Duration,
        deadline: Instant,
    ) -> Result<u16, String> {
        let internal_ip = self.internal_address().await?;
        let lease = u32::try_from(lifetime.as_secs()).unwrap_or(u32::MAX);
        let cached = self
            .ports
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&internal_port)
            .copied();
        if let Some(external_port) = cached {
            if self
                .add_mapping(internal_port, external_port, internal_ip, lease, deadline)
                .await
                .is_ok()
            {
                return Ok(external_port);
            }
        }
        let mut last = "add port mapping failed".to_owned();
        for _ in 0..3 {
            let external_port = random_port();
            match self
                .add_mapping(internal_port, external_port, internal_ip, lease, deadline)
                .await
            {
                Ok(()) => {
                    self.ports
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .insert(internal_port, external_port);
                    return Ok(external_port);
                }
                Err(error) => last = error,
            }
        }
        Err(last)
    }

    async fn add_mapping(
        &self,
        internal_port: u16,
        external_port: u16,
        internal_ip: IpAddr,
        lease: u32,
        deadline: Instant,
    ) -> Result<(), String> {
        let args = [
            ("NewRemoteHost", String::new()),
            ("NewExternalPort", external_port.to_string()),
            ("NewProtocol", "UDP".to_owned()),
            ("NewInternalPort", internal_port.to_string()),
            ("NewInternalClient", internal_ip.to_string()),
            ("NewEnabled", "1".to_owned()),
            ("NewPortMappingDescription", PORT_MAP_DESCRIPTION.to_owned()),
            ("NewLeaseDuration", lease.to_string()),
        ];
        self.soap("AddPortMapping", &args, deadline)
            .await
            .map(|_| ())
    }

    async fn delete_port_mapping(
        &self,
        internal_port: u16,
        deadline: Instant,
    ) -> Result<(), String> {
        let external_port = self
            .ports
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&internal_port);
        let Some(external_port) = external_port else {
            return Ok(());
        };
        let args = [
            ("NewRemoteHost", String::new()),
            ("NewExternalPort", external_port.to_string()),
            ("NewProtocol", "UDP".to_owned()),
            ("NewInternalPort", internal_port.to_string()),
        ];
        self.soap("DeletePortMapping", &args, deadline)
            .await
            .map(|_| ())
    }
}

async fn discover_upnp() -> Option<UpnpGateway> {
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut locations = Vec::new();
    if let Ok(socket) = UdpSocket::bind("0.0.0.0:0").await {
        let _ = socket.set_multicast_ttl_v4(4);
        let targets = [
            "urn:schemas-upnp-org:device:InternetGatewayDevice:1",
            "urn:schemas-upnp-org:device:InternetGatewayDevice:2",
            "urn:schemas-upnp-org:device:WANConnectionDevice:1",
            "urn:schemas-upnp-org:device:WANConnectionDevice:2",
            "ssdp:all",
        ];
        if let Ok(addr) = SSDP_ADDRESS.parse::<SocketAddr>() {
            for target in targets {
                let message = format!(
                    "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: {target}\r\n\r\n"
                );
                let _ = socket.send_to(message.as_bytes(), addr).await;
            }
        }
        let mut buf = vec![0u8; 4096];
        let started = Instant::now();
        let mut last: Option<Instant> = None;
        loop {
            let wake = match last {
                Some(last) => (last + Duration::from_millis(250)).min(deadline),
                None => (started + Duration::from_secs(2)).min(deadline),
            };
            if Instant::now() >= wake {
                break;
            }
            match tokio::time::timeout_at(wake, socket.recv_from(&mut buf)).await {
                Ok(Ok((length, _))) => {
                    last = Some(Instant::now());
                    let text = String::from_utf8_lossy(&buf[..length]);
                    if let Some(location) = header_value(&text, "location") {
                        if !locations.iter().any(|known: &String| known == &location) {
                            locations.push(location);
                        }
                    }
                }
                _ => break,
            }
        }
    }
    for location in locations {
        if let Some(gateway) = upnp_from_location(&location, deadline).await {
            return Some(gateway);
        }
    }
    None
}

async fn upnp_from_location(location: &str, deadline: Instant) -> Option<UpnpGateway> {
    let Ok(url) = xray_proxy::go_url::parse(location) else {
        return None;
    };
    if url.scheme != "http" {
        return None;
    }
    let (status, xml) = http_exchange("GET", &url, &[], &[], deadline).await.ok()?;
    if status != 200 {
        return None;
    }
    let gateway_ip = match url.hostname().parse::<IpAddr>() {
        Ok(ip) => ip,
        Err(_) => resolve_ipv4(url.hostname(), deadline).await?,
    };
    let ig2 = xml.contains("InternetGatewayDevice:2");
    let mut cursor = xml.as_str();
    while let Some(start) = cursor.find("<service>") {
        let rest = &cursor[start + "<service>".len()..];
        let Some(end) = rest.find("</service>") else {
            break;
        };
        let block = &rest[..end];
        cursor = &rest[end + "</service>".len()..];
        let Some(service_type) = xml_tag(block, "serviceType") else {
            continue;
        };
        let service_type = service_type.trim().to_owned();
        let kind = match service_type.as_str() {
            "urn:schemas-upnp-org:service:WANIPConnection:1" => {
                if ig2 {
                    "UPNP (IG2-IP1)"
                } else {
                    "UPNP (IG1-IP1)"
                }
            }
            "urn:schemas-upnp-org:service:WANIPConnection:2" => "UPNP (IG2-IP2)",
            "urn:schemas-upnp-org:service:WANPPPConnection:1" => {
                if ig2 {
                    "UPNP (IG2-PPP1)"
                } else {
                    "UPNP (IG1-PPP1)"
                }
            }
            _ => continue,
        };
        let Some(control) = xml_tag(block, "controlURL") else {
            continue;
        };
        let control = control.trim();
        let Ok(control_url) = url.parse_reference(control).or_else(|_| {
            if control.starts_with('/') {
                xray_proxy::go_url::parse(&format!("http://{}{}", url.host, control))
            } else {
                url.parse_reference(&format!("/{control}"))
            }
        }) else {
            continue;
        };
        let gateway = UpnpGateway {
            service_type,
            control_url,
            gateway_ip,
            kind,
            ports: Mutex::new(HashMap::new()),
        };
        if gateway.is_nat_enabled(deadline).await {
            return Some(gateway);
        }
    }
    None
}

async fn resolve_ipv4(host: &str, deadline: Instant) -> Option<IpAddr> {
    let lookup = tokio::time::timeout_at(deadline, tokio::net::lookup_host((host, 80u16)))
        .await
        .ok()?
        .ok()?;
    lookup.map(|address| address.ip()).find(|ip| ip.is_ipv4())
}

async fn http_exchange(
    method: &str,
    url: &xray_proxy::go_url::Url,
    headers: &[(&str, String)],
    body: &[u8],
    deadline: Instant,
) -> Result<(u16, String), String> {
    if url.scheme != "http" {
        return Err(format!("unsupported URL scheme {:?}", url.scheme));
    }
    let host = url.hostname();
    let port = if url.port().is_empty() {
        80
    } else {
        url.port()
            .parse::<u16>()
            .map_err(|_| "invalid port".to_owned())?
    };
    let address = tokio::net::lookup_host((host, port))
        .await
        .map_err(|error| error.to_string())?
        .next()
        .ok_or_else(|| "no address".to_owned())?;
    let mut stream = tokio::time::timeout_at(deadline, TcpStream::connect(address))
        .await
        .map_err(|_| "connect timeout".to_owned())?
        .map_err(|error| error.to_string())?;
    let mut request = format!(
        "{method} {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: Go-http-client/1.1\r\nConnection: close\r\n",
        url.request_uri(),
        url.host
    );
    if !body.is_empty() {
        request.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    for (name, value) in headers {
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    request.push_str("\r\n");
    tokio::time::timeout_at(deadline, stream.write_all(request.as_bytes()))
        .await
        .map_err(|_| "write timeout".to_owned())?
        .map_err(|error| error.to_string())?;
    if !body.is_empty() {
        tokio::time::timeout_at(deadline, stream.write_all(body))
            .await
            .map_err(|_| "write timeout".to_owned())?
            .map_err(|error| error.to_string())?;
    }
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match tokio::time::timeout_at(deadline, stream.read(&mut buf)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(length)) => {
                raw.extend_from_slice(&buf[..length]);
                if raw.len() > MAX_HTTP_HEAD + MAX_HTTP_BODY {
                    return Err("response too large".to_owned());
                }
            }
            Ok(Err(error)) => return Err(error.to_string()),
            Err(_) => return Err("read timeout".to_owned()),
        }
    }
    let head_end = raw
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or_else(|| "missing response head".to_owned())?;
    let head = String::from_utf8_lossy(&raw[..head_end]).into_owned();
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| "invalid status line".to_owned())?;
    let body_bytes = if head.lines().any(|line| {
        line.split_once(':').is_some_and(|(name, value)| {
            name.eq_ignore_ascii_case("transfer-encoding")
                && value.to_ascii_lowercase().contains("chunked")
        })
    }) {
        decode_chunked(&raw[head_end + 4..]).unwrap_or_default()
    } else {
        raw[head_end + 4..].to_vec()
    };
    Ok((status, String::from_utf8_lossy(&body_bytes).into_owned()))
}

fn decode_chunked(mut input: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let line_end = input.windows(2).position(|window| window == b"\r\n")?;
        let size_text = std::str::from_utf8(&input[..line_end])
            .ok()?
            .split(';')
            .next()?
            .trim();
        let size = usize::from_str_radix(size_text, 16).ok()?;
        input = &input[line_end + 2..];
        if size == 0 {
            return Some(out);
        }
        if input.len() < size + 2 {
            return None;
        }
        out.extend_from_slice(&input[..size]);
        input = &input[size + 2..];
    }
}

fn header_value(response: &str, wanted: &str) -> Option<String> {
    response.lines().skip(1).find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.trim()
            .eq_ignore_ascii_case(wanted)
            .then(|| value.trim().to_owned())
    })
}

fn xml_tag(text: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}");
    let close = format!("</{tag}>");
    let start = text.find(&open)?;
    let after_name = start + open.len();
    let rest = &text[after_name..];
    let body_start = if rest.starts_with('>') {
        after_name + 1
    } else if let Some(end) = rest.find('>') {
        after_name + end + 1
    } else {
        return None;
    };
    let end = text[body_start..].find(&close)? + body_start;
    Some(unescape_xml(&text[body_start..end]))
}

fn escape_xml(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn unescape_xml(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut chars = value.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch != '&' {
            out.push(ch);
            continue;
        }
        let mut entity = String::new();
        for next in chars.by_ref() {
            if next == ';' {
                break;
            }
            entity.push(next);
        }
        match entity.as_str() {
            "amp" => out.push('&'),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            other => {
                if let Some(hex) = other
                    .strip_prefix("#x")
                    .or_else(|| other.strip_prefix("#X"))
                {
                    if let Ok(code) = u32::from_str_radix(hex, 16) {
                        if let Some(ch) = char::from_u32(code) {
                            out.push(ch);
                        }
                    }
                } else if let Some(decimal) = other.strip_prefix('#') {
                    if let Ok(code) = decimal.parse::<u32>() {
                        if let Some(ch) = char::from_u32(code) {
                            out.push(ch);
                        }
                    }
                } else {
                    out.push('&');
                    out.push_str(other);
                    out.push(';');
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use tokio::net::TcpListener;

    fn deadline() -> Instant {
        Instant::now() + Duration::from_secs(2)
    }

    #[tokio::test]
    async fn natpmp_maps_udp_and_reports_the_external_address() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = server.local_addr().unwrap().port();
        let requests = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
        let seen = Arc::clone(&requests);
        let task = tokio::spawn(async move {
            let mut buf = [0u8; 32];
            loop {
                let Ok((length, from)) = server.recv_from(&mut buf).await else {
                    return;
                };
                let request = buf[..length].to_vec();
                seen.lock().unwrap().push(request.clone());
                let response = match request.get(1) {
                    Some(0) => vec![0, 0x80, 0, 0, 0, 0, 0, 1, 203, 0, 113, 5],
                    Some(1) => {
                        let mut reply = vec![0, 0x81, 0, 0, 0, 0, 0, 2];
                        reply.extend_from_slice(&request[4..12]);
                        reply
                    }
                    _ => continue,
                };
                let _ = server.send_to(&response, from).await;
            }
        });
        let gateway = NatPmpGateway {
            gateway: Ipv4Addr::LOCALHOST,
            port: port as u16,
            ports: Mutex::new(HashMap::new()),
        };
        assert_eq!(
            gateway.external_address(deadline()).await.unwrap(),
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5))
        );
        let first = gateway
            .add_port_mapping(40000, Duration::from_secs(600), deadline())
            .await
            .unwrap();
        let second = gateway
            .add_port_mapping(40000, Duration::from_secs(600), deadline())
            .await
            .unwrap();
        assert_eq!(first, second);
        gateway.delete_port_mapping(40000).unwrap();
        assert!(gateway.ports.lock().unwrap().is_empty());
        let mapper = PortMapper {
            gateway: Gateway::NatPmp(gateway),
            internal_port: 40001,
            config: PortMapConfig {
                timeout: Duration::from_secs(2),
                lifetime: Duration::from_secs(600),
            },
            external: Mutex::new(None),
        };
        assert!(mapper.renew().await.unwrap());
        let external = mapper.external_addr().unwrap();
        assert_eq!(external.ip(), IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)));
        assert!(!mapper.renew().await.unwrap());
        mapper.close().await.unwrap();
        let seen = requests.lock().unwrap();
        assert!(seen.iter().any(|request| request[1] == 0));
        assert!(seen.iter().any(|request| request[1] == 1));
        task.abort();
    }

    async fn read_http(stream: &mut TcpStream) -> Option<(String, String)> {
        let mut data = Vec::new();
        let mut buf = [0u8; 1024];
        let head_end = loop {
            if let Some(end) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                break end;
            }
            let n = stream.read(&mut buf).await.ok()?;
            if n == 0 {
                return None;
            }
            data.extend_from_slice(&buf[..n]);
        };
        let head = String::from_utf8_lossy(&data[..head_end]).into_owned();
        let length = head
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse::<usize>().ok())
                    .flatten()
            })
            .unwrap_or(0);
        while data.len() < head_end + 4 + length {
            let n = stream.read(&mut buf).await.ok()?;
            if n == 0 {
                return None;
            }
            data.extend_from_slice(&buf[..n]);
        }
        Some((
            head,
            String::from_utf8_lossy(&data[head_end + 4..head_end + 4 + length]).into_owned(),
        ))
    }

    #[tokio::test]
    async fn upnp_soap_actions_map_and_remove_the_port() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let actions = Arc::new(Mutex::new(Vec::<String>::new()));
        let bodies = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen_actions = Arc::clone(&actions);
        let seen_bodies = Arc::clone(&bodies);
        let server = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                let actions = Arc::clone(&seen_actions);
                let bodies = Arc::clone(&seen_bodies);
                tokio::spawn(async move {
                    let Some((head, body)) = read_http(&mut stream).await else {
                        return;
                    };
                    let action = head
                        .lines()
                        .find_map(|line| {
                            let (name, value) = line.split_once(':')?;
                            name.eq_ignore_ascii_case("soapaction")
                                .then(|| value.trim().trim_matches('"').to_owned())
                        })
                        .unwrap_or_default();
                    let short = action.rsplit('#').next().unwrap_or("").to_owned();
                    actions.lock().unwrap().push(short.clone());
                    bodies.lock().unwrap().push(body);
                    let inner = match short.as_str() {
                        "GetExternalIPAddress" => {
                            "<NewExternalIPAddress>203.0.113.7</NewExternalIPAddress>"
                        }
                        "GetNATRSIPStatus" => "<NewNATEnabled>1</NewNATEnabled>",
                        _ => "",
                    };
                    let envelope = format!("<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body><u:{short}Response>{inner}</u:{short}Response></s:Body></s:Envelope>");
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{envelope}",
                        envelope.len()
                    );
                    let _ = stream.write_all(response.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        let url =
            xray_proxy::go_url::parse(&format!("http://127.0.0.1:{port}/ctl/IPConn")).unwrap();
        let gateway = UpnpGateway {
            service_type: "urn:schemas-upnp-org:service:WANIPConnection:1".to_owned(),
            control_url: url,
            gateway_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            kind: "UPNP (IG1-IP1)",
            ports: Mutex::new(HashMap::new()),
        };
        assert_eq!(
            gateway.external_address(deadline()).await.unwrap(),
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7))
        );
        let first = gateway
            .add_port_mapping(40000, Duration::from_secs(600), deadline())
            .await
            .unwrap();
        let second = gateway
            .add_port_mapping(40000, Duration::from_secs(600), deadline())
            .await
            .unwrap();
        assert_eq!(first, second);
        gateway
            .delete_port_mapping(40000, deadline())
            .await
            .unwrap();
        let actions = actions.lock().unwrap();
        assert_eq!(
            *actions,
            [
                "GetExternalIPAddress",
                "AddPortMapping",
                "AddPortMapping",
                "DeletePortMapping"
            ]
        );
        let add = bodies
            .lock()
            .unwrap()
            .iter()
            .find(|body| body.contains("AddPortMapping"))
            .unwrap()
            .clone();
        assert!(add.contains("<NewProtocol>UDP</NewProtocol>"));
        assert!(add.contains("<NewInternalPort>40000</NewInternalPort>"));
        assert!(add.contains("<NewInternalClient>127.0.0.1</NewInternalClient>"));
        assert!(add.contains("<NewLeaseDuration>600</NewLeaseDuration>"));
        assert!(
            add.contains("<NewPortMappingDescription>hysteria-realm</NewPortMappingDescription>")
        );
        server.abort();
    }

    #[tokio::test]
    async fn dropping_port_map_runtime_removes_the_upnp_mapping() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let actions = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen_actions = Arc::clone(&actions);
        let server = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                let Some((head, _)) = read_http(&mut stream).await else {
                    continue;
                };
                let action = head
                    .lines()
                    .find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        name.eq_ignore_ascii_case("soapaction")
                            .then(|| value.trim().trim_matches('"').to_owned())
                    })
                    .unwrap_or_default();
                let short = action.rsplit('#').next().unwrap_or("").to_owned();
                seen_actions.lock().unwrap().push(short.clone());
                let inner = match short.as_str() {
                    "GetExternalIPAddress" => {
                        "<NewExternalIPAddress>203.0.113.7</NewExternalIPAddress>"
                    }
                    "GetNATRSIPStatus" => "<NewNATEnabled>1</NewNATEnabled>",
                    _ => "",
                };
                let envelope = format!("<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body><u:{short}Response>{inner}</u:{short}Response></s:Body></s:Envelope>");
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{envelope}",
                    envelope.len()
                );
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });
        let url =
            xray_proxy::go_url::parse(&format!("http://127.0.0.1:{port}/ctl/IPConn")).unwrap();
        let gateway = UpnpGateway {
            service_type: "urn:schemas-upnp-org:service:WANIPConnection:1".to_owned(),
            control_url: url,
            gateway_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            kind: "UPNP (IG1-IP1)",
            ports: Mutex::new(HashMap::new()),
        };
        let mapper = PortMapper {
            gateway: Gateway::Upnp(Box::new(gateway)),
            internal_port: 40000,
            config: PortMapConfig {
                timeout: Duration::from_secs(2),
                lifetime: Duration::from_secs(600),
            },
            external: Mutex::new(None),
        };
        mapper.renew().await.unwrap();
        let runtime = crate::realm::PortMapRuntime::start(Arc::new(mapper));
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let udp = crate::realm::RealmUdp {
            socket,
            dual_stack: false,
            port_map: Mutex::new(Some(runtime)),
        };
        let (raw_socket, guard) = udp.into_std_guarded().unwrap();
        let guard = guard.expect("the UDP socket carries its port-map guard");
        let raw = {
            use quinn::Runtime as _;
            quinn::TokioRuntime.wrap_udp_socket(raw_socket).unwrap()
        };
        let wrapped = crate::realm::quic::guard_port_map(raw, Some(guard));
        drop(wrapped);
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if actions
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|action| action == "DeletePortMapping")
                {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("dropping the guard must send DeletePortMapping");
        assert!(actions
            .lock()
            .unwrap()
            .iter()
            .any(|action| action == "AddPortMapping"));
        server.abort();
    }

    #[tokio::test]
    async fn unusable_external_address_is_refused() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = server.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            let mut buf = [0u8; 32];
            while let Ok((length, from)) = server.recv_from(&mut buf).await {
                let response = match buf.get(1) {
                    Some(0) => vec![0, 0x80, 0, 0, 0, 0, 0, 1, 127, 0, 0, 1],
                    Some(1) => {
                        let mut reply = vec![0, 0x81, 0, 0, 0, 0, 0, 2];
                        reply.extend_from_slice(&buf[4..12]);
                        reply
                    }
                    _ => continue,
                };
                let _ = length;
                let _ = server.send_to(&response, from).await;
            }
        });
        let gateway = NatPmpGateway {
            gateway: Ipv4Addr::LOCALHOST,
            port: port as u16,
            ports: Mutex::new(HashMap::new()),
        };
        let mapper = PortMapper {
            gateway: Gateway::NatPmp(gateway),
            internal_port: 40000,
            config: PortMapConfig {
                timeout: Duration::from_secs(2),
                lifetime: Duration::from_secs(600),
            },
            external: Mutex::new(None),
        };
        let error = mapper.renew().await.unwrap_err();
        assert!(error.contains("unusable external address"), "{error}");
        task.abort();
    }
}
