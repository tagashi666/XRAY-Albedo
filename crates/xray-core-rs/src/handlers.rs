use super::*;
use std::sync::Weak;
use xray_config::InboundConfig;

type Socket = Arc<TcpListener>;

pub(super) struct Session {
    pub index: usize,
    pub config: Arc<CoreConfig>,
    pub router: Arc<OutboundRouter>,
    pub dns: dns::RuntimeDnsResolvers,
    pub auth: Weak<()>,
    pub lease: watch::Receiver<()>,
}

pub(super) struct Live {
    pub(super) lease: watch::Sender<()>,
    auth: Vec<Arc<()>>,
    config: Arc<CoreConfig>,
    pub(super) observer: Option<tokio::task::AbortHandle>,
    pub(super) router: Arc<OutboundRouter>,
    pub(super) dns: Option<dns::RuntimeDnsResolvers>,
    pub(super) listeners: Vec<Socket>,
}

impl Live {
    pub(super) fn new(config: Arc<CoreConfig>, router: Arc<OutboundRouter>) -> Self {
        Self {
            config,
            router,
            dns: None,
            lease: watch::Sender::new(()),
            auth: vec![],
            observer: None,
            listeners: vec![],
        }
    }

    fn proxies(&self) -> impl Iterator<Item = (&InboundConfig, &Socket)> {
        self.config
            .inbounds
            .iter()
            .filter(|i| proxy(i))
            .zip(&self.listeners)
    }

    pub(super) fn connection(&self, socket: &Weak<TcpListener>) -> Option<Session> {
        let ((index, _), _) = self
            .config
            .inbounds
            .iter()
            .enumerate()
            .filter(|(_, i)| proxy(i))
            .zip(&self.listeners)
            .find(|(_, s)| std::ptr::eq(Arc::as_ptr(s), socket.as_ptr()))?;
        Some(Session {
            index,
            config: self.config.clone(),
            router: self.router.clone(),
            dns: self.dns.clone()?,
            auth: Arc::downgrade(&self.auth[index]),
            lease: self.lease.subscribe(),
        })
    }
}

fn proxy(i: &InboundConfig) -> bool {
    matches!(
        i.protocol,
        InboundProtocol::Socks(_) | InboundProtocol::Http(_)
    )
}

pub(super) async fn bind(i: &InboundConfig) -> Result<Socket, CoreError> {
    refuse_unconsented_lan_listen(i)?;
    let socket = TcpListener::bind((i.listen.as_str(), i.port)).await?;
    if !i.allow_unauthenticated_lan && !socket.local_addr()?.ip().is_loopback() {
        return Err(CoreError::UnauthenticatedLanExposure);
    }
    Ok(Arc::new(socket))
}

impl Core {
    /// Snapshot of the graph currently used by new connections.
    pub fn live_outbound_graph(&self) -> Arc<OutboundGraph> {
        self.live.borrow().router.factory().graph_handle()
    }

    pub fn live_config(&self) -> Arc<CoreConfig> {
        self.live.borrow().config.clone()
    }

    pub fn live_bound_inbounds(&self) -> Vec<BoundInbound> {
        let mut result: Vec<_> = self
            .live
            .borrow()
            .proxies()
            .filter_map(|(i, s)| {
                Some(BoundInbound {
                    tag: i.tag.clone(),
                    addr: s.local_addr().ok()?,
                })
            })
            .collect();
        if let Some(runtime) = &self.runtime {
            result.extend_from_slice(&runtime.inbounds);
        }
        result
    }

    pub(super) fn update_live_routing(
        &self,
        routing: xray_config::RoutingConfig,
    ) -> Result<u64, CoreError> {
        let _publication = self.publication.lock().unwrap_or_else(|e| e.into_inner());
        let mut result = Err(CoreError::RoutingPolicyRevisionExhausted);
        self.live.send_if_modified(|live| {
            result = live.router.replace_routing_policy(routing.clone());
            if result.is_ok() {
                let current = &mut Arc::make_mut(&mut live.config).routing;
                current.rules = routing.rules;
                current.domain_strategy = routing.domain_strategy;
            }
            result.is_ok()
        });
        result
    }

    pub(super) fn install_listeners(
        &self,
        config: Arc<CoreConfig>,
        router: Arc<OutboundRouter>,
        dns: dns::RuntimeDnsResolvers,
        listeners: Vec<Socket>,
        tasks: &mut Vec<JoinHandle<()>>,
    ) {
        let added: Vec<_> = {
            let live = self.live.borrow();
            listeners
                .iter()
                .filter(|s| !live.listeners.iter().any(|old| Arc::ptr_eq(old, s)))
                .map(Arc::downgrade)
                .collect()
        };
        // One publication for graph, authentication and accepting sockets.
        // Tasks hold only weak socket references between accept polls.
        let observer = {
            let previous = self.live.borrow();
            if Arc::ptr_eq(&previous.router, &router) {
                previous.observer.clone()
            } else {
                if let Some(handle) = &previous.observer {
                    handle.abort();
                }
                self.start_observatory(&config, &router, &dns).map(|task| {
                    let handle = task.abort_handle();
                    tasks.push(task);
                    handle
                })
            }
        };
        let (lease, auth) = {
            let old = self.live.borrow();
            let lease = if Arc::ptr_eq(&old.router, &router) {
                old.lease.clone()
            } else {
                watch::Sender::new(())
            };
            // Revoke pending handshakes and future HTTP keep-alive requests
            // only when this listener's authentication or identity changed.
            let auth = config
                .inbounds
                .iter()
                .map(|inbound| {
                    if !Arc::ptr_eq(&old.router, &router) {
                        return Arc::new(());
                    }
                    old.config
                        .inbounds
                        .iter()
                        .zip(&old.auth)
                        .find_map(|(i, token)| (i == inbound).then(|| token.clone()))
                        .unwrap_or_default()
                })
                .collect();
            (lease, auth)
        };
        let retired = self.live.send_replace(Live {
            auth,
            lease,
            observer,
            config,
            router,
            dns: Some(dns),
            listeners,
        });
        let Live {
            lease,
            router,
            auth,
            listeners,
            ..
        } = retired;
        drop((auth, listeners));
        if !Arc::ptr_eq(&router, &self.live.borrow().router) {
            let mut shutdown = self.shutdown.subscribe();
            tasks.push(tokio::spawn(async move {
                tokio::select! {
                    _=lease.closed()=>{},
                    _=shutdown.changed()=>{},
                }
                router.factory().close_sessions();
                router.factory().join_sessions().await;
            }));
        }
        for socket in added {
            tasks.push(tokio::spawn(socks::serve_listener(
                socket,
                self.live.subscribe(),
                self.transport_dialer.clone(),
                self.runtime_logger.clone(),
                self.connection_registry.clone(),
                self.shutdown.subscribe(),
            )));
        }
    }

    /// Commit a complete SOCKS/HTTP handler configuration. Stage every new
    /// bind first so cancellation and binding failures leave the old set intact.
    pub async fn replace_handlers(&self, mut candidate: CoreConfig) -> Result<(), CoreError> {
        use CoreError::HandlerUpdate as Invalid;
        if self.state != CoreState::Running {
            return Err(Invalid("core is not running"));
        }
        let mut tasks = self.handler_tasks.lock().await;
        let old = self.live_config();
        if candidate.dns.tag.is_empty() {
            candidate.dns.tag.clone_from(&old.dns.tag);
        }
        if !old.inbounds.iter().chain(&candidate.inbounds).all(proxy)
            || !reverse::bridges(&old).is_empty()
            || !reverse::bridges(&candidate).is_empty()
        {
            return Err(Invalid(
                "only SOCKS and HTTP listener runtimes support handler updates",
            ));
        }
        if old.policy != candidate.policy
            || old.dns != candidate.dns
            || old.observatory != candidate.observatory
            || old.burst_observatory != candidate.burst_observatory
        {
            return Err(Invalid("non-handler configuration changed"));
        }
        let mut tags = std::collections::HashSet::new();
        for tag in candidate.inbounds.iter().filter_map(|i| i.tag.as_deref()) {
            if tag.trim().is_empty() || !tags.insert(tag) {
                return Err(Invalid("invalid or duplicate inbound tag"));
            }
        }
        for tag in old.inbounds.iter().filter_map(|i| i.tag.as_deref()) {
            if !tags.contains(tag)
                && candidate
                    .routing
                    .rules
                    .iter()
                    .any(|rule| rule.inbound_tags.iter().any(|t| t == tag))
            {
                return Err(Invalid("removed inbound is used by a routing rule"));
            }
        }
        tags.clear();
        if candidate.outbounds.is_empty() {
            return Err(Invalid("no outbound"));
        }
        for tag in candidate.outbounds.iter().filter_map(|i| i.tag.as_deref()) {
            if tag.trim().is_empty() || !tags.insert(tag) {
                return Err(Invalid("invalid or duplicate outbound tag"));
            }
        }
        if candidate
            .default_outbound_tag
            .as_deref()
            .is_some_and(|t| !tags.contains(t))
        {
            return Err(Invalid("unknown default outbound"));
        }
        let mut groups = std::collections::HashSet::new();
        for b in &candidate.routing.balancers {
            if b.tag.trim().is_empty()
                || !groups.insert(&b.tag)
                || b.fallback_tag.as_deref().is_some_and(|t| !tags.contains(t))
                || !b
                    .selectors
                    .iter()
                    .any(|p| tags.iter().any(|t| t.starts_with(p)))
            {
                return Err(Invalid("invalid balancer or missing candidate"));
            }
        }
        let changed = old.outbounds != candidate.outbounds
            || old.default_outbound_tag != candidate.default_outbound_tag
            || old.routing != candidate.routing;
        let config = Arc::new(candidate);
        let router = if changed {
            let revision = self
                .routing_policy_snapshot()
                .revision
                .checked_add(u64::from(old.routing != config.routing))
                .ok_or(CoreError::RoutingPolicyRevisionExhausted)?;
            Self::build_router(
                &config,
                &self.transport_dialer,
                self.tun_runtime_options,
                revision,
            )?
        } else {
            self.live.borrow().router.clone()
        };
        router.validate_routing_policy(&config.routing)?;
        let mut available: Vec<_> = self
            .live
            .borrow()
            .listeners
            .iter()
            .cloned()
            .map(Some)
            .collect();
        let mut listeners = Vec::new();
        for i in &config.inbounds {
            refuse_unconsented_lan_listen(i)?;
            let previous = old
                .inbounds
                .iter()
                .zip(&mut available)
                .find_map(|(prev, s)| {
                    if prev.listen == i.listen
                        && prev.port == i.port
                        && (i.port != 0 || prev.tag == i.tag)
                    {
                        s.take()
                    } else {
                        None
                    }
                });
            let socket = match previous {
                Some(s) => s,
                None => bind(i).await?,
            };
            if !i.allow_unauthenticated_lan && !socket.local_addr()?.ip().is_loopback() {
                return Err(CoreError::UnauthenticatedLanExposure);
            }
            listeners.push(socket);
        }
        drop(available);
        // No await after this point. Keep concurrent rule/selector updates
        // linearizable with the graph and listener publication.
        let _publication = self.publication.lock().unwrap_or_else(|e| e.into_inner());
        if !Arc::ptr_eq(&self.live_config(), &old) {
            return Err(Invalid("routing changed during handler update"));
        }
        if changed {
            router
                .selection()
                .inherit_health(self.live.borrow().router.selection());
            for group in self.outbound_selection_snapshot().groups {
                if let Some(tag) = group.override_tag {
                    // Keep a pin only if both its group and member still exist.
                    let _ = router.selection().set_override(&group.tag, &tag);
                }
            }
        }

        let dns = if changed {
            self.runtime_dns_resolvers(&config, &router, false)
        } else {
            self.live
                .borrow()
                .dns
                .clone()
                .ok_or(Invalid("missing runtime DNS"))?
        };
        tasks.retain(|t| !t.is_finished());
        self.install_listeners(config, router, dns, listeners, &mut tasks);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpStream,
    };

    async fn start() -> Core {
        let config = xray_config::parse_xray_json_legacy(
            r#"{
            "inbounds":[{"protocol":"socks","tag":"local","listen":"127.0.0.1","port":0}],
            "outbounds":[{"protocol":"freedom","tag":"direct"}]
        }"#,
        )
        .unwrap()
        .config;
        let mut core = Core::new(config).unwrap();
        core.start().await.unwrap();
        core
    }

    async fn greet(addr: SocketAddr, method: u8) -> TcpStream {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream.write_all(&[5, 2, 0, 2]).await.unwrap();
        let mut answer = [0; 2];
        stream.read_exact(&mut answer).await.unwrap();
        assert_eq!(answer, [5, method]);
        stream
    }

    #[tokio::test]
    async fn rejects_invalid_update_without_losing_listener() {
        let mut core = start().await;
        let original = core.live_config();
        let addr = core.inbound_addr(Some("local")).unwrap();
        let mut next = (*original).clone();
        next.inbounds.push(next.inbounds[0].clone());
        assert!(core.replace_handlers(next.clone()).await.is_err());
        next.inbounds[1].tag = Some("other".into());
        let busy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        next.inbounds[1].port = busy.local_addr().unwrap().port();
        assert!(core.replace_handlers(next.clone()).await.is_err());
        next.inbounds[1].port = 0;
        next.default_outbound_tag = Some("missing".into());
        assert!(core.replace_handlers(next).await.is_err());
        assert_eq!(core.live_config(), original);
        drop(greet(addr, 0).await);
        core.stop().await.unwrap();
    }

    #[tokio::test]
    async fn graph_reorder_preserves_health_and_selector_pin() {
        let mut core = start().await;
        let mut next = (*core.live_config()).clone();
        next.routing.balancers.push(xray_config::RoutingBalancer {
            tag: "choice".into(),
            selectors: vec!["direct".into()],
            strategy: Default::default(),
            fallback_tag: None,
        });
        core.replace_handlers(next.clone()).await.unwrap();
        core.set_outbound_selector_override("choice", "direct")
            .unwrap();
        {
            let live = core.live.borrow();
            let id = live.router.graph().node_for_tag("direct").unwrap();
            live.router.selection().record_health_success(
                id,
                std::time::Duration::from_millis(17),
                100,
            );
        }
        let mut extra = next.outbounds[0].clone();
        extra.tag = Some("extra".into());
        next.outbounds.insert(0, extra);
        core.replace_handlers(next).await.unwrap();
        let selection = core.outbound_selection_snapshot();
        assert_eq!(selection.groups[0].override_tag.as_deref(), Some("direct"));
        let health = core.outbound_health_snapshot();
        let direct = health
            .outbounds
            .iter()
            .find(|h| h.outbound_tag == "direct")
            .unwrap();
        assert_eq!(direct.delay_ms, Some(17));
        core.stop().await.unwrap();
    }

    #[tokio::test]
    async fn auth_changes_and_removal_preserve_existing_tunnel() {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let mut core = start().await;
            let addr = core.inbound_addr(Some("local")).unwrap();
            let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let [hi, lo] = target.local_addr().unwrap().port().to_be_bytes();
            let mut pending = greet(addr, 0).await;
            let mut tunnel = greet(addr, 0).await;
            tunnel
                .write_all(&[5, 1, 0, 1, 127, 0, 0, 1, hi, lo])
                .await
                .unwrap();
            let (mut peer, _) = target.accept().await.unwrap();
            let mut reply = [0; 10];
            tunnel.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply[1], 0);
            let mut next = (*core.live_config()).clone();
            let parsed = xray_config::parse_xray_json_legacy(
                r#"{
                "inbounds":[
                    {"protocol":"socks","tag":"local","listen":"127.0.0.1","port":0,
                     "settings":{"auth":"password","accounts":[{"user":"a","pass":"b"}]}},
                    {"protocol":"http","tag":"web","listen":"127.0.0.1","port":0,
                     "settings":{"accounts":[{"user":"u","pass":"p"}]}}
                ],
                "outbounds":[{"protocol":"blackhole","tag":"block"}]
            }"#,
            )
            .unwrap()
            .config;
            next.inbounds = parsed.inbounds;
            next.outbounds = parsed.outbounds;
            next.default_outbound_tag = parsed.default_outbound_tag;
            core.replace_handlers(next.clone()).await.unwrap();
            assert_eq!(core.inbound_addr(Some("local")), Some(addr));
            drop(greet(addr, 2).await);
            pending
                .write_all(&[5, 1, 0, 1, 127, 0, 0, 1, hi, lo])
                .await
                .unwrap();
            assert!(pending.read_u8().await.is_err());
            let web = core.inbound_addr(Some("web")).unwrap();
            let mut http = TcpStream::connect(web).await.unwrap();
            http.write_all(b"CONNECT 127.0.0.1:80 HTTP/1.1\r\nHost: 127.0.0.1:80\r\n\r\n")
                .await
                .unwrap();
            let mut status = [0; 12];
            http.read_exact(&mut status).await.unwrap();
            assert_eq!(&status, b"HTTP/1.1 407");
            next.inbounds.remove(0);
            core.replace_handlers(next).await.unwrap();
            assert_eq!(core.inbound_addr(Some("web")), Some(web));
            assert!(TcpStream::connect(addr).await.is_err());
            tunnel.write_all(b"ok").await.unwrap();
            let mut data = [0; 2];
            peer.read_exact(&mut data).await.unwrap();
            assert_eq!(&data, b"ok");
            core.stop().await.unwrap();
            assert!(TcpStream::connect(web).await.is_err());
        })
        .await
        .unwrap();
    }
}
