use core::fmt;
use managed::ManagedSlice;

use super::socket_meta::Meta;
use crate::socket::{AnySocket, Socket};

/// Opaque struct with space for storing one socket.
///
/// This is public so you can use it to allocate space for storing
/// sockets when creating an Interface.
#[derive(Debug, Default)]
pub struct SocketStorage<'a> {
    inner: Option<Item<'a>>,
}

impl<'a> SocketStorage<'a> {
    pub const EMPTY: Self = Self { inner: None };
}

/// An item of a socket set.
#[derive(Debug)]
pub(crate) struct Item<'a> {
    pub(crate) meta: Meta,
    pub(crate) socket: Socket<'a>,
    #[cfg(all(feature = "alloc", feature = "socket-tcp"))]
    pub(crate) tcp_idle: bool,
}

/// A handle, identifying a socket in an Interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct SocketHandle(usize);

impl fmt::Display for SocketHandle {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "#{}", self.0)
    }
}

/// An extensible set of sockets.
///
/// The lifetime `'a` is used when storing a `Socket<'a>`.  If you're using
/// owned buffers for your sockets (passed in as `Vec`s) you can use
/// `SocketSet<'static>`.
#[derive(Debug)]
pub struct SocketSet<'a> {
    sockets: ManagedSlice<'a, SocketStorage<'a>>,
    #[cfg(all(feature = "alloc", feature = "socket-tcp"))]
    tcp_hints: Option<alloc::boxed::Box<[u16; 512]>>,
}

impl<'a> SocketSet<'a> {
    /// Create a socket set using the provided storage.
    pub fn new<SocketsT>(sockets: SocketsT) -> SocketSet<'a>
    where
        SocketsT: Into<ManagedSlice<'a, SocketStorage<'a>>>,
    {
        let sockets = sockets.into();
        SocketSet {
            sockets,
            #[cfg(all(feature = "alloc", feature = "socket-tcp"))]
            tcp_hints: None,
        }
    }

    /// Optimize an IP-only TUN with fixed addresses, one socket per TCP
    /// tuple. An exact match takes precedence over a listening socket.
    /// All changes to sockets must go through this set. Only sockets with
    /// no scheduled timer can sleep until ingress or mutable access.
    #[cfg(all(feature = "alloc", feature = "socket-tcp"))]
    pub fn enable_tun_tcp_cache(&mut self) {
        self.tcp_hints = Some(alloc::boxed::Box::new([u16::MAX; 512]));
        for item in self.items_mut() {
            item.tcp_idle = false;
        }
    }

    #[cfg(all(feature = "alloc", feature = "socket-tcp"))]
    pub(crate) fn tun_tcp_cache(&self) -> bool {
        self.tcp_hints.is_some()
    }

    #[cfg(all(feature = "alloc", feature = "socket-tcp"))]
    pub(crate) fn matching_tcp(
        &mut self,
        port: u16,
        mut accepts: impl FnMut(&crate::socket::tcp::Socket<'a>) -> bool,
    ) -> Option<&mut crate::socket::tcp::Socket<'a>> {
        use crate::socket::tcp::Socket as Tcp;
        let slot = port as usize % 512;
        // A hint carries no authority: collisions, stale handles and reused
        // ports must all pass the normal address, port and state checks.
        let hit = self.tcp_hints.as_ref().and_then(|hints| {
            let hint = hints[slot];
            if hint == u16::MAX {
                return None;
            }
            let index = hint as usize;
            let item = self.sockets.get(index)?.inner.as_ref()?;
            let tcp = Tcp::downcast(&item.socket)?;
            (!tcp.is_listening() && accepts(tcp)).then_some(index)
        });
        let index = match hit {
            Some(i) => i,
            None => {
                // A just-created listener can occupy a lower, recycled
                // slot. A retransmitted SYN still belongs to the socket
                // with the exact tuple. Keep ordinary ordering off TUN.
                let mut listener = None;
                let cache = self.tcp_hints.is_some();
                let i = self
                    .sockets
                    .iter()
                    .enumerate()
                    .find_map(|(index, entry)| {
                        let tcp = Tcp::downcast(&entry.inner.as_ref()?.socket)?;
                        if !accepts(tcp) {
                            return None;
                        }
                        if cache && tcp.is_listening() {
                            listener.get_or_insert(index);
                            return None;
                        }
                        Some(index)
                    })
                    .or(listener)?;
                if let Some(hints) = &mut self.tcp_hints {
                    hints[slot] = u16::try_from(i).unwrap_or(u16::MAX);
                }
                i
            }
        };
        Some(self.get_mut(SocketHandle(index)))
    }

    /// Add a socket to the set, and return its handle.
    ///
    /// # Panics
    /// This function panics if the storage is fixed-size (not a `Vec`) and is full.
    pub fn add<T: AnySocket<'a>>(&mut self, socket: T) -> SocketHandle {
        fn put<'a>(index: usize, slot: &mut SocketStorage<'a>, socket: Socket<'a>) -> SocketHandle {
            net_trace!("[{}]: adding", index);
            let handle = SocketHandle(index);
            let mut meta = Meta::default();
            meta.handle = handle;
            *slot = SocketStorage {
                inner: Some(Item {
                    meta,
                    socket,
                    #[cfg(all(feature = "alloc", feature = "socket-tcp"))]
                    tcp_idle: false,
                }),
            };
            handle
        }

        let socket = socket.upcast();

        for (index, slot) in self.sockets.iter_mut().enumerate() {
            if slot.inner.is_none() {
                return put(index, slot, socket);
            }
        }

        match &mut self.sockets {
            ManagedSlice::Borrowed(_) => panic!("adding a socket to a full SocketSet"),
            #[cfg(feature = "alloc")]
            ManagedSlice::Owned(sockets) => {
                sockets.push(SocketStorage { inner: None });
                let index = sockets.len() - 1;
                put(index, &mut sockets[index], socket)
            }
        }
    }

    /// Get a socket from the set by its handle, as mutable.
    ///
    /// # Panics
    /// This function may panic if the handle does not belong to this socket set
    /// or the socket has the wrong type.
    pub fn get<T: AnySocket<'a>>(&self, handle: SocketHandle) -> &T {
        match self.sockets[handle.0].inner.as_ref() {
            Some(item) => {
                T::downcast(&item.socket).expect("handle refers to a socket of a wrong type")
            }
            None => panic!("handle does not refer to a valid socket"),
        }
    }

    /// Get a mutable socket from the set by its handle, as mutable.
    ///
    /// # Panics
    /// This function may panic if the handle does not belong to this socket set
    /// or the socket has the wrong type.
    pub fn get_mut<T: AnySocket<'a>>(&mut self, handle: SocketHandle) -> &mut T {
        match self.sockets[handle.0].inner.as_mut() {
            Some(item) => {
                #[cfg(all(feature = "alloc", feature = "socket-tcp"))]
                {
                    item.tcp_idle = false;
                }
                T::downcast_mut(&mut item.socket)
                    .expect("handle refers to a socket of a wrong type")
            }
            None => panic!("handle does not refer to a valid socket"),
        }
    }

    /// Remove a socket from the set, without changing its state.
    ///
    /// # Panics
    /// This function may panic if the handle does not belong to this socket set.
    pub fn remove(&mut self, handle: SocketHandle) -> Socket<'a> {
        net_trace!("[{}]: removing", handle.0);
        match self.sockets[handle.0].inner.take() {
            Some(item) => item.socket,
            None => panic!("handle does not refer to a valid socket"),
        }
    }

    /// Get an iterator to the inner sockets.
    pub fn iter(&self) -> impl Iterator<Item = (SocketHandle, &Socket<'a>)> {
        self.items().map(|i| (i.meta.handle, &i.socket))
    }

    /// Get a mutable iterator to the inner sockets.
    pub fn iter_mut(&mut self) -> impl Iterator<Item = (SocketHandle, &mut Socket<'a>)> {
        self.items_mut().map(|i| {
            #[cfg(all(feature = "alloc", feature = "socket-tcp"))]
            {
                i.tcp_idle = false;
            }
            (i.meta.handle, &mut i.socket)
        })
    }

    /// Iterate every socket in this set.
    pub(crate) fn items(&self) -> impl Iterator<Item = &Item<'a>> + '_ {
        self.sockets.iter().filter_map(|x| x.inner.as_ref())
    }

    /// Iterate every socket in this set.
    pub(crate) fn items_mut(&mut self) -> impl Iterator<Item = &mut Item<'a>> + '_ {
        self.sockets.iter_mut().filter_map(|x| x.inner.as_mut())
    }

    /// Visit every occupied storage slot once, starting at a resumable index.
    pub(crate) fn items_mut_from(
        &mut self,
        start: usize,
    ) -> impl Iterator<Item = (usize, &mut Item<'a>)> + '_ {
        let start = start % self.sockets.len().max(1);
        let (before, after) = self.sockets.split_at_mut(start);
        after
            .iter_mut()
            .enumerate()
            .map(move |(index, slot)| (start + index, slot))
            .chain(before.iter_mut().enumerate())
            .filter_map(|(index, slot)| slot.inner.as_mut().map(|item| (index, item)))
    }
}
