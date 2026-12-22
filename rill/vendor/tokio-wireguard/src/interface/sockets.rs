use std::sync::Arc;

use parking_lot::{ArcMutexGuard, RawMutex};
use smoltcp::{
    iface::{SocketHandle, SocketSet},
    socket::{tcp, udp, Socket},
};

pub struct Sockets {
    set: SocketSet<'static>,
    tcp: SocketsInner<tcp::Socket<'static>>,
    udp: SocketsInner<udp::Socket<'static>>,
}

impl Sockets {
    pub fn new() -> Self {
        Self {
            set: SocketSet::new(Vec::new()),
            tcp: SocketsInner::new(),
            udp: SocketsInner::new(),
        }
    }

    pub fn register_tcp(&mut self, socket: crate::Shared<tcp::Socket<'static>>) {
        self.tcp.register(socket);
    }

    pub fn register_udp(&mut self, socket: crate::Shared<udp::Socket<'static>>) {
        self.udp.register(socket);
    }

    pub fn close(&mut self) {
        self.tcp.close();
        self.udp.close();
    }

    pub fn with<T>(&mut self, f: impl FnOnce(&mut SocketSet) -> T) -> T {
        let Self { set, tcp, udp } = self;

        tcp.lock(set);
        udp.lock(set);
        let result = f(set);

        tcp.unlock(set);
        udp.unlock(set);
        result
    }
}

impl Drop for Sockets {
    fn drop(&mut self) {
        // Even a cancelled driver may leave stream handles behind. Their Arcs
        // must not keep unreachable rings (or budget credit) alive.
        self.tcp.guards.clear();
        for slot in &self.tcp.sockets {
            slot.lock().take();
        }
    }
}

struct SocketsInner<T> {
    sockets: Vec<crate::Shared<T>>,
    guards: Vec<(SocketHandle, ArcMutexGuard<RawMutex, Option<T>>)>,
}

impl<T> SocketsInner<T> {
    const fn new() -> Self {
        Self {
            sockets: Vec::new(),
            guards: Vec::new(),
        }
    }

    fn register(&mut self, socket: crate::Shared<T>) {
        // A unique Arc may still hold a final UDP datagram or TCP reset.
        // Reuse only slots already retired by unlock after a stack poll.
        let vacant = self
            .sockets
            .iter_mut()
            .find_map(|slot| Arc::get_mut(slot)?.get_mut().is_none().then_some(slot));
        if let Some(slot) = vacant {
            *slot = socket;
        } else {
            self.sockets.push(socket);
        }
    }
}

impl SocketsInner<tcp::Socket<'static>> {
    fn close(&mut self) {
        for socket in &mut self.sockets {
            if let Some(socket) = &mut *socket.lock() {
                socket.abort();
            }
        }
    }

    fn lock(&mut self, set: &mut SocketSet<'static>) {
        let Self { sockets, guards } = self;

        for socket in sockets {
            let mut guard = socket.lock_arc();
            if let Some(mut socket) = guard.take() {
                if Arc::strong_count(ArcMutexGuard::mutex(&guard)) == 2 {
                    socket.abort();
                }
                guards.push((set.add(socket), guard));
            }
        }
    }

    fn unlock(&mut self, set: &mut SocketSet<'static>) {
        let Self { guards, .. } = self;

        let now = std::time::Instant::now();
        while let Some((handle, mut guard)) = guards.pop() {
            if let Socket::Tcp(mut socket) = set.remove(handle) {
                if let (tcp::State::Closed, None) = (socket.state(), socket.local_endpoint()) {
                    if Arc::strong_count(ArcMutexGuard::mutex(&guard)) > 2 && socket.retain_eof() {
                        guard.replace(socket);
                    }
                    continue;
                }
                socket.reclaim_idle(now);
                guard.replace(socket);
            }
        }
    }
}

impl SocketsInner<udp::Socket<'static>> {
    fn close(&mut self) {
        for socket in &mut self.sockets {
            if let Some(socket) = &mut *socket.lock() {
                socket.close();
            }
        }
    }

    fn lock(&mut self, set: &mut SocketSet<'static>) {
        let Self { sockets, guards } = self;

        for socket in sockets {
            let mut guard = socket.lock_arc();
            if let Some(socket) = guard.take() {
                guards.push((set.add(socket), guard));
            }
        }
    }

    fn unlock(&mut self, set: &mut SocketSet<'static>) {
        let Self { guards, .. } = self;

        while let Some((handle, mut guard)) = guards.pop() {
            if let Socket::Udp(socket) = set.remove(handle) {
                if Arc::strong_count(ArcMutexGuard::mutex(&guard)) == 2 {
                    continue;
                }
                guard.replace(socket);
            }
        }
    }
}
