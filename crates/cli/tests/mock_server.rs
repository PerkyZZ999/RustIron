//! W974: a mock coordinator thread that stops when the test joins it.
//!
//! The mock servers used to wait for several idle seconds before returning, so
//! that a late extra poll would still be counted. The CLI waits for each reply
//! before it exits, so once its process has finished every poll it made has
//! been accepted. Joining after that sets the stop flag, and the thread returns
//! at its next idle check. The idle limit stays as a guard against a hang.

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
};

pub(crate) struct Server<T> {
    handle: JoinHandle<T>,
    stop: Arc<AtomicBool>,
}

impl<T: Send + 'static> Server<T> {
    /// Runs `body` on a thread. `body` returns when the flag it gets is set
    /// and no connection is waiting.
    pub(crate) fn spawn(body: impl FnOnce(Arc<AtomicBool>) -> T + Send + 'static) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        Self {
            handle: thread::spawn(move || body(flag)),
            stop,
        }
    }

    /// Call only after the CLI process has exited.
    pub(crate) fn join(self) -> thread::Result<T> {
        self.stop.store(true, Ordering::Release);
        self.handle.join()
    }
}

/// True once the test has joined the server.
pub(crate) fn stopped(stop: &AtomicBool) -> bool {
    stop.load(Ordering::Acquire)
}
