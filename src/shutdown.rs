//! Register shutdown signals before advertising readiness.
#[cfg(unix)]
mod imp {
    use tokio::signal::unix::{Signal, SignalKind, signal};
    pub(crate) struct Signals {
        interrupt: Signal,
        terminate: Signal,
    }
    impl Signals {
        pub(crate) fn new() -> std::io::Result<Self> {
            Ok(Self {
                interrupt: signal(SignalKind::interrupt())?,
                terminate: signal(SignalKind::terminate())?,
            })
        }
        pub(crate) async fn wait(&mut self) {
            tokio::select! { _ = self.interrupt.recv() => {}, _ = self.terminate.recv() => {} }
        }
    }
}

#[cfg(not(unix))]
mod imp {
    pub(crate) struct Signals;
    impl Signals {
        pub(crate) fn new() -> std::io::Result<Self> {
            Ok(Self)
        }
        pub(crate) async fn wait(&mut self) {
            let _ = tokio::signal::ctrl_c().await;
        }
    }
}

pub(crate) use imp::Signals;
