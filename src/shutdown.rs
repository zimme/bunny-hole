//! Register both signals before advertising readiness.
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
        tokio::select! { _=self.interrupt.recv()=>{},_=self.terminate.recv()=>{} }
    }
}
