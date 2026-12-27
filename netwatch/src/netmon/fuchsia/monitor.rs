//! Zircon/fdio implementation of the Fuchsia interface watcher.
//!
//! The Rust FIDL bindings for `fuchsia.net.interfaces` are only available
//! inside the Fuchsia tree, so this module speaks the wire format directly and
//! declares the few Zircon and fdio entry points it needs.

use std::{
    ffi::CStr,
    os::raw::c_void,
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use n0_error::stack_error;
use tokio::sync::mpsc;
use tracing::{debug, trace, warn};

use super::{
    super::actor::NetworkMessage, INITIAL_BACKOFF, get_watcher_request, next_backoff, next_txid,
    parse_watch_event, watch_request,
};

const STATE_SERVICE_PATH: &CStr = c"/svc/fuchsia.net.interfaces.State";

mod sys {
    use std::os::raw::{c_char, c_void};

    pub(super) type ZxHandle = u32;
    pub(super) type ZxStatus = i32;
    pub(super) type ZxSignals = u32;
    pub(super) type ZxTime = i64;

    pub(super) const ZX_OK: ZxStatus = 0;
    pub(super) const ZX_ERR_SHOULD_WAIT: ZxStatus = -22;
    pub(super) const ZX_ERR_PEER_CLOSED: ZxStatus = -24;
    pub(super) const ZX_CHANNEL_READABLE: ZxSignals = 1 << 0;
    pub(super) const ZX_CHANNEL_PEER_CLOSED: ZxSignals = 1 << 2;
    pub(super) const ZX_EVENT_SIGNALED: ZxSignals = 1 << 3;
    pub(super) const ZX_TIME_INFINITE: ZxTime = i64::MAX;
    pub(super) const ZX_CHANNEL_MAX_MSG_BYTES: usize = 65536;

    #[repr(C)]
    #[derive(Debug, Clone, Copy, Default)]
    pub(super) struct ZxWaitItem {
        pub handle: ZxHandle,
        pub waitfor: ZxSignals,
        pub pending: ZxSignals,
    }

    unsafe extern "C" {
        pub(super) fn zx_channel_create(
            options: u32,
            out0: *mut ZxHandle,
            out1: *mut ZxHandle,
        ) -> ZxStatus;
        pub(super) fn zx_channel_write(
            handle: ZxHandle,
            options: u32,
            bytes: *const c_void,
            num_bytes: u32,
            handles: *const ZxHandle,
            num_handles: u32,
        ) -> ZxStatus;
        pub(super) fn zx_channel_read(
            handle: ZxHandle,
            options: u32,
            bytes: *mut c_void,
            handles: *mut ZxHandle,
            num_bytes: u32,
            num_handles: u32,
            actual_bytes: *mut u32,
            actual_handles: *mut u32,
        ) -> ZxStatus;
        pub(super) fn zx_object_wait_many(
            items: *mut ZxWaitItem,
            num_items: usize,
            deadline: ZxTime,
        ) -> ZxStatus;
        pub(super) fn zx_event_create(options: u32, out: *mut ZxHandle) -> ZxStatus;
        pub(super) fn zx_object_signal(
            handle: ZxHandle,
            clear_mask: u32,
            set_mask: u32,
        ) -> ZxStatus;
        pub(super) fn zx_handle_close(handle: ZxHandle) -> ZxStatus;
        pub(super) fn fdio_service_connect(path: *const c_char, request: ZxHandle) -> ZxStatus;
    }
}

#[stack_error(derive, add_meta)]
pub struct Error;

/// Watches `fuchsia.net.interfaces.State` from a background thread.
#[derive(Debug)]
pub struct RouteMonitor {
    /// Kept alive so the actor's monitor channel stays open even if the
    /// watcher thread exits, matching the noop monitor's behavior.
    _sender: mpsc::Sender<NetworkMessage>,
    stop: Option<Arc<Stop>>,
    thread: Option<JoinHandle<()>>,
}

impl RouteMonitor {
    pub(crate) fn new(sender: mpsc::Sender<NetworkMessage>) -> Result<Self, Error> {
        let stop = match Stop::new() {
            Ok(stop) => Arc::new(stop),
            Err(status) => {
                warn!(
                    status,
                    "fuchsia: failed to create monitor shutdown event; running without interface change notifications"
                );
                return Ok(Self {
                    _sender: sender,
                    stop: None,
                    thread: None,
                });
            }
        };
        let thread_sender = sender.clone();
        let thread_stop = Arc::clone(&stop);
        match thread::Builder::new()
            .name("netwatch-fuchsia".into())
            .spawn(move || run(thread_sender, thread_stop))
        {
            Ok(thread) => Ok(Self {
                _sender: sender,
                stop: Some(stop),
                thread: Some(thread),
            }),
            Err(err) => {
                warn!(
                    error = %err,
                    "fuchsia: failed to spawn network monitor thread; running without interface change notifications"
                );
                Ok(Self {
                    _sender: sender,
                    stop: None,
                    thread: None,
                })
            }
        }
    }
}

impl Drop for RouteMonitor {
    fn drop(&mut self) {
        if let Some(thread) = self.thread.take() {
            if let Some(stop) = self.stop.take() {
                stop.stop();
            }
            let _ = thread.join();
        }
    }
}

fn run(sender: mpsc::Sender<NetworkMessage>, stop: Arc<Stop>) {
    let mut ever_worked = false;
    let mut backoff = INITIAL_BACKOFF;

    loop {
        if stop.is_stopped() || sender.is_closed() {
            return;
        }

        let mut connection_worked = false;
        match Connection::open() {
            Ok(mut connection) => {
                if let Err(reason) = watch(&mut connection, &sender, &stop, &mut connection_worked)
                {
                    trace!(reason, "fuchsia.net.interfaces watcher stopped");
                }
            }
            Err(reason) => {
                trace!(reason, "fuchsia.net.interfaces.State connection failed");
            }
        }

        if stop.is_stopped() || sender.is_closed() {
            return;
        }

        if connection_worked {
            ever_worked = true;
            backoff = INITIAL_BACKOFF;
        }
        if !ever_worked {
            warn!(
                "fuchsia.net.interfaces.State unavailable; running without interface change notifications"
            );
            return;
        }

        debug!(
            ?backoff,
            "fuchsia.net.interfaces.State watcher closed; reconnecting"
        );
        if stop.sleep(backoff) {
            return;
        }
        backoff = next_backoff(backoff);
    }
}

fn watch(
    connection: &mut Connection,
    sender: &mpsc::Sender<NetworkMessage>,
    stop: &Stop,
    connection_worked: &mut bool,
) -> Result<(), &'static str> {
    let mut buffer = vec![0u8; sys::ZX_CHANNEL_MAX_MSG_BYTES];
    let mut handles: [sys::ZxHandle; 8] = [0; 8];

    loop {
        if stop.is_stopped() {
            return Err("stopped");
        }

        let mut items = [
            sys::ZxWaitItem {
                handle: connection.watcher.raw(),
                waitfor: sys::ZX_CHANNEL_READABLE | sys::ZX_CHANNEL_PEER_CLOSED,
                pending: 0,
            },
            sys::ZxWaitItem {
                handle: stop.event.raw(),
                waitfor: sys::ZX_EVENT_SIGNALED,
                pending: 0,
            },
        ];
        let status = unsafe {
            sys::zx_object_wait_many(items.as_mut_ptr(), items.len(), sys::ZX_TIME_INFINITE)
        };
        if status != sys::ZX_OK {
            return Err("waiting on watcher channel failed");
        }
        if items[1].pending & sys::ZX_EVENT_SIGNALED != 0 || stop.is_stopped() {
            return Err("stopped");
        }
        if items[0].pending & sys::ZX_CHANNEL_READABLE == 0 {
            if items[0].pending & sys::ZX_CHANNEL_PEER_CLOSED != 0 {
                return Err("watcher channel peer closed");
            }
            continue;
        }

        // Drain all queued messages before waiting again.
        loop {
            let mut actual_bytes = 0u32;
            let mut actual_handles = 0u32;
            let status = unsafe {
                sys::zx_channel_read(
                    connection.watcher.raw(),
                    0,
                    buffer.as_mut_ptr().cast::<c_void>(),
                    handles.as_mut_ptr(),
                    buffer.len() as u32,
                    handles.len() as u32,
                    &mut actual_bytes,
                    &mut actual_handles,
                )
            };
            match status {
                sys::ZX_OK => {
                    for &handle in handles.iter().take(actual_handles as usize) {
                        unsafe {
                            sys::zx_handle_close(handle);
                        }
                    }
                    let event =
                        parse_watch_event(&buffer[..actual_bytes as usize], connection.txid)
                            .ok_or("invalid Watcher.Watch response")?;
                    *connection_worked = true;
                    if event.triggers_change() {
                        match sender.try_send(NetworkMessage::Change) {
                            Ok(()) => {}
                            Err(mpsc::error::TrySendError::Full(_)) => {
                                trace!("change notification channel full; coalescing notification");
                            }
                            Err(mpsc::error::TrySendError::Closed(_)) => {
                                return Err("change notification receiver closed");
                            }
                        }
                    }
                    connection.txid = next_txid(connection.txid);
                    connection.send_watch()?;
                }
                sys::ZX_ERR_SHOULD_WAIT => break,
                sys::ZX_ERR_PEER_CLOSED => return Err("watcher channel peer closed"),
                _ => return Err("reading from watcher channel failed"),
            }
        }
    }
}

#[derive(Debug)]
struct Connection {
    /// Kept open for the lifetime of the watcher connection; the one-way
    /// `State.GetWatcher` request has been written to it already.
    _state_channel: Handle,
    watcher: Handle,
    txid: u32,
}

impl Connection {
    fn open() -> Result<Self, &'static str> {
        let mut state_client = 0;
        let mut state_server = 0;
        let status = unsafe { sys::zx_channel_create(0, &mut state_client, &mut state_server) };
        if status != sys::ZX_OK {
            return Err("failed to create State channel");
        }
        let state_channel = Handle::new(state_client);

        // fdio_service_connect always consumes the request handle, even on failure.
        let status =
            unsafe { sys::fdio_service_connect(STATE_SERVICE_PATH.as_ptr(), state_server) };
        if status != sys::ZX_OK {
            return Err("failed to connect to fuchsia.net.interfaces.State");
        }

        let mut watcher_client = 0;
        let mut watcher_server = 0;
        let status = unsafe { sys::zx_channel_create(0, &mut watcher_client, &mut watcher_server) };
        if status != sys::ZX_OK {
            return Err("failed to create Watcher channel");
        }
        let watcher = Handle::new(watcher_client);

        let message = get_watcher_request();
        let send_handles = [watcher_server];
        // zx_channel_write always consumes the handles in the handle vector,
        // even when it fails.
        let status = unsafe {
            sys::zx_channel_write(
                state_channel.raw(),
                0,
                message.as_ptr().cast::<c_void>(),
                message.len() as u32,
                send_handles.as_ptr(),
                send_handles.len() as u32,
            )
        };
        if status != sys::ZX_OK {
            return Err("failed to send State.GetWatcher");
        }

        let connection = Connection {
            _state_channel: state_channel,
            watcher,
            txid: 1,
        };
        connection.send_watch()?;
        Ok(connection)
    }

    fn send_watch(&self) -> Result<(), &'static str> {
        let message = watch_request(self.txid);
        let status = unsafe {
            sys::zx_channel_write(
                self.watcher.raw(),
                0,
                message.as_ptr().cast::<c_void>(),
                message.len() as u32,
                std::ptr::null(),
                0,
            )
        };
        if status == sys::ZX_OK {
            Ok(())
        } else {
            Err("failed to send Watcher.Watch")
        }
    }
}

#[derive(Debug)]
struct Handle(sys::ZxHandle);

impl Handle {
    fn new(raw: sys::ZxHandle) -> Self {
        debug_assert_ne!(raw, 0);
        Self(raw)
    }

    fn raw(&self) -> sys::ZxHandle {
        self.0
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        if self.0 != 0 {
            unsafe {
                sys::zx_handle_close(self.0);
            }
        }
    }
}

#[derive(Debug)]
struct Stop {
    stopped: AtomicBool,
    event: Handle,
    lock: Mutex<()>,
    condvar: Condvar,
}

impl Stop {
    fn new() -> Result<Self, sys::ZxStatus> {
        let mut event = 0;
        let status = unsafe { sys::zx_event_create(0, &mut event) };
        if status != sys::ZX_OK {
            return Err(status);
        }
        Ok(Self {
            stopped: AtomicBool::new(false),
            event: Handle::new(event),
            lock: Mutex::new(()),
            condvar: Condvar::new(),
        })
    }

    fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::SeqCst)
    }

    fn stop(&self) {
        self.stopped.store(true, Ordering::SeqCst);
        let _ = unsafe { sys::zx_object_signal(self.event.raw(), 0, sys::ZX_EVENT_SIGNALED) };
        let _guard = self.lock.lock().unwrap_or_else(|err| err.into_inner());
        self.condvar.notify_all();
    }

    /// Sleeps for `duration`, returning `true` early if the monitor is stopped.
    fn sleep(&self, duration: Duration) -> bool {
        let deadline = Instant::now() + duration;
        let mut guard = self.lock.lock().unwrap_or_else(|err| err.into_inner());
        loop {
            if self.is_stopped() {
                return true;
            }
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                return self.is_stopped();
            };
            let (next_guard, result) = self
                .condvar
                .wait_timeout(guard, remaining)
                .unwrap_or_else(|err| err.into_inner());
            guard = next_guard;
            if result.timed_out() {
                return self.is_stopped();
            }
        }
    }
}
