use std::future::{Future, poll_fn};
use std::pin::{Pin, pin};
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

pub type LocalFuture<'a, T> = Pin<Box<dyn Future<Output = T> + 'a>>;

pub(crate) async fn race<T>(first: impl Future<Output = T>, second: impl Future<Output = T>) -> T {
    let mut first = pin!(first);
    let mut second = pin!(second);
    poll_fn(|cx| match first.as_mut().poll(cx) {
        Poll::Ready(value) => Poll::Ready(value),
        Poll::Pending => second.as_mut().poll(cx),
    })
    .await
}

#[derive(Default)]
struct CancelState {
    cancelled: bool,
    wakers: Vec<Waker>,
}

#[derive(Default, Clone)]
pub(crate) struct Cancel(Arc<Mutex<CancelState>>);

fn lock(state: &Mutex<CancelState>) -> MutexGuard<'_, CancelState> {
    state
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

impl Cancel {
    pub(crate) fn cancel(&self) {
        let wakers = {
            let mut state = lock(&self.0);
            state.cancelled = true;
            std::mem::take(&mut state.wakers)
        };
        wakers.into_iter().for_each(Waker::wake);
    }

    pub(crate) fn is_cancelled(&self) -> bool {
        lock(&self.0).cancelled
    }

    pub(crate) fn cancelled(&self) -> Cancelled {
        Cancelled(self.clone())
    }
}

pub(crate) struct Cancelled(Cancel);

impl Future for Cancelled {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let mut state = lock(&self.0.0);
        if state.cancelled {
            return Poll::Ready(());
        }
        state.wakers.retain(|waker| !waker.will_wake(cx.waker()));
        state.wakers.push(cx.waker().clone());
        Poll::Pending
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) async fn sleep(duration: Duration) {
    let (done, elapsed) = tokio::sync::oneshot::channel::<()>();
    let (_keep, dropped) = std::sync::mpsc::channel::<()>();
    std::thread::spawn(move || {
        if let Err(std::sync::mpsc::RecvTimeoutError::Timeout) = dropped.recv_timeout(duration) {
            let _ = done.send(());
        }
    });
    let _ = elapsed.await;
}

#[cfg(target_arch = "wasm32")]
pub(crate) async fn sleep(duration: Duration) {
    let promise = js_sys::Promise::new(&mut |resolve, _reject| {
        let millis = duration.as_millis().min(i32::MAX as u128) as i32;
        match web_sys::window() {
            Some(window) => {
                let _ =
                    window.set_timeout_with_callback_and_timeout_and_arguments_0(&resolve, millis);
            }
            None => {
                let global = js_sys::global();
                let timer =
                    js_sys::Reflect::get(&global, &"setTimeout".into()).map(js_sys::Function::from);
                if let Ok(timer) = timer {
                    let _ = timer.call2(&global, &resolve, &millis.into());
                }
            }
        }
    });
    let _ = wasm_bindgen_futures::JsFuture::from(promise).await;
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) async fn off_thread<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> Option<T> {
    let (done, result) = tokio::sync::oneshot::channel();
    std::thread::spawn(move || {
        let _ = done.send(work());
    });
    result.await.ok()
}

#[cfg(target_arch = "wasm32")]
pub(crate) async fn off_thread<T>(work: impl FnOnce() -> T) -> Option<T> {
    Some(work())
}
