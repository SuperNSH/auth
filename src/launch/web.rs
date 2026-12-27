use super::wait;
use crate::error::AuthError;
use std::cell::RefCell;
use std::rc::Rc;
use std::time::Duration;
use tokio::sync::oneshot;
use url::Url;
use wasm_bindgen::JsCast;
use wasm_bindgen::closure::Closure;
use web_sys::{BroadcastChannel, MessageEvent, Window};

const CHANNEL: &str = "nsh-auth";
const POLL: Duration = Duration::from_millis(250);
const SEVERED_WITHIN_MS: f64 = 3_000.0;
const CLOSED_GRACE: Duration = Duration::from_millis(500);

type Sender = Rc<RefCell<Option<oneshot::Sender<String>>>>;

fn answers(href: &str, redirect: &Url, state: &str) -> bool {
    Url::parse(href).is_ok_and(|url| {
        url.origin() == redirect.origin()
            && url.path() == redirect.path()
            && super::state_of(href).as_deref() == Some(state)
    })
}

fn deliver(sender: &Sender, href: String) {
    if let Some(sender) = sender.borrow_mut().take() {
        let _ = sender.send(href);
    }
}

struct Listeners {
    window: Window,
    channel: Option<BroadcastChannel>,
    on_channel: Closure<dyn FnMut(MessageEvent)>,
    on_message: Closure<dyn FnMut(MessageEvent)>,
}

impl Listeners {
    fn new(window: Window, redirect: Url, state: String, sender: Sender) -> Self {
        let accept = Rc::new(move |data: wasm_bindgen::JsValue| {
            if let Some(href) = data.as_string()
                && answers(&href, &redirect, &state)
            {
                deliver(&sender, href);
            }
        });
        let channel_accept = Rc::clone(&accept);
        let on_channel = Closure::<dyn FnMut(MessageEvent)>::new(move |event: MessageEvent| {
            channel_accept(event.data());
        });
        let origin = window.location().origin().unwrap_or_default();
        let on_message = Closure::<dyn FnMut(MessageEvent)>::new(move |event: MessageEvent| {
            if event.origin() == origin {
                accept(event.data());
            }
        });
        let channel = BroadcastChannel::new(CHANNEL).ok();
        if let Some(channel) = &channel {
            channel.set_onmessage(Some(on_channel.as_ref().unchecked_ref()));
        }
        let _ =
            window.add_event_listener_with_callback("message", on_message.as_ref().unchecked_ref());
        Self {
            window,
            channel,
            on_channel,
            on_message,
        }
    }
}

impl Drop for Listeners {
    fn drop(&mut self) {
        if let Some(channel) = &self.channel {
            channel.set_onmessage(None);
            channel.close();
        }
        let _ = self.window.remove_event_listener_with_callback(
            "message",
            self.on_message.as_ref().unchecked_ref(),
        );
        let _ = &self.on_channel;
    }
}

struct Popup(Window);

impl Drop for Popup {
    fn drop(&mut self) {
        let _ = self.0.close();
    }
}

pub(crate) async fn popup(
    url: String,
    redirect_uri: String,
    state: String,
) -> Result<String, AuthError> {
    let redirect = Url::parse(&redirect_uri)
        .map_err(|e| AuthError::Unknown(format!("redirect_uri is not a URL: {e}")))?;
    let window = web_sys::window().ok_or(AuthError::NoLauncher)?;
    let (sender, mut received) = oneshot::channel();
    let sender: Sender = Rc::new(RefCell::new(Some(sender)));
    let _listeners = Listeners::new(
        window.clone(),
        redirect.clone(),
        state.clone(),
        Rc::clone(&sender),
    );
    let popup = window
        .open_with_url_and_target_and_features(&url, "nsh-auth", "popup,width=500,height=700")
        .ok()
        .flatten()
        .map(Popup)
        .ok_or(AuthError::NoLauncher)?;
    let opened = js_sys::Date::now();
    let mut severed = false;
    loop {
        let message = async { (&mut received).await.ok() };
        let tick = async {
            wait::sleep(POLL).await;
            None
        };
        if let Some(href) = wait::race(message, tick).await {
            return Ok(href);
        }
        if severed {
            continue;
        }
        if let Ok(href) = popup.0.location().href()
            && answers(&href, &redirect, &state)
        {
            return Ok(href);
        }
        if popup.0.closed().unwrap_or(true) {
            if js_sys::Date::now() - opened < SEVERED_WITHIN_MS {
                severed = true;
                continue;
            }
            wait::sleep(CLOSED_GRACE).await;
            return received.try_recv().map_err(|_| AuthError::AccessDenied);
        }
    }
}
