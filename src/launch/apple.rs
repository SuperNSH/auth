use super::NativeCredential;
use crate::error::AuthError;
use block2::RcBlock;
use dispatch2::DispatchQueue;
use objc2::rc::Retained;
use objc2::runtime::{AnyObject, ProtocolObject};
use objc2::{
    AllocAnyThread, DefinedClass, MainThreadMarker, MainThreadOnly, define_class, msg_send,
};
use objc2_authentication_services::{
    ASAuthorization, ASAuthorizationAppleIDCredential, ASAuthorizationAppleIDProvider,
    ASAuthorizationController, ASAuthorizationControllerDelegate,
    ASAuthorizationControllerPresentationContextProviding, ASAuthorizationError,
    ASAuthorizationErrorDomain, ASAuthorizationRequest, ASAuthorizationScopeEmail,
    ASAuthorizationScopeFullName, ASWebAuthenticationPresentationContextProviding,
    ASWebAuthenticationSession, ASWebAuthenticationSessionErrorCode,
    ASWebAuthenticationSessionErrorDomain,
};
use objc2_foundation::{NSArray, NSData, NSError, NSObject, NSObjectProtocol, NSString, NSURL};
use sha2::{Digest, Sha256};
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::sync::oneshot;

#[cfg(target_os = "macos")]
type Window = objc2_app_kit::NSWindow;
#[cfg(target_os = "ios")]
type Window = objc2_ui_kit::UIWindow;

type Answer<T> = Cell<Option<oneshot::Sender<Result<T, AuthError>>>>;

#[cfg(target_os = "macos")]
fn front_window(mtm: MainThreadMarker) -> Option<Retained<Window>> {
    let app = objc2_app_kit::NSApplication::sharedApplication(mtm);
    app.keyWindow()
        .or_else(|| app.mainWindow())
        .or_else(|| app.windows().firstObject())
}

#[cfg(target_os = "ios")]
fn front_window(mtm: MainThreadMarker) -> Option<Retained<Window>> {
    let app = objc2_ui_kit::UIApplication::sharedApplication(mtm);
    let mut first = None;
    for scene in app.connectedScenes().allObjects() {
        let Ok(scene) = scene.downcast::<objc2_ui_kit::UIWindowScene>() else {
            continue;
        };
        for window in scene.windows() {
            if window.isKeyWindow() {
                return Some(window);
            }
            first.get_or_insert(window);
        }
    }
    first
}

define_class!(
    // SAFETY: NSObject has no subclassing requirements and Presenter does not implement Drop.
    #[unsafe(super(NSObject))]
    #[thread_kind = MainThreadOnly]
    #[name = "NshAuthPresenter"]
    #[ivars = Retained<Window>]
    struct Presenter;

    // SAFETY: NSObjectProtocol has no safety requirements.
    unsafe impl NSObjectProtocol for Presenter {}

    // SAFETY: the method has the signature AuthenticationServices declares.
    unsafe impl ASWebAuthenticationPresentationContextProviding for Presenter {
        #[unsafe(method_id(presentationAnchorForWebAuthenticationSession:))]
        fn web_anchor(&self, _session: &ASWebAuthenticationSession) -> Retained<Window> {
            self.ivars().clone()
        }
    }

    // SAFETY: the method has the signature AuthenticationServices declares.
    unsafe impl ASAuthorizationControllerPresentationContextProviding for Presenter {
        #[unsafe(method_id(presentationAnchorForAuthorizationController:))]
        fn apple_anchor(&self, _controller: &ASAuthorizationController) -> Retained<Window> {
            self.ivars().clone()
        }
    }
);

impl Presenter {
    fn new(mtm: MainThreadMarker) -> Option<Retained<Self>> {
        let this = Self::alloc(mtm).set_ivars(front_window(mtm)?);
        // SAFETY: NSObject's init takes no arguments and returns the object.
        Some(unsafe { msg_send![super(this), init] })
    }
}

struct AppleIvars {
    id: u64,
    answer: Answer<Option<NativeCredential>>,
}

define_class!(
    // SAFETY: NSObject has no subclassing requirements and AppleDelegate does not implement Drop.
    #[unsafe(super(NSObject))]
    #[thread_kind = MainThreadOnly]
    #[name = "NshAuthAppleDelegate"]
    #[ivars = AppleIvars]
    struct AppleDelegate;

    // SAFETY: NSObjectProtocol has no safety requirements.
    unsafe impl NSObjectProtocol for AppleDelegate {}

    // SAFETY: both methods have the signatures AuthenticationServices declares.
    unsafe impl ASAuthorizationControllerDelegate for AppleDelegate {
        #[unsafe(method(authorizationController:didCompleteWithAuthorization:))]
        fn completed(
            &self,
            _controller: &ASAuthorizationController,
            authorization: &ASAuthorization,
        ) {
            self.finish(credential_of(authorization).map(Some));
        }

        #[unsafe(method(authorizationController:didCompleteWithError:))]
        fn failed(&self, _controller: &ASAuthorizationController, error: &NSError) {
            self.finish(apple_failure(error));
        }
    }
);

impl AppleDelegate {
    fn new(mtm: MainThreadMarker, ivars: AppleIvars) -> Retained<Self> {
        let this = Self::alloc(mtm).set_ivars(ivars);
        // SAFETY: NSObject's init takes no arguments and returns the object.
        unsafe { msg_send![super(this), init] }
    }

    fn finish(&self, result: Result<Option<NativeCredential>, AuthError>) {
        if let Some(answer) = self.ivars().answer.take() {
            let _ = answer.send(result);
        }
        forget(self.ivars().id);
    }
}

fn text(data: Option<Retained<NSData>>) -> Option<String> {
    String::from_utf8(data?.to_vec()).ok()
}

fn credential_of(authorization: &ASAuthorization) -> Result<NativeCredential, AuthError> {
    // SAFETY: the credential of a completed authorization is a live Objective-C object.
    let credential = unsafe { authorization.credential() };
    let object: &AnyObject = credential.as_ref();
    let apple = object
        .downcast_ref::<ASAuthorizationAppleIDCredential>()
        .ok_or_else(|| AuthError::Unknown("apple returned no Apple ID credential".to_owned()))?;
    // SAFETY: plain property reads on a live credential, on the main thread.
    let (token, code, email, name) = unsafe {
        (
            apple.identityToken(),
            apple.authorizationCode(),
            apple.email(),
            apple.fullName(),
        )
    };
    let name = name
        .map(|parts| {
            [parts.givenName(), parts.familyName()]
                .into_iter()
                .flatten()
                .map(|part| part.to_string())
                .collect::<Vec<_>>()
                .join(" ")
        })
        .filter(|name| !name.is_empty());
    Ok(NativeCredential {
        id_token: text(token)
            .ok_or_else(|| AuthError::Unknown("apple returned no identity token".to_owned()))?,
        authorization_code: text(code),
        name,
        email: email.map(|e| e.to_string()),
    })
}

fn apple_failure(error: &NSError) -> Result<Option<NativeCredential>, AuthError> {
    // SAFETY: the domain constant is an immutable framework string.
    let apple = *error.domain() == *unsafe { ASAuthorizationErrorDomain };
    if apple && error.code() == ASAuthorizationError::Canceled.0 {
        return Err(AuthError::AccessDenied);
    }
    if apple && error.code() == ASAuthorizationError::Unknown.0 {
        return Ok(None);
    }
    Err(AuthError::Unknown(format!(
        "apple sign-in failed: {}",
        error.localizedDescription()
    )))
}

struct Live {
    _objects: Vec<Retained<AnyObject>>,
    web: Option<Retained<ASWebAuthenticationSession>>,
}

thread_local! {
    static LIVE: RefCell<HashMap<u64, Live>> = RefCell::new(HashMap::new());
}

static NEXT: AtomicU64 = AtomicU64::new(1);

fn forget(id: u64) {
    DispatchQueue::main().exec_async(move || {
        LIVE.with(|live| live.borrow_mut().remove(&id));
    });
}

struct Running(u64);

impl Drop for Running {
    fn drop(&mut self) {
        let id = self.0;
        DispatchQueue::main().exec_async(move || {
            let running = LIVE.with(|live| live.borrow_mut().remove(&id));
            if let Some(session) = running.and_then(|live| live.web) {
                // SAFETY: cancel is called on the main thread on a live session.
                unsafe { session.cancel() };
            }
        });
    }
}

fn erase<T: objc2::Message>(object: Retained<T>) -> Retained<AnyObject> {
    // SAFETY: every Objective-C object is an AnyObject.
    unsafe { Retained::cast_unchecked(object) }
}

fn web_result(callback: *mut NSURL, error: *mut NSError) -> Result<String, AuthError> {
    // SAFETY: AuthenticationServices passes a valid URL or null.
    if let Some(url) = unsafe { callback.as_ref() }.and_then(|url| url.absoluteString()) {
        return Ok(url.to_string());
    }
    // SAFETY: AuthenticationServices passes a valid error or null.
    let Some(error) = (unsafe { error.as_ref() }) else {
        return Err(AuthError::Unknown(
            "the sign-in sheet returned nothing".to_owned(),
        ));
    };
    // SAFETY: the domain constant is an immutable framework string.
    let sheet = *error.domain() == *unsafe { ASWebAuthenticationSessionErrorDomain };
    if sheet && error.code() == ASWebAuthenticationSessionErrorCode::CanceledLogin.0 {
        Err(AuthError::AccessDenied)
    } else {
        Err(AuthError::Unknown(format!(
            "the sign-in sheet failed: {}",
            error.localizedDescription()
        )))
    }
}

pub(crate) async fn web_session(
    url: String,
    scheme: Option<String>,
    ephemeral: bool,
) -> Result<String, AuthError> {
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let (answer, result) = oneshot::channel();
    DispatchQueue::main().exec_async(move || {
        let answer: Answer<String> = Cell::new(Some(answer));
        let fail = |answer: &Answer<String>, error| {
            if let Some(answer) = answer.take() {
                let _ = answer.send(Err(error));
            }
        };
        let Some(mtm) = MainThreadMarker::new() else {
            return fail(&answer, AuthError::NoLauncher);
        };
        let Some(presenter) = Presenter::new(mtm) else {
            return fail(&answer, AuthError::NoLauncher);
        };
        let Some(url) = NSURL::URLWithString(&NSString::from_str(&url)) else {
            return fail(
                &answer,
                AuthError::Unknown("authorize URL is not a URL".to_owned()),
            );
        };
        let done = RcBlock::new(move |callback: *mut NSURL, error: *mut NSError| {
            if let Some(answer) = answer.take() {
                let _ = answer.send(web_result(callback, error));
            }
            forget(id);
        });
        let scheme = scheme.map(|s| NSString::from_str(&s));
        // why: initWithURL:callback:completionHandler: needs iOS 17.4 and macOS 14.4.
        #[allow(deprecated)]
        // SAFETY: the arguments are live, and the block is copied by the session.
        let session = unsafe {
            ASWebAuthenticationSession::initWithURL_callbackURLScheme_completionHandler(
                ASWebAuthenticationSession::alloc(),
                &url,
                scheme.as_deref(),
                RcBlock::as_ptr(&done),
            )
        };
        // SAFETY: the presenter is kept alive in LIVE as long as the session.
        unsafe {
            session.setPresentationContextProvider(Some(ProtocolObject::from_ref(&*presenter)));
            session.setPrefersEphemeralWebBrowserSession(ephemeral);
        }
        LIVE.with(|live| {
            live.borrow_mut().insert(
                id,
                Live {
                    _objects: vec![erase(presenter)],
                    web: Some(session.clone()),
                },
            )
        });
        // SAFETY: start is called once, on the main thread.
        if !unsafe { session.start() } {
            forget(id);
        }
    });
    let _running = Running(id);
    result.await.unwrap_or(Err(AuthError::NoLauncher))
}

pub(crate) async fn sign_in_with_apple(nonce: &str) -> Result<Option<NativeCredential>, AuthError> {
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let hashed: String = Sha256::digest(nonce.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let (answer, result) = oneshot::channel();
    DispatchQueue::main().exec_async(move || {
        let Some(mtm) = MainThreadMarker::new() else {
            return;
        };
        let Some(presenter) = Presenter::new(mtm) else {
            return;
        };
        let delegate = AppleDelegate::new(
            mtm,
            AppleIvars {
                id,
                answer: Cell::new(Some(answer)),
            },
        );
        // SAFETY: every object is created and configured on the main thread and kept in LIVE.
        unsafe {
            let request = ASAuthorizationAppleIDProvider::new().createRequest();
            let scopes =
                NSArray::from_slice(&[ASAuthorizationScopeFullName, ASAuthorizationScopeEmail]);
            request.setRequestedScopes(Some(&scopes));
            request.setNonce(Some(&NSString::from_str(&hashed)));
            let request: Retained<ASAuthorizationRequest> =
                Retained::into_super(Retained::into_super(request));
            let controller = ASAuthorizationController::initWithAuthorizationRequests(
                ASAuthorizationController::alloc(),
                &NSArray::from_retained_slice(&[request]),
            );
            controller.setDelegate(Some(ProtocolObject::from_ref(&*delegate)));
            controller.setPresentationContextProvider(Some(ProtocolObject::from_ref(&*presenter)));
            controller.performRequests();
            LIVE.with(|live| {
                live.borrow_mut().insert(
                    id,
                    Live {
                        _objects: vec![erase(presenter), erase(delegate), erase(controller)],
                        web: None,
                    },
                )
            });
        }
    });
    let _running = Running(id);
    result.await.unwrap_or(Err(AuthError::NoLauncher))
}
