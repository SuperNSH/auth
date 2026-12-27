use super::{NativeCredential, matching_link, wait};
use crate::error::AuthError;
use nsh::jni::JNIEnv;
use nsh::jni::objects::{GlobalRef, JClass, JObject, JString, JValue};
use nsh::{activity, proxy};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::oneshot;

const SESSION_EXTRA: &str = "android.support.customtabs.extra.SESSION";
const EPHEMERAL_EXTRA: &str = "androidx.browser.customtabs.extra.ENABLE_EPHEMERAL_BROWSING";
const AUTH_TAB_EXTRA: &str = "androidx.browser.auth.extra.LAUNCH_AUTH_TAB";
const REDIRECT_EXTRA: &str = "androidx.browser.auth.extra.REDIRECT_SCHEME";
const FLAG_ACTIVITY_SINGLE_TOP: i32 = 0x2000_0000;
const FLAG_ACTIVITY_CLEAR_TOP: i32 = 0x0400_0000;

type Started = Pin<
    Box<
        dyn Future<Output = Result<activity::ActivityResult, activity::ActivityError>>
            + Send
            + 'static,
    >,
>;

pub(crate) enum Tab {
    Callback(String),
    Closed,
    Unanswered,
}

fn jni(error: impl std::fmt::Display) -> AuthError {
    AuthError::Unknown(format!("android: {error}"))
}

fn put_boolean(
    env: &mut JNIEnv<'_>,
    intent: &JObject<'_>,
    name: &str,
) -> nsh::jni::errors::Result<()> {
    let name = env.new_string(name)?;
    env.call_method(
        intent,
        "putExtra",
        "(Ljava/lang/String;Z)Landroid/content/Intent;",
        &[JValue::Object(&name), JValue::Bool(1)],
    )?;
    Ok(())
}

fn tab_intent<'local>(
    env: &mut JNIEnv<'local>,
    url: &str,
    scheme: Option<&str>,
    ephemeral: bool,
) -> nsh::jni::errors::Result<JObject<'local>> {
    let url = env.new_string(url)?;
    let uri = env
        .call_static_method(
            "android/net/Uri",
            "parse",
            "(Ljava/lang/String;)Landroid/net/Uri;",
            &[JValue::Object(&url)],
        )?
        .l()?;
    let action = env.new_string("android.intent.action.VIEW")?;
    let intent = env.new_object(
        "android/content/Intent",
        "(Ljava/lang/String;Landroid/net/Uri;)V",
        &[JValue::Object(&action), JValue::Object(&uri)],
    )?;
    let extras = env.new_object("android/os/Bundle", "()V", &[])?;
    let session = env.new_string(SESSION_EXTRA)?;
    env.call_method(
        &extras,
        "putBinder",
        "(Ljava/lang/String;Landroid/os/IBinder;)V",
        &[JValue::Object(&session), JValue::Object(&JObject::null())],
    )?;
    env.call_method(
        &intent,
        "putExtras",
        "(Landroid/os/Bundle;)Landroid/content/Intent;",
        &[JValue::Object(&extras)],
    )?;
    if let Some(scheme) = scheme {
        put_boolean(env, &intent, AUTH_TAB_EXTRA)?;
        let name = env.new_string(REDIRECT_EXTRA)?;
        let scheme = env.new_string(scheme)?;
        env.call_method(
            &intent,
            "putExtra",
            "(Ljava/lang/String;Ljava/lang/String;)Landroid/content/Intent;",
            &[JValue::Object(&name), JValue::Object(&scheme)],
        )?;
    }
    if ephemeral {
        put_boolean(env, &intent, EPHEMERAL_EXTRA)?;
    }
    Ok(intent)
}

fn string(env: &mut JNIEnv<'_>, object: JObject<'_>) -> nsh::jni::errors::Result<Option<String>> {
    if object.is_null() {
        return Ok(None);
    }
    Ok(Some(env.get_string(&JString::from(object))?.into()))
}

fn context<'local>() -> JObject<'local> {
    // SAFETY: ndk-context keeps a global reference to the application for the whole process.
    unsafe { JObject::from_raw(ndk_context::android_context().context().cast()) }
}

fn show_app_again() {
    let _ = nsh::with_env(|env| {
        let context = context();
        let manager = env
            .call_method(
                &context,
                "getPackageManager",
                "()Landroid/content/pm/PackageManager;",
                &[],
            )?
            .l()?;
        let package = env
            .call_method(&context, "getPackageName", "()Ljava/lang/String;", &[])?
            .l()?;
        let intent = env
            .call_method(
                &manager,
                "getLaunchIntentForPackage",
                "(Ljava/lang/String;)Landroid/content/Intent;",
                &[JValue::Object(&package)],
            )?
            .l()?;
        let Some(activity) = nsh::presenting_activity(env)? else {
            return Ok(());
        };
        if intent.is_null() {
            return Ok(());
        }
        env.call_method(
            &intent,
            "setFlags",
            "(I)Landroid/content/Intent;",
            &[JValue::Int(
                FLAG_ACTIVITY_CLEAR_TOP | FLAG_ACTIVITY_SINGLE_TOP,
            )],
        )?;
        env.call_method(
            activity.as_obj(),
            "startActivity",
            "(Landroid/content/Intent;)V",
            &[JValue::Object(&intent)],
        )?;
        Ok(())
    });
}

struct Showing(bool);

impl Drop for Showing {
    fn drop(&mut self) {
        if self.0 {
            show_app_again();
        }
    }
}

pub(crate) async fn custom_tab(
    url: &str,
    scheme: Option<&str>,
    ephemeral: bool,
) -> Result<Tab, AuthError> {
    let started = nsh::with_env(|env| {
        let intent = tab_intent(env, url, scheme, ephemeral)?;
        // why: nsh's opaque future captures the JNI borrows in edition 2024; boxing it drops them.
        let started: Started = Box::pin(activity::start_for_result(env, &intent));
        Ok(started)
    })
    .map_err(jni)?;
    let launched = Instant::now();
    let mut showing = Showing(true);
    let result = started.await;
    showing.0 = false;
    let result = match result {
        Ok(result) => result,
        Err(activity::ActivityError::NotFound) => return Err(AuthError::NoLauncher),
        Err(error) => return Err(jni(error)),
    };
    if result.code == activity::RESULT_OK
        && let Some(data) = result.data
    {
        let url = nsh::with_env(|env| {
            let url = env
                .call_method(data.as_obj(), "getDataString", "()Ljava/lang/String;", &[])?
                .l()?;
            string(env, url)
        })
        .map_err(jni)?;
        if let Some(url) = url {
            return Ok(Tab::Callback(url));
        }
    }
    Ok(if launched.elapsed() < Duration::from_secs(1) {
        Tab::Unanswered
    } else {
        Tab::Closed
    })
}

pub(crate) async fn scheme_redirect(
    url: String,
    scheme: String,
    state: String,
    ephemeral: bool,
) -> Result<String, AuthError> {
    let link = matching_link(scheme.clone(), state);
    let tab = async {
        match custom_tab(&url, Some(&scheme), ephemeral).await? {
            Tab::Callback(url) => Ok(url),
            Tab::Unanswered => std::future::pending().await,
            Tab::Closed => {
                wait::sleep(Duration::from_millis(1500)).await;
                Err(AuthError::AccessDenied)
            }
        }
    };
    wait::race(link, tab).await
}

fn load_class<'local>(
    env: &mut JNIEnv<'local>,
    name: &str,
) -> nsh::jni::errors::Result<Option<JClass<'local>>> {
    let context = context();
    let loader = env
        .call_method(&context, "getClassLoader", "()Ljava/lang/ClassLoader;", &[])?
        .l()?;
    let name = env.new_string(name)?;
    let class = env.call_method(
        &loader,
        "loadClass",
        "(Ljava/lang/String;)Ljava/lang/Class;",
        &[JValue::Object(&name)],
    );
    match class.and_then(|value| value.l()) {
        Ok(class) => Ok(Some(JClass::from(class))),
        Err(_) => {
            env.exception_clear()?;
            Ok(None)
        }
    }
}

type Outcome = Result<GlobalRef, (String, String)>;

struct Callback {
    result: oneshot::Receiver<Outcome>,
    _proxies: (proxy::Proxy, proxy::Proxy),
}

fn class_name(env: &mut JNIEnv<'_>, object: &JObject<'_>) -> nsh::jni::errors::Result<String> {
    let class = env.get_object_class(object)?;
    let name = env
        .call_method(&class, "getName", "()Ljava/lang/String;", &[])?
        .l()?;
    Ok(string(env, name)?.unwrap_or_default())
}

fn proxies(env: &mut JNIEnv<'_>) -> nsh::jni::errors::Result<Callback> {
    let (done, result) = oneshot::channel::<Outcome>();
    let done = Arc::new(Mutex::new(Some(done)));
    let callback = proxy::implement(
        env,
        &["androidx.credentials.CredentialManagerCallback"],
        move |env, method, args| {
            let value = env.get_object_array_element(args, 0)?;
            let outcome = if method == "onResult" {
                Ok(env.new_global_ref(&value)?)
            } else {
                let name = class_name(env, &value)?;
                let message = env
                    .call_method(&value, "getMessage", "()Ljava/lang/String;", &[])?
                    .l()?;
                Err((name, string(env, message)?.unwrap_or_default()))
            };
            let sender = done
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .take();
            if let Some(sender) = sender {
                let _ = sender.send(outcome);
            }
            Ok(None)
        },
    )?;
    let executor = proxy::implement(env, &["java.util.concurrent.Executor"], |env, _, args| {
        let task = env.get_object_array_element(args, 0)?;
        env.call_method(&task, "run", "()V", &[])?;
        Ok(None)
    })?;
    Ok(Callback {
        result,
        _proxies: (callback, executor),
    })
}

fn credential_manager<'local>(
    env: &mut JNIEnv<'local>,
    class: &JClass<'_>,
) -> nsh::jni::errors::Result<JObject<'local>> {
    let companion = env
        .get_static_field(
            class,
            "Companion",
            "Landroidx/credentials/CredentialManager$Companion;",
        )?
        .l()?;
    env.call_method(
        &companion,
        "create",
        "(Landroid/content/Context;)Landroidx/credentials/CredentialManager;",
        &[JValue::Object(&context())],
    )?
    .l()
}

fn start_google(
    env: &mut JNIEnv<'_>,
    server_client_id: &str,
    nonce: &str,
) -> nsh::jni::errors::Result<Option<Callback>> {
    let Some(manager_class) = load_class(env, "androidx.credentials.CredentialManager")? else {
        return Ok(None);
    };
    let Some(option_class) = load_class(
        env,
        "com.google.android.libraries.identity.googleid.GetSignInWithGoogleOption$Builder",
    )?
    else {
        return Ok(None);
    };
    let Some(request_class) = load_class(env, "androidx.credentials.GetCredentialRequest$Builder")?
    else {
        return Ok(None);
    };
    let Some(activity) = nsh::presenting_activity(env)? else {
        return Ok(None);
    };
    let manager = credential_manager(env, &manager_class)?;
    let client = env.new_string(server_client_id)?;
    let builder = env.new_object(
        &option_class,
        "(Ljava/lang/String;)V",
        &[JValue::Object(&client)],
    )?;
    let nonce = env.new_string(nonce)?;
    env.call_method(
        &builder,
        "setNonce",
        "(Ljava/lang/String;)Lcom/google/android/libraries/identity/googleid/GetSignInWithGoogleOption$Builder;",
        &[JValue::Object(&nonce)],
    )?;
    let option = env
        .call_method(
            &builder,
            "build",
            "()Lcom/google/android/libraries/identity/googleid/GetSignInWithGoogleOption;",
            &[],
        )?
        .l()?;
    let request_builder = env.new_object(&request_class, "()V", &[])?;
    env.call_method(
        &request_builder,
        "addCredentialOption",
        "(Landroidx/credentials/CredentialOption;)Landroidx/credentials/GetCredentialRequest$Builder;",
        &[JValue::Object(&option)],
    )?;
    let request = env
        .call_method(
            &request_builder,
            "build",
            "()Landroidx/credentials/GetCredentialRequest;",
            &[],
        )?
        .l()?;
    let cancel = env.new_object("android/os/CancellationSignal", "()V", &[])?;
    let callback = proxies(env)?;
    env.call_method(
        &manager,
        "getCredentialAsync",
        "(Landroid/content/Context;Landroidx/credentials/GetCredentialRequest;Landroid/os/CancellationSignal;Ljava/util/concurrent/Executor;Landroidx/credentials/CredentialManagerCallback;)V",
        &[
            JValue::Object(activity.as_obj()),
            JValue::Object(&request),
            JValue::Object(&cancel),
            JValue::Object(callback._proxies.1.as_obj()),
            JValue::Object(callback._proxies.0.as_obj()),
        ],
    )?;
    Ok(Some(callback))
}

fn google_credential(
    env: &mut JNIEnv<'_>,
    response: &JObject<'_>,
) -> nsh::jni::errors::Result<Option<NativeCredential>> {
    let Some(class) = load_class(
        env,
        "com.google.android.libraries.identity.googleid.GoogleIdTokenCredential",
    )?
    else {
        return Ok(None);
    };
    let credential = env
        .call_method(
            response,
            "getCredential",
            "()Landroidx/credentials/Credential;",
            &[],
        )?
        .l()?;
    let data = env
        .call_method(&credential, "getData", "()Landroid/os/Bundle;", &[])?
        .l()?;
    let google = env
        .call_static_method(
            &class,
            "createFrom",
            "(Landroid/os/Bundle;)Lcom/google/android/libraries/identity/googleid/GoogleIdTokenCredential;",
            &[JValue::Object(&data)],
        )?
        .l()?;
    let mut read = |method: &str| -> nsh::jni::errors::Result<Option<String>> {
        let value = env
            .call_method(&google, method, "()Ljava/lang/String;", &[])?
            .l()?;
        string(env, value)
    };
    let id_token = read("getIdToken")?.unwrap_or_default();
    Ok(Some(NativeCredential {
        id_token,
        authorization_code: None,
        name: read("getDisplayName")?,
        email: read("getId")?,
    }))
}

fn failure((class, message): (String, String)) -> AuthError {
    if class.ends_with("GetCredentialCancellationException") {
        AuthError::AccessDenied
    } else {
        AuthError::Unknown(format!("google sign-in failed: {class}: {message}"))
    }
}

pub(crate) async fn sign_in_with_google(
    server_client_id: &str,
    nonce: &str,
) -> Result<Option<NativeCredential>, AuthError> {
    let Some(callback) =
        nsh::with_env(|env| start_google(env, server_client_id, nonce)).map_err(jni)?
    else {
        return Ok(None);
    };
    let Callback { result, _proxies } = callback;
    let response = result
        .await
        .map_err(|_| jni("no answer from Credential Manager"))?
        .map_err(failure)?;
    nsh::with_env(|env| google_credential(env, response.as_obj())).map_err(jni)
}

fn start_clear(env: &mut JNIEnv<'_>) -> nsh::jni::errors::Result<Option<Callback>> {
    let Some(manager_class) = load_class(env, "androidx.credentials.CredentialManager")? else {
        return Ok(None);
    };
    let Some(request_class) = load_class(env, "androidx.credentials.ClearCredentialStateRequest")?
    else {
        return Ok(None);
    };
    let manager = credential_manager(env, &manager_class)?;
    let request = env.new_object(&request_class, "()V", &[])?;
    let cancel = env.new_object("android/os/CancellationSignal", "()V", &[])?;
    let callback = proxies(env)?;
    env.call_method(
        &manager,
        "clearCredentialStateAsync",
        "(Landroidx/credentials/ClearCredentialStateRequest;Landroid/os/CancellationSignal;Ljava/util/concurrent/Executor;Landroidx/credentials/CredentialManagerCallback;)V",
        &[
            JValue::Object(&request),
            JValue::Object(&cancel),
            JValue::Object(callback._proxies.1.as_obj()),
            JValue::Object(callback._proxies.0.as_obj()),
        ],
    )?;
    Ok(Some(callback))
}

pub(crate) async fn clear_credential_state() -> Result<(), AuthError> {
    let Some(callback) = nsh::with_env(start_clear).map_err(jni)? else {
        return Ok(());
    };
    let Callback { result, _proxies } = callback;
    let cleared = async {
        result
            .await
            .map_err(|_| jni("no answer from Credential Manager"))?
            .map(|_| ())
            .map_err(failure)
    };
    let late = async {
        wait::sleep(Duration::from_secs(10)).await;
        Err(AuthError::Timeout)
    };
    wait::race(cleared, late).await
}
