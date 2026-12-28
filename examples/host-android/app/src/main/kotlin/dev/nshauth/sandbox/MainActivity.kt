package dev.nshauth.sandbox

import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Bundle
import android.util.Log
import com.longbridge.nsh.NshView
import dev.nshauth.sandbox.auth.AuthHostModule
import dev.nshauth.sandbox.auth.NativeSignInModule

class MainActivity : Activity() {

    private lateinit var nsh: NshView
    private lateinit var auth: AuthHostModule
    private lateinit var signIn: NativeSignInModule

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        auth = AuthHostModule(this)
        signIn = NativeSignInModule(this, manifestServerClientId())
        auth.handleLaunchIntent(intent)
        nsh = NshView(this)
        nsh.setErrorListener { Log.e(TAG, it) }
        setContentView(nsh)
        check(nsh.setParams(auth.paramsReply())) { "invalid launch params" }
        check(nsh.setGrantedCapabilities(HOST_GRANT)) { "invalid capability grant" }
        installAuthHandlers()
        check(nsh.loadAssetBundle("nsh")) { "cannot read assets/nsh - run examples/host-android/build-gate.sh" }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        auth.handleRedirectIntent(intent)
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        signIn.onActivityResult(requestCode, resultCode, data)
    }

    override fun onResume() {
        super.onResume()
        auth.onHostResumed()
    }

    override fun onDestroy() {
        auth.onHostDestroyed()
        signIn.onHostDestroyed()
        nsh.destroy()
        super.onDestroy()
    }

    private fun installAuthHandlers() {
        nsh.handle("auth.config") { _, reply ->
            reply.resolve(auth.configReply())
        }
        nsh.handle("auth.nativeSignIn") { data, reply ->
            val provider = requireString(data, "provider", "auth.nativeSignIn")
            val nonce = optionalString(data, "nonce")
            val scopes = ((data as? Map<*, *>)?.get("scopes") as? List<*>)?.filterIsInstance<String>().orEmpty()
            signIn.nativeSignIn(provider, nonce, scopes) { result ->
                result.fold(
                    onSuccess = { reply.resolve(it) },
                    onFailure = { reply.reject(it.message ?: "error") },
                )
            }
        }
        nsh.handle("auth.nativeSignOut") { data, reply ->
            val provider = requireString(data, "provider", "auth.nativeSignOut")
            signIn.nativeSignOut(provider) { result ->
                result.fold(
                    onSuccess = { reply.resolve(emptyMap<String, String>()) },
                    onFailure = { reply.reject(it.message ?: "error") },
                )
            }
        }
        nsh.handle("auth.authorize") { data, reply ->
            val url = requireString(data, "url", "auth.authorize")
            val scheme = requireString(data, "scheme", "auth.authorize")
            val verifier = optionalString(data, "verifier")
            val state = optionalString(data, "state")
            val provider = optionalString(data, "provider")
            auth.authorize(url, scheme, verifier, state, provider) { result ->
                result.fold(
                    onSuccess = { reply.resolve(mapOf("callbackUrl" to it)) },
                    onFailure = { reply.reject(it.message ?: "error") },
                )
            }
        }
        nsh.handle("auth.pendingAuthorize") { data, reply ->
            val clear = (data as? Map<*, *>)?.get("clear") as? Boolean == true
            auth.pendingAuthorize(clear) { record ->
                reply.resolve(record)
            }
        }
        nsh.handle("auth.store.save") { data, reply ->
            val key = requireString(data, "key", "auth.store.save")
            val value = requireString(data, "value", "auth.store.save")
            auth.storeSave(key, value) { result ->
                result.fold(
                    onSuccess = { reply.resolve(emptyMap<String, String>()) },
                    onFailure = { reply.reject(it.message ?: "error") },
                )
            }
        }
        nsh.handle("auth.store.load") { data, reply ->
            val key = requireString(data, "key", "auth.store.load")
            auth.storeLoad(key) { result ->
                result.fold(
                    onSuccess = { reply.resolve(mapOf("value" to it)) },
                    onFailure = { reply.reject(it.message ?: "error") },
                )
            }
        }
        nsh.handle("auth.store.clear") { data, reply ->
            val key = (data as? Map<*, *>)?.get("key") as? String
            auth.storeClear(key) { result ->
                result.fold(
                    onSuccess = { reply.resolve(emptyMap<String, String>()) },
                    onFailure = { reply.reject(it.message ?: "error") },
                )
            }
        }
    }

    private fun manifestServerClientId(): String? =
        packageManager
            .getApplicationInfo(packageName, PackageManager.GET_META_DATA)
            .metaData
            ?.getString(NativeSignInModule.SERVER_CLIENT_ID_METADATA)

    private fun requireString(data: Any?, name: String, call: String): String {
        val value = (data as? Map<*, *>)?.get(name) as? String
        check(!value.isNullOrEmpty()) { "$call requires {\"$name\": string}" }
        return value
    }

    private fun optionalString(data: Any?, name: String): String? =
        (data as? Map<*, *>)?.get(name) as? String

    private companion object {
        const val TAG = "host-android"
        const val HOST_GRANT =
            """{ "host": ["auth.authorize", "auth.pendingAuthorize", "auth.store.save", "auth.store.load", "auth.store.clear", "auth.config", "auth.nativeSignIn", "auth.nativeSignOut"], "network": { "hosts": ["127.0.0.1", "localhost", "10.0.2.2"] } }"""
    }
}
