package dev.nshauth.sandbox.auth

import android.app.Activity
import android.content.Intent
import android.util.Log
import androidx.credentials.ClearCredentialStateRequest
import androidx.credentials.CredentialManager
import androidx.credentials.CredentialManagerCallback
import androidx.credentials.GetCredentialRequest
import androidx.credentials.GetCredentialResponse
import androidx.credentials.exceptions.ClearCredentialException
import androidx.credentials.exceptions.GetCredentialCancellationException
import androidx.credentials.exceptions.GetCredentialException
import com.facebook.AccessToken
import com.facebook.CallbackManager
import com.facebook.FacebookCallback
import com.facebook.FacebookException
import com.facebook.FacebookSdk
import com.facebook.login.LoginManager
import com.facebook.login.LoginResult
import com.google.android.libraries.identity.googleid.GetSignInWithGoogleOption
import com.google.android.libraries.identity.googleid.GoogleIdTokenCredential

class NativeSignInModule(
    private val activity: Activity,
    private val serverClientId: String?,
) {

    private val callbackManager = CallbackManager.Factory.create()
    private var pending: ((Result<Map<String, Any>>) -> Unit)? = null

    fun nativeSignIn(
        provider: String,
        nonce: String?,
        scopes: List<String>,
        onComplete: (Result<Map<String, Any>>) -> Unit,
    ) {
        pending?.invoke(Result.failure(CancelledException(CANCELLED_SUPERSEDED)))
        pending = onComplete
        when (provider) {
            GOOGLE -> googleSignIn(nonce)
            FACEBOOK -> facebookSignIn(scopes)
            else -> {
                pending = null
                onComplete(
                    Result.failure(
                        IllegalArgumentException("auth.nativeSignIn: unknown provider \"$provider\" (known: $GOOGLE, $FACEBOOK)"),
                    ),
                )
            }
        }
    }

    fun nativeSignOut(provider: String, onComplete: (Result<Unit>) -> Unit) {
        when (provider) {
            GOOGLE -> clearCredentialState(onComplete)
            FACEBOOK ->
                onComplete(runCatching { if (FacebookSdk.isInitialized()) LoginManager.getInstance().logOut() })
            APPLE -> onComplete(Result.success(Unit))
            else ->
                onComplete(
                    Result.failure(
                        IllegalArgumentException(
                            "auth.nativeSignOut: unknown provider \"$provider\" (known: $GOOGLE, $FACEBOOK, $APPLE)",
                        ),
                    ),
                )
        }
    }

    private fun clearCredentialState(onComplete: (Result<Unit>) -> Unit) {
        CredentialManager.create(activity)
            .clearCredentialStateAsync(
                ClearCredentialStateRequest(),
                null,
                Runnable::run,
                object : CredentialManagerCallback<Void?, ClearCredentialException> {
                    override fun onResult(result: Void?) {
                        activity.runOnUiThread { onComplete(Result.success(Unit)) }
                    }

                    override fun onError(e: ClearCredentialException) {
                        Log.w(TAG, "clearing the credential state failed: ${e.javaClass.simpleName}")
                        activity.runOnUiThread { onComplete(Result.failure(e)) }
                    }
                },
            )
    }

    private fun googleSignIn(nonce: String?) {
        if (serverClientId.isNullOrBlank()) {
            finish(
                Result.failure(
                    IllegalStateException(
                        "auth.nativeSignIn google: host manifest meta-data \"$SERVER_CLIENT_ID_METADATA\" is missing; " +
                            "set it to the app's Google web client id (the id_token aud the core must verify)",
                    ),
                ),
            )
            return
        }
        val option =
            GetSignInWithGoogleOption.Builder(serverClientId)
                .apply { nonce?.let(::setNonce) }
                .build()
        val request = GetCredentialRequest.Builder().addCredentialOption(option).build()
        CredentialManager.create(activity)
            .getCredentialAsync(
                activity,
                request,
                null,
                Runnable::run,
                object : CredentialManagerCallback<GetCredentialResponse, GetCredentialException> {
                    override fun onResult(result: GetCredentialResponse) {
                        val credential = result.credential
                        if (credential.type != GoogleIdTokenCredential.TYPE_GOOGLE_ID_TOKEN_CREDENTIAL) {
                            Log.w(TAG, "unexpected credential type ${credential.type}")
                            finish(
                                Result.failure(
                                    IllegalStateException(
                                        "auth.nativeSignIn: google returned credential type \"${credential.type}\" instead of an id token",
                                    ),
                                ),
                            )
                            return
                        }
                        val out = LinkedHashMap<String, Any>()
                        out["provider"] = GOOGLE
                        out["idToken"] = GoogleIdTokenCredential.createFrom(credential.data).idToken
                        out["scopes"] = GOOGLE_ID_TOKEN_SCOPES
                        nonce?.let { out["nonce"] = it }
                        finish(Result.success(out))
                    }

                    override fun onError(e: GetCredentialException) {
                        if (e is GetCredentialCancellationException) {
                            finish(Result.failure(CancelledException(CANCELLED)))
                        } else {
                            Log.w(TAG, "google sign-in failed: ${e.type}")
                            finish(Result.failure(e))
                        }
                    }
                },
            )
    }

    private fun facebookSignIn(scopes: List<String>) {
        val permissions =
            scopes.filter { it.isNotEmpty() && it != OPENID }.ifEmpty { listOf(PUBLIC_PROFILE, EMAIL) }
        val manager = LoginManager.getInstance()
        manager.registerCallback(
            callbackManager,
            object : FacebookCallback<LoginResult> {
                override fun onSuccess(result: LoginResult) {
                    val token = AccessToken.getCurrentAccessToken() ?: result.accessToken
                    finish(
                        Result.success(
                            mapOf(
                                "provider" to FACEBOOK,
                                "accessToken" to token.token,
                                "expiresAt" to token.expires.time,
                                "scopes" to token.permissions.filterNotNull().sorted().ifEmpty { permissions },
                            ),
                        ),
                    )
                }

                override fun onCancel() {
                    finish(Result.failure(CancelledException(CANCELLED)))
                }

                override fun onError(error: FacebookException) {
                    finish(Result.failure(error))
                }
            },
        )
        manager.logIn(activity, permissions)
    }

    fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?): Boolean =
        callbackManager.onActivityResult(requestCode, resultCode, data)

    private fun finish(result: Result<Map<String, Any>>) {
        activity.runOnUiThread {
            val awaiting = pending ?: return@runOnUiThread
            pending = null
            awaiting(result)
        }
    }

    fun onHostDestroyed() {
        pending?.invoke(Result.failure(CancelledException("cancelled: host destroyed")))
        pending = null
    }

    companion object {
        const val SERVER_CLIENT_ID_METADATA = "nsh.auth.server-client-id"

        private const val TAG = "NativeSignInModule"
        private const val CANCELLED = "cancelled"
        private const val CANCELLED_SUPERSEDED = "cancelled: superseded by a new nativeSignIn call"
        private const val GOOGLE = "google"
        private const val FACEBOOK = "facebook"
        private const val APPLE = "apple"
        private const val OPENID = "openid"
        private const val PUBLIC_PROFILE = "public_profile"
        private const val EMAIL = "email"
        private val GOOGLE_ID_TOKEN_SCOPES = listOf(OPENID, EMAIL, "profile")
    }
}
