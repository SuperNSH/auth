/*
 * Copyright 2016 The AppAuth for Android Authors. All Rights Reserved.
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except
 * in compliance with the License. You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software distributed under the
 * License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either
 * express or implied. See the License for the specific language governing permissions and
 * limitations under the License.
 *
 * Modified by nsh-auth (2026-11-07) vs upstream openid/AppAuth-Android e5f5184
 * (library/java/net/openid/appauth/browser/BrowserDescriptor.java): translated to
 * Kotlin, repackaged to dev.nshauth.sandbox.auth, `version` is nullable
 * (PackageInfo.versionName can be null), equals/hashCode use Kotlin's data-class
 * semantics (upstream's prime-mixed hash is not persisted anywhere),
 * changeUseCustomTab dropped as dead code (no matcher here mutates descriptors).
 */
package dev.nshauth.sandbox.auth

import android.content.pm.PackageInfo
import android.content.pm.Signature
import android.util.Base64
import java.security.MessageDigest
import java.security.NoSuchAlgorithmException

data class BrowserDescriptor(
    val packageName: String,
    val signatureHashes: Set<String>,
    val version: String?,
    val useCustomTab: Boolean,
) {
    @Suppress("DEPRECATION")
    constructor(packageInfo: PackageInfo, useCustomTab: Boolean) : this(
        packageInfo.packageName,
        generateSignatureHashes(packageInfo.signatures ?: emptyArray()),
        packageInfo.versionName,
        useCustomTab,
    )

    companion object {
        fun generateSignatureHash(signature: Signature): String = try {
            val digest = MessageDigest.getInstance(DIGEST_SHA_512)
            val hashBytes = digest.digest(signature.toByteArray())
            Base64.encodeToString(hashBytes, Base64.URL_SAFE or Base64.NO_WRAP)
        } catch (e: NoSuchAlgorithmException) {
            throw IllegalStateException("Platform does not support$DIGEST_SHA_512 hashing")
        }

        fun generateSignatureHashes(signatures: Array<Signature>): Set<String> =
            signatures.mapTo(HashSet()) { generateSignatureHash(it) }

        private const val DIGEST_SHA_512 = "SHA-512"
    }
}
