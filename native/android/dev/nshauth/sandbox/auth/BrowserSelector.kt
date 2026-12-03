/*
 * Copyright 2015 The AppAuth for Android Authors. All Rights Reserved.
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
 * (library/java/net/openid/appauth/browser/BrowserSelector.java): translated to
 * Kotlin, repackaged to dev.nshauth.sandbox.auth; the MATCH_ALL version gate was
 * dropped (our minSdk 28 is above API 23); BrowserMatcher became a fun interface
 * and AnyBrowserMatcher was adopted here from upstream Browsers.java instead of
 * vendoring the whole versioned catalogue (we do not pin browser versions).
 */
package dev.nshauth.sandbox.auth

import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ResolveInfo
import android.net.Uri
import androidx.browser.customtabs.CustomTabsService

fun interface BrowserMatcher {
    fun matches(descriptor: BrowserDescriptor): Boolean
}

object AnyBrowserMatcher : BrowserMatcher {
    override fun matches(descriptor: BrowserDescriptor): Boolean = true
}

internal object BrowserSelector {

    private const val SCHEME_HTTP = "http"
    private const val SCHEME_HTTPS = "https"

    private val ACTION_CUSTOM_TABS_CONNECTION = CustomTabsService.ACTION_CUSTOM_TABS_CONNECTION

    private val BROWSER_INTENT: Intent = Intent()
        .setAction(Intent.ACTION_VIEW)
        .addCategory(Intent.CATEGORY_BROWSABLE)
        .setData(Uri.fromParts("http", "", null))

    @Suppress("DEPRECATION")
    fun getAllBrowsers(context: Context): List<BrowserDescriptor> {
        val pm = context.packageManager
        val browsers = ArrayList<BrowserDescriptor>()
        var defaultBrowserPackage: String? = null

        pm.resolveActivity(BROWSER_INTENT, 0)?.let {
            defaultBrowserPackage = it.activityInfo.packageName
        }
        val queryFlag = PackageManager.GET_RESOLVED_FILTER or PackageManager.MATCH_ALL
        val resolvedActivityList = pm.queryIntentActivities(BROWSER_INTENT, queryFlag)

        for (info in resolvedActivityList) {
            if (!isFullBrowser(info)) {
                continue
            }

            try {
                val isDefaultBrowser = info.activityInfo.packageName == defaultBrowserPackage
                var defaultBrowserIndex = 0
                val packageInfo = pm.getPackageInfo(
                    info.activityInfo.packageName,
                    PackageManager.GET_SIGNATURES,
                )

                if (hasWarmupService(pm, info.activityInfo.packageName)) {
                    val customTabBrowserDescriptor = BrowserDescriptor(packageInfo, true)
                    if (isDefaultBrowser) {
                        browsers.add(defaultBrowserIndex, customTabBrowserDescriptor)
                        defaultBrowserIndex++
                    } else {
                        browsers.add(customTabBrowserDescriptor)
                    }
                }

                val fullBrowserDescriptor = BrowserDescriptor(packageInfo, false)
                if (isDefaultBrowser) {
                    browsers.add(defaultBrowserIndex, fullBrowserDescriptor)
                } else {
                    browsers.add(fullBrowserDescriptor)
                }
            } catch (_: PackageManager.NameNotFoundException) {
            }
        }

        return browsers
    }

    fun select(context: Context, browserMatcher: BrowserMatcher): BrowserDescriptor? {
        val allBrowsers = getAllBrowsers(context)
        var bestMatch: BrowserDescriptor? = null
        for (browser in allBrowsers) {
            if (!browserMatcher.matches(browser)) {
                continue
            }

            if (browser.useCustomTab) {
                return browser
            }

            if (bestMatch == null) {
                bestMatch = browser
            }
        }

        return bestMatch
    }

    private fun hasWarmupService(pm: PackageManager, packageName: String): Boolean {
        val serviceIntent = Intent()
        serviceIntent.setAction(ACTION_CUSTOM_TABS_CONNECTION)
        serviceIntent.setPackage(packageName)
        return pm.resolveService(serviceIntent, 0) != null
    }

    private fun isFullBrowser(resolveInfo: ResolveInfo): Boolean {
        val filter = resolveInfo.filter
        if (filter == null ||
            !filter.hasAction(Intent.ACTION_VIEW) ||
            !filter.hasCategory(Intent.CATEGORY_BROWSABLE) ||
            filter.schemesIterator() == null
        ) {
            return false
        }

        if (filter.authoritiesIterator() != null) {
            return false
        }

        var supportsHttp = false
        var supportsHttps = false
        val schemeIter = filter.schemesIterator()
        while (schemeIter.hasNext()) {
            val scheme = schemeIter.next()
            supportsHttp = supportsHttp or (SCHEME_HTTP == scheme)
            supportsHttps = supportsHttps or (SCHEME_HTTPS == scheme)

            if (supportsHttp && supportsHttps) {
                return true
            }
        }

        return false
    }
}
