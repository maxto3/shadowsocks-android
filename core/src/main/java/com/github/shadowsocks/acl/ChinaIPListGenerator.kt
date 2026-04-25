/*******************************************************************************
 *                                                                             *
 *  Copyright (C) 2017 by Max Lv <max.c.lv@gmail.com>                          *
 *  Copyright (C) 2017 by Mygod Studio <contact-shadowsocks-android@mygod.be>  *
 *                                                                             *
 *  This program is free software: you can redistribute it and/or modify       *
 *  it under the terms of the GNU General Public License as published by       *
 *  the Free Software Foundation, either version 3 of the License, or          *
 *  (at your option) any later version.                                        *
 *                                                                             *
 *  This program is distributed in the hope that it will be useful,            *
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of             *
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the              *
 *  GNU General Public License for more details.                               *
 *                                                                             *
 *  You should have received a copy of the GNU General Public License          *
 *  along with this program. If not, see <http://www.gnu.org/licenses/>.       *
 *                                                                             *
 *******************************************************************************/

package com.github.shadowsocks.acl

import android.content.Context
import com.github.shadowsocks.Core
import com.github.shadowsocks.preference.DataStore
import com.github.shadowsocks.utils.useCancellable
import kotlinx.coroutines.*
import timber.log.Timber
import java.io.File
import java.io.IOException
import java.math.BigInteger
import java.net.*
import java.util.Locale

/**
 * Generator for China IP list based on APNIC data and Loyalsoldier rule lists.
 * This class follows the algorithm from Generate-ACL.ps1.
 */
class ChinaIPListGenerator(private val context: Context = Core.deviceStorage) {
    companion object {
        private const val TAG = "ChinaIPListGenerator"

        // Cache settings (24 hours)
        private const val CACHE_TTL = 24 * 60 * 60 * 1000L
        private const val CACHE_DIR = "china_ip_cache"

        private val APNIC_URLS = listOf(
            "https://ftp.apnic.net/apnic/stats/apnic/delegated-apnic-latest",
            "https://ftp.ripe.net/pub/stats/apnic/delegated-apnic-latest",
            "https://ftp.lacnic.net/pub/stats/apnic/delegated-apnic-latest"
        )

        private const val DIRECT_LIST_URL = "https://raw.githubusercontent.com/Loyalsoldier/v2ray-rules-dat/release/direct-list.txt"
        private const val PROXY_LIST_URL = "https://raw.githubusercontent.com/Loyalsoldier/v2ray-rules-dat/release/proxy-list.txt"

        private val DEFAULT_BYPASS_DOMAINS = listOf(
            "||cn", "||baidu.com", "||taobao.com", "||jd.com", "||qq.com", "||alipay.com", "||bilibili.com", "||mi.com"
        )

        private val PRIVATE_IPV4_RANGES = listOf(
            "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
            "192.0.0.0/24", "192.168.0.0/16", "224.0.0.0/4"
        )

        private val PRIVATE_IPV6_RANGES = listOf(
            "::1/128", "::/128", "fc00::/7", "fe80::/10", "ff00::/8"
        )

        private const val CONNECTION_TIMEOUT = 60000
        private const val READ_TIMEOUT = 60000

        /**
         * Converts domain rules to ACL format using Loyalsoldier rule parsing logic.
         * Matches Convert-DomainToACL in Generate-ACL.ps1.
         */
        internal fun convertDomainToAcl(line: String): String? {
            val raw = line.trim()

            // Ignore empty lines and comments (# or !)
            if (raw.isEmpty() || raw.startsWith("#") || raw.startsWith("!")) return null

            // 2.3 regexp: lines - use the regex part directly
            if (raw.startsWith("regexp:")) {
                return raw.substring(7)
            }

            // 2.2 full: lines - convert to exact domain match (|)
            if (raw.startsWith("full:")) {
                return "|" + raw.substring(5)
            }

            // Compatibility for domain: prefix (if any)
            if (raw.startsWith("domain:")) {
                return "||" + raw.substring(7)
            }

            // 2.1 Single domain - convert to subdomain match (||)
            // Basic validation: must contain at least one dot
            if (raw.contains(".")) {
                return "||$raw"
            }

            return null
        }

        internal fun mergeCIDRBlocksRecursively(cidrs: List<String>, bits: Int): List<String> {
            if (cidrs.isEmpty()) return emptyList()
            data class CidrObj(val num: BigInteger, var prefix: Int, var original: String)

            var sorted = cidrs.distinct().mapNotNull { c ->
                val p = c.split('/')
                if (p.size < 2) return@mapNotNull null
                val addr = try { InetAddress.getByName(p[0]).address } catch (e: Exception) { return@mapNotNull null }
                CidrObj(BigInteger(1, addr), p[1].toInt(), c)
            }.sortedWith(compareBy({ it.num }, { it.prefix }))

            if (sorted.isEmpty()) return emptyList()

            var merged: Boolean
            do {
                merged = false
                val res = mutableListOf<CidrObj>()
                var current = sorted[0]
                var i = 1
                while (i < sorted.size) {
                    val next = sorted[i]
                    val currentRangeSize = BigInteger.ONE.shiftLeft(bits - current.prefix)
                    val currentEnd = current.num.add(currentRangeSize).subtract(BigInteger.ONE)

                    if (next.num <= currentEnd) {
                        // Included, skip smaller range
                        i++
                        continue
                    } else if (next.num == currentEnd.add(BigInteger.ONE) && current.prefix == next.prefix) {
                        // Adjacent merge logic
                        val newPrefix = current.prefix - 1
                        val newRangeSize = BigInteger.ONE.shiftLeft(bits - newPrefix)
                        if (newPrefix >= 0 && current.num.mod(newRangeSize) == BigInteger.ZERO) {
                            current.prefix = newPrefix
                            current.original = ""
                            merged = true
                            i++
                            continue
                        }
                    }

                    res.add(current)
                    current = next
                    i++
                }
                res.add(current)
                if (merged) sorted = res.sortedWith(compareBy({ it.num }, { it.prefix }))
                else sorted = res
            } while (merged)

            return sorted.map { if (it.original.isNotEmpty()) it.original else {
                if (bits == 32) {
                    val v = it.num.toLong()
                    "${(v shr 24) and 0xFF}.${(v shr 16) and 0xFF}.${(v shr 8) and 0xFF}.${v and 0xFF}/${it.prefix}"
                } else {
                    val bytes = it.num.toByteArray()
                    val fixedBytes = when {
                        bytes.size > 16 -> bytes.copyOfRange(bytes.size - 16, bytes.size)
                        bytes.size < 16 -> ByteArray(16 - bytes.size) + bytes
                        else -> bytes
                    }
                    "${InetAddress.getByAddress(fixedBytes).hostAddress}/${it.prefix}"
                }
            } }
        }

        /**
         * Checks if a bare domain (no prefix) is covered by any parent domain in the given set.
         * E.g. "a.b.example.com" is covered if "b.example.com" or "example.com" is in parentSet.
         * Matches Is-DomainCoveredByWildcard in Generate-ACL.ps1.
         */
        internal fun isDomainCoveredByWildcard(domain: String, parentSet: Set<String>): Boolean {
            val parts = domain.split('.')
            for (i in 1 until parts.size) {
                val parentDomain = parts.subList(i, parts.size).joinToString(".")
                if (parentSet.contains(parentDomain)) return true
            }
            return false
        }

        /**
         * Removes redundant domain entries covered by broader ||domain rules.
         * Uses O(n*L) algorithm: for each domain, walks up the hierarchy (max L ~10 levels)
         * and checks O(1) HashSet membership. Much faster than O(n^2) wildcard matching.
         * Matches Remove-RedundantDomains in Generate-ACL.ps1.
         */
        internal fun removeRedundantDomains(domainSet: Set<String>): Set<String> {
            if (domainSet.isEmpty()) return domainSet

            val subdomainWild = mutableListOf<String>()   // || entries
            val exactWild = mutableListOf<String>()        // | entries
            val regexList = mutableListOf<String>()        // other entries (regex, etc.)

            for (entry in domainSet) {
                when {
                    entry.startsWith("||") -> subdomainWild.add(entry)
                    entry.startsWith("|") -> exactWild.add(entry)
                    else -> regexList.add(entry)
                }
            }

            // Sort || entries by length ascending (shorter = more generic, should be kept first)
            val sortedSubdomain = subdomainWild.sortedBy { it.length }
            val keptDomainSet = mutableSetOf<String>()  // bare domains kept so far
            val keptSubdomain = mutableListOf<String>()

            for (entry in sortedSubdomain) {
                val domainPart = entry.substring(2)  // strip "||"
                // O(L) check: walk up domain hierarchy, each parent check is O(1) HashSet lookup
                if (!isDomainCoveredByWildcard(domainPart, keptDomainSet)) {
                    keptDomainSet.add(domainPart)
                    keptSubdomain.add(entry)
                }
            }

            // Process | entries against kept wildcards
            val keptExact = mutableListOf<String>()
            for (entry in exactWild) {
                val domainPart = entry.substring(1)  // strip "|"
                // Check if this exact domain is covered by any kept wildcard
                val covered = keptDomainSet.contains(domainPart) ||
                        isDomainCoveredByWildcard(domainPart, keptDomainSet)
                if (!covered) {
                    keptExact.add(entry)
                }
            }

            // Rebuild result set
            val result = mutableSetOf<String>()
            result.addAll(keptSubdomain)
            result.addAll(keptExact)
            result.addAll(regexList)
            return result
        }
    }

    suspend fun generateChinaIPList(
        includeIPv6: Boolean = true,
        vpnServiceRunning: Boolean = false
    ): Result<String> = withContext(Dispatchers.IO) {
        val startTime = System.currentTimeMillis()
        try {
            Timber.i("Starting China IP list generation (VPN Running: $vpnServiceRunning)")

            val apnicDataDeferred = async { downloadApnicData(vpnServiceRunning) }
            val directListDeferred = async { fetchRemoteDomainList(DIRECT_LIST_URL, "Direct List", vpnServiceRunning) }
            val proxyListDeferred = async { fetchRemoteDomainList(PROXY_LIST_URL, "Proxy List", vpnServiceRunning) }

            // 1. Process IP Data
            val apnicData = apnicDataDeferred.await()
            val chinaIPData = parseChinaIPs(apnicData, includeIPv6)

            val aggregatedIPv4 = mergeCIDRBlocksRecursively(PRIVATE_IPV4_RANGES + chinaIPData.ipv4, 32)
            val aggregatedIPv6 = if (includeIPv6) {
                mergeCIDRBlocksRecursively(PRIVATE_IPV6_RANGES + chinaIPData.ipv6.map { "${it.startIP}/${it.prefixLength}" }, 128)
            } else emptyList()

            // 2. Process Domain Data
            val bypassDomains = DEFAULT_BYPASS_DOMAINS.toMutableSet()
            val proxyDomains = mutableSetOf<String>()

            bypassDomains.addAll(directListDeferred.await())
            proxyDomains.addAll(proxyListDeferred.await())

            // 3. Load Local Custom Files
            readLocalDomainFile("bypass_domain.acl").let {
                bypassDomains.addAll(it)
            }
            readLocalDomainFile("proxy_domain.acl").let {
                proxyDomains.addAll(it)
            }

            // 4. Deduplicate: Remove from proxy list any domains already covered by bypass list
            // Local bypass_domain.acl has higher priority than remote proxy list
            proxyDomains.removeAll(bypassDomains)

            // 5. Remove redundant domains within each list (e.g. ||steamcontent.com covers |*.steamcontent.com)
            val bypassDomainsSet = removeRedundantDomains(bypassDomains)
            val proxyDomainsSet = removeRedundantDomains(proxyDomains)

            // 6. Build ACL
            val sb = StringBuilder()
            sb.append("[proxy_all]\n\n[bypass_list]\n")
            aggregatedIPv4.forEach { sb.append(it).append('\n') }
            aggregatedIPv6.forEach { sb.append(it).append('\n') }
            bypassDomainsSet.sorted().forEach { sb.append(it).append('\n') }

            sb.append("\n[proxy_list]\n")
            proxyDomainsSet.sorted().forEach { sb.append(it).append('\n') }

            val aclContent = sb.toString()

            // 7. Save
            val outputFile = Acl.getFile(Acl.CUSTOM_RULES_USER, context)
            outputFile.writeText(aclContent)

            val stats = "Bypass IPs: ${aggregatedIPv4.size + aggregatedIPv6.size}, Bypass Domains: ${bypassDomainsSet.size}, Proxy Domains: ${proxyDomainsSet.size} (${System.currentTimeMillis() - startTime}ms)"
            Result.success(stats)
        } catch (e: Exception) {
            Timber.e(e, "China IP generation failed")
            Result.failure(e)
        }
    }

    private suspend fun downloadApnicData(vpnRunning: Boolean): String = withContext(Dispatchers.IO) {
        getCachedData("apnic_data.txt")?.let { return@withContext it }

        val proxyOptions = if (vpnRunning) listOf(DataStore.proxy, Proxy.NO_PROXY) else listOf(Proxy.NO_PROXY)
        for (proxy in proxyOptions) {
            for (url in APNIC_URLS) {
                try {
                    val data = tryDownload(url, proxy)
                    if (data != null && data.contains("|CN|")) {
                        saveDataToCache("apnic_data.txt", data)
                        return@withContext data
                    }
                } catch (e: Exception) { }
            }
        }

        getCachedData("apnic_data.txt", ignoreTTL = true) ?: throw IOException("Failed to download APNIC data")
    }

    private suspend fun fetchRemoteDomainList(url: String, name: String, vpnRunning: Boolean): List<String> = withContext(Dispatchers.IO) {
        val fileName = "${name.lowercase(Locale.ROOT).replace(" ", "_")}_cache.txt"
        getCachedData(fileName)?.let { cached ->
            return@withContext cached.lines().mapNotNull { convertDomainToAcl(it) }.distinct()
        }

        val proxyOptions = if (vpnRunning) listOf(DataStore.proxy, Proxy.NO_PROXY) else listOf(Proxy.NO_PROXY)
        for (proxy in proxyOptions) {
            try {
                val data = tryDownload(url, proxy)
                if (data != null) {
                    saveDataToCache(fileName, data)
                    return@withContext data.lines().mapNotNull { convertDomainToAcl(it) }.distinct()
                }
            } catch (e: Exception) { }
        }

        getCachedData(fileName, ignoreTTL = true)?.lines()?.mapNotNull { convertDomainToAcl(it) }?.distinct() ?: emptyList()
    }

    private fun readLocalDomainFile(fileName: String): List<String> {
        val file = File(context.noBackupFilesDir, fileName)
        if (file.exists() && file.canRead()) {
            return file.readLines().mapNotNull { convertDomainToAcl(it) }
        }
        return emptyList()
    }

    private suspend fun tryDownload(urlStr: String, proxy: Proxy): String? {
        val url = URL(urlStr)
        val connection = url.openConnection(proxy) as HttpURLConnection
        connection.connectTimeout = CONNECTION_TIMEOUT
        connection.readTimeout = READ_TIMEOUT
        return connection.useCancellable {
            if (responseCode in 200..299) inputStream.bufferedReader().use { it.readText() } else null
        }
    }

    private fun getCachedData(fileName: String, ignoreTTL: Boolean = false): String? {
        val cacheFile = File(getCacheDirectory(), fileName)
        if (!cacheFile.exists()) return null
        if (!ignoreTTL && (System.currentTimeMillis() - cacheFile.lastModified()) > CACHE_TTL) return null
        return try { cacheFile.readText() } catch (e: Exception) { null }
    }

    private fun saveDataToCache(fileName: String, data: String) {
        try {
            val dir = getCacheDirectory()
            if (!dir.exists()) dir.mkdirs()
            File(dir, fileName).writeText(data)
        } catch (e: Exception) { }
    }

    private fun getCacheDirectory(): File = File(context.cacheDir, CACHE_DIR)

    private fun parseChinaIPs(apnicData: String, includeIPv6: Boolean): ChinaIPData {
        val ipv4 = mutableListOf<String>()
        val ipv6 = mutableListOf<IPv6Range>()
        apnicData.reader().forEachLine { line ->
            if (!line.contains("|CN|")) return@forEachLine
            val p = line.split('|')
            if (p.size < 5) return@forEachLine
            when (p[2]) {
                "ipv4" -> {
                    val start = p[3]
                    val count = p[4].toLongOrNull() ?: return@forEachLine
                    ipv4.addAll(convertIPv4RangeToCIDR(start, count))
                }
                "ipv6" -> if (includeIPv6) {
                    val start = p[3]
                    val prefix = p[4].toIntOrNull() ?: return@forEachLine
                    ipv6.add(IPv6Range(start, prefix))
                }
            }
        }
        return ChinaIPData(ipv4, ipv6)
    }

    private fun convertIPv4RangeToCIDR(startIP: String, count: Long): List<String> {
        val res = mutableListOf<String>()
        var start = ipv4ToLong(startIP)
        val end = start + count
        while (start < end) {
            val maxMask = if (start != 0L) 32 - java.lang.Long.numberOfTrailingZeros(start) else 0
            var mask = 32
            var size = 1L
            while (mask > maxMask && (size shl 1) <= (end - start)) {
                size = size shl 1
                mask--
            }
            res.add("${longToIPv4(start)}/$mask")
            start += size
        }
        return res
    }

    private fun ipv4ToLong(ip: String) = ip.split('.').fold(0L) { a, b -> (a shl 8) + b.toLong() }
    private fun longToIPv4(v: Long) = "${(v shr 24) and 0xFF}.${(v shr 16) and 0xFF}.${(v shr 8) and 0xFF}.${v and 0xFF}"
    private data class IPv6Range(val startIP: String, val prefixLength: Int)
    private data class ChinaIPData(val ipv4: List<String>, val ipv6: List<IPv6Range>)
}