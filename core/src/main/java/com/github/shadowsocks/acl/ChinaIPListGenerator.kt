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
import com.github.shadowsocks.bg.BaseService
import com.github.shadowsocks.net.Subnet
import com.github.shadowsocks.preference.DataStore
import com.github.shadowsocks.utils.useCancellable
import kotlinx.coroutines.*
import timber.log.Timber
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.math.BigInteger
import java.net.*

/**
 * Generator for China IP list based on APNIC data.
 * This class downloads IP allocation data from APNIC, extracts Chinese IP ranges,
 * aggregates CIDR blocks, and generates an ACL file for Shadowsocks.
 */
class ChinaIPListGenerator(private val context: Context = Core.deviceStorage) {
    companion object {
        private const val TAG = "ChinaIPListGenerator"
        
        // Cache settings (24 hours in milliseconds)
        private const val CACHE_TTL = 24 * 60 * 60 * 1000L
        
        // Cache directory name
        private const val CACHE_DIR = "china_ip_cache"
        
        // APNIC data sources - multiple mirrors for reliability
        private val APNIC_URLS = listOf(
            "https://ftp.apnic.net/apnic/stats/apnic/delegated-apnic-latest",
            "https://ftp.ripe.net/pub/stats/apnic/delegated-apnic-latest",
            "https://ftp.lacnic.net/pub/stats/apnic/delegated-apnic-latest"
        )

        // Hardcoded IP backup to bypass DNS issues on WiFi
        private val APNIC_IP_BACKUPS = listOf(
            "203.119.102.40", // ftp.apnic.net
            "193.0.6.135",    // ftp.ripe.net
            "200.7.84.11"     // ftp.lacnic.net
        )
        
        // Default domain patterns for China websites (to be bypassed)
        private val DEFAULT_DOMAIN_PATTERNS = listOf(
            "*.cn", "*.jd.com", "*.360buy.com", "*.baidu.com", "*.taobao.com",
            "*.smzdm.com", "*.bilibili.com", "*.mi.com", "*.qidian.com",
            "*.sspai.com", "*.deepseek.com", "*.alipay.com"
        )
        
        // Private IP ranges (RFC 1918, etc.)
        private val PRIVATE_IPV4_RANGES = listOf(
            "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
            "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
            "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15",
            "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/3"
        )
        
        private val PRIVATE_IPV6_RANGES = listOf(
            "::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8"
        )
        
        private const val CONNECTION_TIMEOUT = 120000  // 120 seconds
        private const val READ_TIMEOUT = 180000       // 180 seconds
        
        private val USER_AGENTS = listOf(
            "Mozilla/5.0 (Android; Mobile; rv:109.0) Gecko/109.0 Firefox/109.0",
            "Mozilla/5.0 (Linux; Android 13) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/112.0.0.0 Mobile Safari/537.36",
            "Shadowsocks-Android/5.4.0",
            "curl/8.4.0"
        )
    }
    
    suspend fun generateChinaIPList(
        includeIPv6: Boolean = true,
        domainFile: String? = null,
        vpnServiceRunning: Boolean = false // Pass from UI layer for better accuracy
    ): Result<String> = withContext(Dispatchers.IO) {
        val startTime = System.currentTimeMillis()
        try {
            Timber.i("Starting China IP list generation (VPN Running: $vpnServiceRunning)")
            
            // 1. Download or get from cache
            val apnicDataString = downloadApnicData(vpnServiceRunning)
            if (apnicDataString.length < 1000) {
                throw IOException("APNIC data too small (${apnicDataString.length} bytes)")
            }
            
            // 2. Parse
            val chinaIPData = parseChinaIPs(apnicDataString, includeIPv6)
            Timber.i("Parsed ${chinaIPData.ipv4.size} IPv4 blocks and ${chinaIPData.ipv6.size} IPv6 blocks")
            
            if (chinaIPData.ipv4.isEmpty()) {
                throw IOException("Parsed 0 Chinese IPv4 ranges. Format error?")
            }
            
            // 3. Aggregate
            val aggregatedIPv4 = mergeCIDRBlocksRecursively(chinaIPData.ipv4, 32)
            val aggregatedIPv6 = if (includeIPv6) aggregateCIDRv6(chinaIPData.ipv6) else emptyList()
            
            // 4. Get domain patterns
            val domainPatterns = getDomainPatterns(domainFile)
            
            // 5. Build ACL content
            val aclContent = buildACLContent(aggregatedIPv4, aggregatedIPv6, domainPatterns)
            if (aclContent.length < 500) {
                throw IOException("Generated ACL content too short (${aclContent.length} bytes)")
            }
            
            // 6. Save
            val outputFile = Acl.getFile(Acl.CUSTOM_RULES_USER, context)
            outputFile.writeText(aclContent)
            
            val physicalSize = outputFile.length()
            Timber.i("Saved to ${outputFile.absolutePath}, size: $physicalSize bytes")
            if (physicalSize < 500) throw IOException("File verification failed (size: $physicalSize)")
            
        val stats = "IPv4: ${aggregatedIPv4.size}, IPv6: ${aggregatedIPv6.size}, Domains: ${domainPatterns.size} (Time: ${System.currentTimeMillis() - startTime}ms)"
        Result.success(stats)
        } catch (e: Exception) {
            Timber.e(e, "China IP generation failed")
            Result.failure(e)
        }
    }
    
    private suspend fun downloadApnicData(vpnRunning: Boolean): String = withContext(Dispatchers.IO) {
        // Try cache first
        try {
            val cachedData = getCachedApnicData()
            if (cachedData != null) return@withContext cachedData
        } catch (e: Exception) { }
        
        val errors = mutableListOf<String>()
        val proxyOptions = if (vpnRunning) listOf(DataStore.proxy, Proxy.NO_PROXY) else listOf(Proxy.NO_PROXY)

        // Try mirror sources
        for (proxy in proxyOptions) {
            for (mirrorIndex in APNIC_URLS.indices) {
                val apnicUrl = APNIC_URLS[mirrorIndex]
                val userAgent = USER_AGENTS[mirrorIndex % USER_AGENTS.size]
                
                try {
                    val result = tryDownload(apnicUrl, proxy, userAgent)
                    if (result != null) return@withContext result
                } catch (e: Exception) {
                    errors.add("${URL(apnicUrl).host}($proxy): ${e.message}")
                }
            }
            
            // Try IP backups only on NO_PROXY to bypass DNS issues
            if (proxy == Proxy.NO_PROXY) {
                for (ipBackup in APNIC_IP_BACKUPS) {
                    try {
                        val ipUrl = "https://$ipBackup/apnic/stats/apnic/delegated-apnic-latest"
                        val result = tryDownload(ipUrl, Proxy.NO_PROXY, USER_AGENTS.last(), hostHeader = "ftp.apnic.net")
                        if (result != null) return@withContext result
                    } catch (e: Exception) { }
                }
            }
        }
        
        val fallback = getCachedApnicData(ignoreTTL = true)
        if (fallback != null) return@withContext fallback
        throw IOException("Download failed (VPN: $vpnRunning):\n${errors.take(2).joinToString("\n")}")
    }

    private suspend fun tryDownload(urlStr: String, proxy: Proxy, ua: String, hostHeader: String? = null): String? {
        val url = URL(urlStr)
        val connection = url.openConnection(proxy) as HttpURLConnection
        connection.connectTimeout = CONNECTION_TIMEOUT
        connection.readTimeout = READ_TIMEOUT
        connection.requestMethod = "GET"
        connection.setRequestProperty("User-Agent", ua)
        if (hostHeader != null) connection.setRequestProperty("Host", hostHeader)
        
        return connection.useCancellable {
            if (this.responseCode in 200..299) {
                val data = this.inputStream.bufferedReader().use { it.readText() }
                if (data.length > 1000 && data.contains("|CN|")) {
                    saveApnicDataToCache(data)
                    data
                } else null
            } else null
        }
    }
    
    private fun getCachedApnicData(ignoreTTL: Boolean = false): String? {
        val cacheDir = getCacheDirectory()
        val dataFile = File(cacheDir, "apnic_data.txt")
        val timestampFile = File(cacheDir, "timestamp.txt")
        if (!dataFile.exists() || !timestampFile.exists()) return null
        try {
            val timestamp = timestampFile.readText().trim().toLongOrNull() ?: 0L
            if (!ignoreTTL && (System.currentTimeMillis() - timestamp) > CACHE_TTL) return null
            val data = dataFile.readText()
            return if (data.length > 1000 && data.contains("|CN|")) data else null
        } catch (e: Exception) { return null }
    }
    
    private fun saveApnicDataToCache(data: String) {
        try {
            val cacheDir = getCacheDirectory()
            if (!cacheDir.exists()) cacheDir.mkdirs()
            File(cacheDir, "apnic_data.txt").writeText(data)
            File(cacheDir, "timestamp.txt").writeText(System.currentTimeMillis().toString())
        } catch (e: Exception) { }
    }
    
    private fun getCacheDirectory(): File = File(context.filesDir, CACHE_DIR)
    
    private fun parseChinaIPs(apnicData: String, includeIPv6: Boolean): ChinaIPData {
        val ipv4Cidrs = mutableListOf<String>()
        val ipv6Ranges = mutableListOf<IPv6Range>()
        apnicData.reader().buffered().forEachLine { line ->
            val trimmed = line.trim()
            if (trimmed.isEmpty() || !trimmed.contains("|CN|")) return@forEachLine
            val parts = trimmed.split('|')
            if (parts.size < 5) return@forEachLine
            val type = parts[2]
            val startIP = parts[3]
            val countStr = parts[4]
            if (type == "ipv4") {
                val count = countStr.toLongOrNull() ?: return@forEachLine
                ipv4Cidrs.addAll(convertIPv4RangeToCIDR(startIP, count))
            } else if (type == "ipv6" && includeIPv6) {
                val prefixLength = countStr.toIntOrNull() ?: return@forEachLine
                if (prefixLength in 0..128) ipv6Ranges.add(IPv6Range(startIP, prefixLength))
            }
        }
        return ChinaIPData(ipv4Cidrs, ipv6Ranges)
    }
    
    private fun convertWildcardToPCRE(pattern: String): String {
        // 1. *.example.com -> (?:^|\.)example\.com$
        if (pattern.startsWith("*.")) {
            val domain = pattern.substring(2)
            val escaped = StringBuilder()
            for (char in domain) {
                when (char) {
                    '*' -> escaped.append(".*")
                    '[', ']', '(', ')', '{', '}', '|', '.', '+', '?', '^', '$', '\\' -> {
                        escaped.append('\\')
                        escaped.append(char)
                    }
                    else -> escaped.append(char)
                }
            }
            return "(?:^|\\.)$escaped$"
        }

        // 2. Other patterns with *
        if (pattern.contains("*")) {
            var escaped = StringBuilder()
            for (char in pattern) {
                when (char) {
                    '*' -> escaped.append(".*")
                    '[', ']', '(', ')', '{', '}', '|', '.', '+', '?', '^', '$', '\\' -> {
                        escaped.append('\\')
                        escaped.append(char)
                    }
                    else -> escaped.append(char)
                }
            }

            var result = escaped.toString()
            if (pattern.startsWith("*")) {
                result = "(?:^|\\.)$result"
            }
            if (!result.endsWith("$")) {
                result += "$"
            }
            return result
        }

        // 3. Exact match
        return Regex.escape(pattern) + "$"
    }
    
    private fun getDomainPatterns(domainFile: String?): List<String> {
        if (domainFile != null) {
            val file = File(domainFile)
            if (file.exists() && file.canRead()) {
                try {
                    val patterns = mutableListOf<String>()
                    file.forEachLine { line ->
                        val trimmed = line.trim()
                        if (trimmed.isNotEmpty() && !trimmed.startsWith("#")) {
                            patterns.add(convertWildcardToPCRE(trimmed))
                        }
                    }
                    if (patterns.isNotEmpty()) return patterns.distinct()
                } catch (e: Exception) { }
            }
        }
        return DEFAULT_DOMAIN_PATTERNS.map { convertWildcardToPCRE(it) }.distinct()
    }
    
    private fun buildACLContent(ipv4: List<String>, ipv6: List<String>, domains: List<String>): String {
        val sb = StringBuilder("[proxy_all]\n\n[bypass_list]\n")
        PRIVATE_IPV4_RANGES.forEach { sb.append("$it\n") }
        PRIVATE_IPV6_RANGES.forEach { sb.append("$it\n") }
        ipv4.forEach { sb.append("$it\n") }
        ipv6.forEach { sb.append("$it\n") }
        domains.forEach { sb.append("$it\n") }
        return sb.toString()
    }
    
    private fun convertIPv4RangeToCIDR(startIP: String, count: Long): List<String> {
        if (count <= 0) return emptyList()
        if (count == 1L) return listOf("$startIP/32")
        val cidrs = mutableListOf<String>()
        var start = ipv4ToLong(startIP)
        val end = start + count - 1
        while (start <= end) {
            val trailingZeros = if (start == 0L) 32 else java.lang.Long.numberOfTrailingZeros(start)
            val remaining = end - start + 1
            val maxBlockSize = 1L shl minOf(trailingZeros, (63 - java.lang.Long.numberOfLeadingZeros(remaining)).coerceAtLeast(0))
            val prefixLength = 32 - java.lang.Long.numberOfTrailingZeros(maxBlockSize)
            cidrs.add("${longToIPv4(start)}/$prefixLength")
            start += maxBlockSize
        }
        return cidrs
    }
    
    private fun aggregateCIDRv6(ranges: List<IPv6Range>): List<String> {
        if (ranges.isEmpty()) return emptyList()
        val sorted = ranges.map { "${it.startIP}/${it.prefixLength}" }.sortedWith(compareBy(
            { try { InetAddress.getByName(it.split("/")[0]).hostAddress } catch (_: Exception) { "" } },
            { it.split("/")[1].toInt() }
        ))
        return mergeCIDRBlocksRecursively(sorted, 128)
    }

    private fun mergeCIDRBlocksRecursively(cidrs: List<String>, bits: Int): List<String> {
        if (cidrs.isEmpty()) return emptyList()

        data class CidrObj(val cidr: String, val num: BigInteger, var prefix: Int, val startIP: String)

        var currentList = cidrs.distinct().map { cidr ->
            val parts = cidr.split("/")
            val prefix = parts[1].toInt()
            CidrObj(cidr, getNetworkAddress(parts[0], prefix, bits), prefix, parts[0])
        }.sortedWith(compareBy({ it.num }, { it.prefix }))

        var merged: Boolean
        do {
            merged = false
            val result = mutableListOf<CidrObj>()
            var i = 0
            while (i < currentList.size) {
                val current = currentList[i]
                if (i < currentList.size - 1) {
                    val next = currentList[i + 1]
                    val currentRangeSize = BigInteger.ONE.shiftLeft(bits - current.prefix)
                    val currentEnd = current.num.add(currentRangeSize).subtract(BigInteger.ONE)

                    if (next.num <= currentEnd) { // Overlap
                        i++
                        result.add(current)
                        continue
                    }

                    if (next.num == currentEnd.add(BigInteger.ONE) && current.prefix == next.prefix) {
                        val newPrefix = current.prefix - 1
                        val newRangeSize = BigInteger.ONE.shiftLeft(bits - newPrefix)
                        if (newPrefix >= 0 && current.num.mod(newRangeSize) == BigInteger.ZERO) {
                            result.add(CidrObj("${current.startIP}/$newPrefix", current.num, newPrefix, current.startIP))
                            i += 2
                            merged = true
                            continue
                        }
                    }
                }
                result.add(current)
                i++
            }
            if (merged) currentList = result.sortedWith(compareBy({ it.num }, { it.prefix }))
        } while (merged)

        return currentList.map { it.cidr }
    }
    
    private fun getNetworkAddress(ip: String, prefix: Int, bits: Int): BigInteger {
        return if (bits == 32) BigInteger.valueOf(ipv4ToLong(ip)) else {
            try { BigInteger(1, InetAddress.getByName(ip).address) } catch (_: Exception) { BigInteger.ZERO }
        }
    }
    
    private fun ipv4ToLong(ip: String): Long {
        val parts = ip.split(".").map { it.toLong() }
        return (parts[0] shl 24) + (parts[1] shl 16) + (parts[2] shl 8) + parts[3]
    }
    
    private fun longToIPv4(v: Long): String = "${(v shr 24) and 0xFF}.${(v shr 16) and 0xFF}.${(v shr 8) and 0xFF}.${v and 0xFF}"
    
    private data class IPv6Range(val startIP: String, val prefixLength: Int)
    private data class ChinaIPData(val ipv4: List<String>, val ipv6: List<IPv6Range>)
}
