package com.github.shadowsocks.acl

import org.junit.Assert
import org.junit.Test

class ChinaIPListGeneratorTest {
    @Test
    fun testConvertDomainToAcl() {
        // regexp:
        Assert.assertEquals("(?:^|\\.)baidu\\.com$", ChinaIPListGenerator.convertDomainToAcl("regexp:(?:^|\\.)baidu\\.com$"))

        // full:
        Assert.assertEquals("|google.com", ChinaIPListGenerator.convertDomainToAcl("full:google.com"))

        // domain:
        Assert.assertEquals("||github.com", ChinaIPListGenerator.convertDomainToAcl("domain:github.com"))

        // normal domain
        Assert.assertEquals("||example.com", ChinaIPListGenerator.convertDomainToAcl("example.com"))

        // invalid
        Assert.assertNull(ChinaIPListGenerator.convertDomainToAcl(""))
        Assert.assertNull(ChinaIPListGenerator.convertDomainToAcl("# comment"))
        Assert.assertNull(ChinaIPListGenerator.convertDomainToAcl("! comment"))
        Assert.assertNull(ChinaIPListGenerator.convertDomainToAcl("nodot"))
    }

    @Test
    fun testMergeCIDRBlocks() {
        // IPv4 adjacent
        val ipv4 = listOf("192.168.0.0/24", "192.168.1.0/24")
        val mergedIpv4 = ChinaIPListGenerator.mergeCIDRBlocksRecursively(ipv4, 32)
        println("Merged IPv4: $mergedIpv4")
        Assert.assertEquals(listOf("192.168.0.0/23"), mergedIpv4)

        // IPv4 contained
        val ipv4Contained = listOf("10.0.0.0/8", "10.1.0.0/16")
        val mergedIpv4Contained = ChinaIPListGenerator.mergeCIDRBlocksRecursively(ipv4Contained, 32)
        println("Merged IPv4 Contained: $mergedIpv4Contained")
        Assert.assertEquals(listOf("10.0.0.0/8"), mergedIpv4Contained)

        // IPv6 adjacent
        val ipv6 = listOf("2001:db8::/33", "2001:db8:8000::/33")
        val mergedIpv6 = ChinaIPListGenerator.mergeCIDRBlocksRecursively(ipv6, 128)
        println("Merged IPv6: $mergedIpv6")
        val expectedIpv6 = java.net.InetAddress.getByName("2001:db8::").hostAddress!! + "/32"
        Assert.assertEquals(listOf(expectedIpv6), mergedIpv6)
    }

    @Test
    fun testIsDomainCoveredByWildcard() {
        // a.b.example.com is covered by example.com
        Assert.assertTrue(ChinaIPListGenerator.isDomainCoveredByWildcard("a.b.example.com", setOf("example.com")))

        // a.b.example.com is covered by b.example.com
        Assert.assertTrue(ChinaIPListGenerator.isDomainCoveredByWildcard("a.b.example.com", setOf("b.example.com")))

        // a.b.example.com IS covered by com (TLD matches as parent domain)
        Assert.assertTrue(ChinaIPListGenerator.isDomainCoveredByWildcard("a.b.example.com", setOf("com")))

        // a.b.example.com is NOT covered by x.example.com
        Assert.assertFalse(ChinaIPListGenerator.isDomainCoveredByWildcard("a.b.example.com", setOf("x.example.com")))

        // Single part domain (no dot) - no parent to check
        Assert.assertFalse(ChinaIPListGenerator.isDomainCoveredByWildcard("localhost", setOf("localhost")))

        // Exact match should NOT be covered (only PARENT domains)
        Assert.assertFalse(ChinaIPListGenerator.isDomainCoveredByWildcard("example.com", setOf("example.com")))
    }

    @Test
    fun testRemoveRedundantDomains() {
        // Empty set
        Assert.assertTrue(ChinaIPListGenerator.removeRedundantDomains(emptySet()).isEmpty())

        // || entries: a.b.example.com should be removed when ||example.com exists
        val input1 = setOf("||example.com", "||a.b.example.com")
        val result1 = ChinaIPListGenerator.removeRedundantDomains(input1)
        Assert.assertEquals(setOf("||example.com"), result1)

        // || entries: both kept when no parent relationship
        val input2 = setOf("||example.com", "||other.com")
        val result2 = ChinaIPListGenerator.removeRedundantDomains(input2)
        Assert.assertEquals(setOf("||example.com", "||other.com"), result2)

        // | entries: |a.b.example.com should be removed when ||example.com exists
        val input3 = setOf("||example.com", "|a.b.example.com")
        val result3 = ChinaIPListGenerator.removeRedundantDomains(input3)
        Assert.assertEquals(setOf("||example.com"), result3)

        // | entries: |example.com should be removed when ||example.com exists (exact match)
        val input4 = setOf("||example.com", "|example.com")
        val result4 = ChinaIPListGenerator.removeRedundantDomains(input4)
        Assert.assertEquals(setOf("||example.com"), result4)

        // Regex entries are always kept
        val input5 = setOf("||example.com", "(?:^|\\.)test\\.com$")
        val result5 = ChinaIPListGenerator.removeRedundantDomains(input5)
        Assert.assertEquals(setOf("||example.com", "(?:^|\\.)test\\.com$"), result5)

        // Complex: ||cn covers all .cn subdomains
        val input6 = setOf("||cn", "||baidu.cn", "||taobao.cn", "||example.com")
        val result6 = ChinaIPListGenerator.removeRedundantDomains(input6)
        Assert.assertEquals(setOf("||cn", "||example.com"), result6)
    }
}
