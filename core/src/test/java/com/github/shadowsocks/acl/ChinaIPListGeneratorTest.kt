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
        val expectedIpv6 = java.net.InetAddress.getByName("2001:db8::").hostAddress + "/32"
        Assert.assertEquals(listOf(expectedIpv6), mergedIpv6)
    }
}
