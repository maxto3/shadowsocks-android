package com.github.shadowsocks.bg

import com.github.shadowsocks.plugin.PluginOptions
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ProxyInstancePluginModeTest {
    @Test
    fun resolveMainModeCoversAllCases() {
        // 1. Explicit UDP fallback always forces main profile to tcp_only.
        assertEquals("tcp_only", ProxyInstance.resolveMainMode(hasUdpFallback = true, hasPlugin = false, pluginSupportsUdp = false))
        assertEquals("tcp_only", ProxyInstance.resolveMainMode(hasUdpFallback = true, hasPlugin = true, pluginSupportsUdp = true))

        // 2. No plugin enables tcp_and_udp.
        assertEquals("tcp_and_udp", ProxyInstance.resolveMainMode(hasUdpFallback = false, hasPlugin = false, pluginSupportsUdp = false))

        // 3. Plugin without UDP support stays tcp_only.
        assertEquals("tcp_only", ProxyInstance.resolveMainMode(hasUdpFallback = false, hasPlugin = true, pluginSupportsUdp = false))

        // 4. Plugin with UDP support enables tcp_and_udp.
        assertEquals("tcp_and_udp", ProxyInstance.resolveMainMode(hasUdpFallback = false, hasPlugin = true, pluginSupportsUdp = true))
    }

    @Test
    fun isPluginUdpEnabledRespectsOverrides() {
        assertFalse(ProxyInstance.isPluginUdpEnabled(false, PluginOptions("kcptun", "")))
        assertTrue(ProxyInstance.isPluginUdpEnabled(true, PluginOptions("kcptun", "mode=fast")))
        assertTrue(ProxyInstance.isPluginUdpEnabled(true, PluginOptions("kcptun", "udp=1")))
        assertFalse(ProxyInstance.isPluginUdpEnabled(true, PluginOptions("kcptun", "udp=0")))
        assertFalse(ProxyInstance.isPluginUdpEnabled(true, PluginOptions("kcptun", "udp=false")))
    }

    @Test
    fun androidVpnFlagSerializesWithoutTrailingEquals() {
        val opts = PluginOptions("kcptun", "mode=fast")
        opts["__android_vpn"] = null
        val serialized = opts.toString()
        assertTrue(serialized.split(";").contains("__android_vpn"))
        assertFalse(serialized.contains("__android_vpn="))
    }
}
