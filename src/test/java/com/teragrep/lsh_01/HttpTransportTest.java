package com.teragrep.lsh_01;

import io.netty.handler.ssl.SslContext;
import io.netty.handler.ssl.SslContextBuilder;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

import javax.net.ssl.SSLException;

class HttpTransportTest {


    @Test
    void testTLSDisabled() {
        // Create a HttpTransport object with a stub context
        final HttpTransport httpTransport = new HttpTransport(new StubSslContext(),1000);
        // TLS should be considered to be disabled in this state. Trying to gain access to SSLContext should result in an SSLException.
        Assertions.assertFalse(httpTransport.tlsEnabled());
        Assertions.assertThrows(SSLException.class,()->httpTransport.sslContext());
    }

    @Test
    void testTLSEnabled() {
        // Create a HttpTransport object with any valid SSL context
        final SslContext expectedSslContext = Assertions.assertDoesNotThrow(()-> SslContextBuilder.forClient().build());
        final HttpTransport httpTransport = new HttpTransport(expectedSslContext,1000);
        // TLS should be considered to be enabled in this state, and access to SSLContext should be granted.
        Assertions.assertTrue(httpTransport.tlsEnabled());
        final SslContext sslContext = Assertions.assertDoesNotThrow(()->httpTransport.sslContext());
        Assertions.assertEquals(expectedSslContext, sslContext);
    }
}