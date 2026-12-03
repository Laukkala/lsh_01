/*
  logstash-http-input to syslog bridge
  Copyright 2024 Suomen Kanuuna Oy

  Derivative Work of Elasticsearch
  Copyright 2012-2015 Elasticsearch

  Licensed under the Apache License, Version 2.0 (the "License");
  you may not use this file except in compliance with the License.
  You may obtain a copy of the License at

  http://www.apache.org/licenses/LICENSE-2.0

  Unless required by applicable law or agreed to in writing, software
  distributed under the License is distributed on an "AS IS" BASIS,
  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
  See the License for the specific language governing permissions and
  limitations under the License.
*/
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
        final HttpTransport httpTransport = new HttpTransport(new StubSslContext(), 1000);
        // TLS should be considered to be disabled in this state. Trying to gain access to SSLContext should result in an SSLException.
        Assertions.assertFalse(httpTransport.tlsEnabled());
        Assertions.assertThrows(SSLException.class, httpTransport::sslContext);
    }

    @Test
    void testTLSEnabled() {
        // Create a HttpTransport object with any valid SSL context
        final SslContext expectedSslContext = Assertions
                .assertDoesNotThrow(() -> SslContextBuilder.forClient().build());
        final HttpTransport httpTransport = new HttpTransport(expectedSslContext, 1000);
        // TLS should be considered to be enabled in this state, and access to SSLContext should be granted.
        Assertions.assertTrue(httpTransport.tlsEnabled());
        final SslContext sslContext = Assertions.assertDoesNotThrow(httpTransport::sslContext);
        Assertions.assertEquals(expectedSslContext, sslContext);
    }
}
