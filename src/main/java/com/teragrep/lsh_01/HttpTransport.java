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

import javax.net.ssl.SSLException;

/**
 * Represents Http transport configuration, where TLS can be enabled with a handshake timeout or disabled altogether
 */

public class HttpTransport {

    private final boolean enabled;
    private final int sslHandshakeTimeoutMs;
    private final SslContext context;

    /**
     * Creates an HttpTransport with TLS disabled
     * 
     * @param context               Stub SslContext
     * @param sslHandshakeTimeoutMs SSL handshake timeout. Value is ignored as TLS is disabled
     */
    public HttpTransport(StubSslContext context, int sslHandshakeTimeoutMs) {
        this(false, sslHandshakeTimeoutMs, context);
    }

    /**
     * Creates an HttpTransport with TLS enabled
     * 
     * @param context               SslContext
     * @param sslHandshakeTimeoutMs SSL handshake timeout.
     */
    public HttpTransport(SslContext context, int sslHandshakeTimeoutMs) {
        this(true, sslHandshakeTimeoutMs, context);
    }

    private HttpTransport(boolean enabled, int sslHandshakeTimeoutMs, SslContext context) {
        this.enabled = enabled;
        this.sslHandshakeTimeoutMs = sslHandshakeTimeoutMs;
        this.context = context;
    }

    public boolean tlsEnabled() {
        return enabled;
    }

    public SslContext sslContext() throws SSLException {
        if (!enabled) {
            throw new SSLException("TLS is not enabled!");
        }
        return context;
    }

    public int sslHandshakeTimeoutMs() {
        return sslHandshakeTimeoutMs;
    }

}
