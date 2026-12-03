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

import io.netty.buffer.ByteBufAllocator;
import io.netty.handler.ssl.ApplicationProtocolNegotiator;
import io.netty.handler.ssl.SslContext;

import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLSessionContext;
import java.util.List;

/**
 * Represents a stub {@link SslContext} that throws on any method call.
 */
public class StubSslContext extends SslContext {

    public StubSslContext() {
    }

    @Override
    public boolean isClient() {
        throw new IllegalStateException("StubSslContext does not support this!");
    }

    @Override
    public List<String> cipherSuites() {
        throw new IllegalStateException("StubSslContext does not support this!");
    }

    @Override
    public ApplicationProtocolNegotiator applicationProtocolNegotiator() {
        throw new IllegalStateException("StubSslContext does not support this!");
    }

    @Override
    public SSLEngine newEngine(final ByteBufAllocator alloc) {
        throw new IllegalStateException("StubSslContext does not support this!");
    }

    @Override
    public SSLEngine newEngine(final ByteBufAllocator alloc, final String peerHost, final int peerPort) {
        throw new IllegalStateException("StubSslContext does not support this!");
    }

    @Override
    public SSLSessionContext sessionContext() {
        throw new IllegalStateException("StubSslContext does not support this!");
    }
}
