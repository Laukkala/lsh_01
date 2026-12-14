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
package com.teragrep.lsh_01.pool;

import com.codahale.metrics.MetricRegistry;
import com.teragrep.lsh_01.config.RelpConfig;
import com.teragrep.lsh_01.config.RelpTLSConfig;
import com.teragrep.rlp_01.RelpConnection;

import javax.net.ssl.*;
import java.util.function.Supplier;

public class RelpConnectionFactory implements Supplier<IManagedRelpConnection> {

    private final RelpConfig relpConfig;
    private final RelpTLSConfig tlsConfig;
    private final MetricRegistry metricRegistry;

    public RelpConnectionFactory(RelpConfig relpConfig) {
        this(relpConfig, new RelpTLSConfig(), new MetricRegistry());
    }

    public RelpConnectionFactory(RelpConfig relpConfig, MetricRegistry metricRegistry) { // for testing, new metric registry can be used
        this(relpConfig, new RelpTLSConfig(), metricRegistry);
    }

    public RelpConnectionFactory(RelpConfig relpConfig, RelpTLSConfig tlsConfig, MetricRegistry metricRegistry) {
        this.relpConfig = relpConfig;
        this.tlsConfig = tlsConfig;
        this.metricRegistry = metricRegistry;
    }

    @Override
    public IManagedRelpConnection get() {
        final RelpConnection connection;
        if (tlsConfig.enabled) {
            SSLContext sslContext;
            try {
                sslContext = tlsConfig.sslContext();
            }
            catch (SSLException e) {
                // unrecoverable exception
                throw new RuntimeException("Failed to create an SSL connection to RELP server!", e);
            }
            connection = new RelpConnection(sslContext::createSSLEngine);
        }
        else {
            connection = new RelpConnection();
        }
        IRelpConnection meteredRelpConnection = new MetricRelpConnection(
                new RelpConnectionWithConfig(connection, relpConfig),
                metricRegistry
        );

        IManagedRelpConnection managedRelpConnection = new ManagedRelpConnection(meteredRelpConnection, metricRegistry);

        if (relpConfig.rebindEnabled) {
            managedRelpConnection = new RebindableRelpConnection(managedRelpConnection, relpConfig.rebindRequestAmount);
        }

        return managedRelpConnection;
    }

}
