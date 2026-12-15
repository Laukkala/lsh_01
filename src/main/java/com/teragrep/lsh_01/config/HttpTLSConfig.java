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
package com.teragrep.lsh_01.config;

import com.teragrep.ssl_01.FilePathSSLContextProvider;
import com.teragrep.ssl_01.SSLContextProvider;
import com.teragrep.ssl_01.SSLContextProviderStub;
import java.security.*;

public class HttpTLSConfig {

    public final boolean enabled;
    public final String keystorePath;
    public final String keystorePassword;
    public final String truststorePath;
    public final String truststorePassword;
    public final String protocol;

    public final int sslHandshakeTimeout;

    public HttpTLSConfig() {
        final PropertiesReaderUtilityClass propertiesReader = new PropertiesReaderUtilityClass(
                System.getProperty("properties.file", "etc/config.properties")
        );
        enabled = propertiesReader.getBooleanProperty("tls.enabled");
        keystorePath = propertiesReader.getStringProperty("tls.keystorePath");
        truststorePath = propertiesReader.getStringProperty("tls.truststorePath");
        truststorePassword = propertiesReader.getStringProperty("tls.truststorePassword");
        keystorePassword = propertiesReader.getStringProperty("tls.keystorePassword");
        protocol = propertiesReader.getStringProperty("tls.protocol");

        sslHandshakeTimeout = propertiesReader.getIntProperty("tls.handshakeTimeout");
    }

    public final SSLContextProvider sslContextProvider() {
        if (!enabled) {
            return new SSLContextProviderStub();
        }
        else {
            return new FilePathSSLContextProvider(
                    keystorePath,
                    truststorePath,
                    keystorePassword,
                    truststorePassword,
                    protocol
            );
        }
    }
}
