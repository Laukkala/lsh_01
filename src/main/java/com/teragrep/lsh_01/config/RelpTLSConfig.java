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

public class RelpTLSConfig {

    public final boolean enabled;
    public final String relpKeystorePath;
    public final String relpKeystorePassword;
    public final String relpTruststorePath;
    public final String relpTruststorePassword;
    public final String relpProtocol;

    public final int sslHandshakeTimeout;

    public RelpTLSConfig() {
        final PropertiesReaderUtilityClass propertiesReader = new PropertiesReaderUtilityClass(
                System.getProperty("properties.file", "etc/config.properties")
        );
        enabled = propertiesReader.getBooleanProperty("relp.tls.enabled");
        relpKeystorePath = propertiesReader.getStringProperty("relp.tls.keystorePath");
        relpTruststorePath = propertiesReader.getStringProperty("relp.tls.truststorePath");
        relpTruststorePassword = propertiesReader.getStringProperty("relp.tls.truststorePassword");
        relpKeystorePassword = propertiesReader.getStringProperty("relp.tls.keystorePassword");
        relpProtocol = propertiesReader.getStringProperty("relp.tls.protocol");

        sslHandshakeTimeout = propertiesReader.getIntProperty("tls.handshakeTimeout");
    }

    public final SSLContextProvider sslContextProvider() {
        if (!enabled) {
            return new SSLContextProviderStub();
        }
        else {
            return new FilePathSSLContextProvider(
                    relpKeystorePath,
                    relpTruststorePath,
                    relpKeystorePassword,
                    relpTruststorePassword,
                    relpProtocol
            );
        }
    }
}
