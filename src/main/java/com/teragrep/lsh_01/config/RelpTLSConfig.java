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

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLException;
import javax.net.ssl.TrustManagerFactory;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.security.*;
import java.security.cert.CertificateException;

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

    public SSLContext sslContext() throws SSLException {
        try {
            final SSLContext sslContext = SSLContext.getInstance(relpProtocol);
            final KeyStore ks = KeyStore.getInstance("JKS");
            final KeyStore ts = KeyStore.getInstance("JKS");

            final File ksFile = new File(relpKeystorePath);
            final File tsFile = new File(relpTruststorePath);

            try (final FileInputStream ksFileIS = new FileInputStream(ksFile)) {
                try (final FileInputStream tsFileIS = new FileInputStream(tsFile)) {
                    ts.load(tsFileIS, relpTruststorePassword.toCharArray());
                    final TrustManagerFactory tmf = TrustManagerFactory
                            .getInstance(TrustManagerFactory.getDefaultAlgorithm());
                    tmf.init(ts);

                    ks.load(ksFileIS, relpKeystorePassword.toCharArray());
                    final KeyManagerFactory kmf = KeyManagerFactory
                            .getInstance(KeyManagerFactory.getDefaultAlgorithm());
                    kmf.init(ks, relpKeystorePassword.toCharArray());
                    sslContext.init(kmf.getKeyManagers(), tmf.getTrustManagers(), null);
                }
            }
            return sslContext;
        }
        catch (
            final NoSuchAlgorithmException | KeyStoreException | IOException | CertificateException
                    | UnrecoverableKeyException | KeyManagementException e
        ) {
            throw new SSLException("Failed to initialize client SSLContext!", e);
        }
    }
}
