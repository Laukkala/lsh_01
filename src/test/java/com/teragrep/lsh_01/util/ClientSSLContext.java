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
package com.teragrep.lsh_01.util;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.nio.file.Path;
import java.security.*;
import java.security.cert.CertificateException;

/**
 * Helper object that can create SSLContext objects for clients connecting to TLS-enabled endpoints
 */

public class ClientSSLContext {

    private final Path keystorePath;
    private final String keystorePassword;
    private final Path truststorePath;
    private final String truststorePassword;
    private final String protocol;

    public ClientSSLContext(
            final Path keystorePath,
            final String keystorePassword,
            final Path truststorePath,
            final String truststorePassword,
            final String protocol
    ) {
        this.keystorePath = keystorePath;
        this.keystorePassword = keystorePassword;
        this.truststorePath = truststorePath;
        this.truststorePassword = truststorePassword;
        this.protocol = protocol;
    }

    public SSLContext createSSLContext() throws NoSuchAlgorithmException, KeyStoreException, IOException,
            CertificateException, UnrecoverableKeyException, KeyManagementException {
        final SSLContext sslContext = SSLContext.getInstance(protocol);
        final KeyStore ks = KeyStore.getInstance("JKS");
        final KeyStore ts = KeyStore.getInstance("JKS");

        final File ksFile = new File(keystorePath.toUri());
        final File tsFile = new File(truststorePath.toUri());

        try (final FileInputStream ksFileIS = new FileInputStream(ksFile)) {
            try (final FileInputStream tsFileIS = new FileInputStream(tsFile)) {
                ts.load(tsFileIS, truststorePassword.toCharArray());
                final TrustManagerFactory tmf = TrustManagerFactory
                        .getInstance(TrustManagerFactory.getDefaultAlgorithm());
                tmf.init(ts);

                ks.load(ksFileIS, keystorePassword.toCharArray());
                final KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
                kmf.init(ks, keystorePassword.toCharArray());
                sslContext.init(kmf.getKeyManagers(), tmf.getTrustManagers(), null);
            }
        }
        return sslContext;
    }
}
